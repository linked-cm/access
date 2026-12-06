/**
 * The portable authorization evaluator (plan-029 T8). Pure: repository port in,
 * decision record out — no CN dependency, no side effects, deterministic for a
 * given `evaluatedAt`. CN, the EG and app-native enforcement all call THIS.
 *
 * Semantics, in evaluation order:
 *  1. Collect the actor's grants (direct + membership-derived, via the port).
 *  2. Drop grants outside their validity window (against `evaluatedAt`, so a
 *     decision is reproducible — the boundary instant is part of the record).
 *  3. Keep grants whose TARGET contains the requested target (selector
 *     hierarchy below) and whose actions include the requested action.
 *  4. Evaluate conditions FAIL-CLOSED: role/scope inline; resolver conditions
 *     consult the registered resolver — an unregistered or failing resolver
 *     leaves the grant UNRESOLVED, which never permits and is recorded on the
 *     decision (the caller can see exactly what could not be checked).
 *  5. Enforce delegation at evaluation time, along the WHOLE chain up to the
 *     root (`DelegationChecker`): a derived grant outside any link's bounds
 *     (effect, action, scope, validity, depth, when it was granted) contributes
 *     nothing, even if it was stored; so does one below a revocation with
 *     `includeDelegated`. Every ancestor's conditions apply to the request too.
 *     A parent that ended (revoked, expired, its holder left the position) does
 *     not void what it gave BEFORE it ended: its record still bounds it.
 *  6. Explicit deny wins: any surviving `prohibit` defeats every permit.
 */
import {
  type AccessCondition, type AccessDecision, type AccessGrant, type AccessRequest,
  type AccessSelector, type AuthorizationEvaluationService, canonicalSelector,
} from '../contracts/access.js';
import type { PolicyRepository } from './policyRepository.js';

/** The deepest a delegated grant can sit (links from its root), whatever the bounds say. */
export const MAX_DELEGATION_DEPTH = 256;

/** A condition resolver: true = satisfied, false = failed. Throw = unresolved. */
export type ConditionResolver = (
  config: Record<string, unknown>,
  request: AccessRequest,
) => Promise<boolean>;

/**
 * Does `container` contain `target`? Default hierarchy uses the CN IRI scheme
 * (`…/workspace/{ws}/project/{p}`): a workspace contains everything under its
 * IRI prefix; a project contains its capability/class/instance/property
 * selectors; a class contains its own property selectors. A CLASS does NOT
 * contain an INSTANCE — instance membership is data, not naming, and guessing
 * it here would permit by coincidence.
 */
export function selectorContains(container: AccessSelector, target: AccessSelector): boolean {
  if (canonicalSelector(container) === canonicalSelector(target)) return true;
  switch (container.kind) {
    case 'workspace': {
      const projectId = 'projectId' in target ? target.projectId : undefined;
      return Boolean(projectId && projectId.startsWith(`${container.workspaceId}/`));
    }
    case 'project':
      return 'projectId' in target && target.kind !== 'project' && target.projectId === container.projectId;
    case 'class':
      return target.kind === 'property' && target.projectId === container.projectId && target.classIri === container.classIri;
    default:
      return false;
  }
}

interface ConditionOutcome { satisfied: boolean; unresolved?: string }

export class AccessEvaluator implements AuthorizationEvaluationService {
  constructor(
    private readonly repository: PolicyRepository,
    private readonly resolvers: Record<string, ConditionResolver> = {},
    private readonly clock: () => string = () => new Date().toISOString(),
  ) {}

  async evaluate(request: AccessRequest): Promise<AccessDecision> {
    const evaluatedAt = this.clock();
    const policyVersion = await this.repository.policyVersion();
    const membershipIds = request.context.memberships.map(({ id }) => id);
    const candidates = await this.repository.grantsForActor(request.context.actorWebId, membershipIds);

    const delegations = new DelegationChecker(this.repository, evaluatedAt, candidates);
    const matched: AccessGrant[] = [];
    const unresolvedConditions: AccessDecision['unresolvedConditions'] = [];

    for (const grant of candidates) {
      if (!withinValidity(grant, evaluatedAt)) continue;
      if (!grant.actions.includes(request.action)) continue;
      if (!selectorContains(grant.target, request.target)) continue;
      const delegation = await delegations.check(grant);
      if (!delegation.holds) continue;

      // A delegate can only narrow: every ancestor's conditions bind the request as well.
      let satisfied = true;
      for (const condition of [...delegation.inherited, ...grant.conditions]) {
        const outcome = await this.evaluateCondition(condition, request);
        if (outcome.unresolved) {
          unresolvedConditions.push({ grantId: grant.id, resolver: outcome.unresolved });
          satisfied = false;
          break;
        }
        if (!outcome.satisfied) { satisfied = false; break; }
      }
      if (satisfied) matched.push(grant);
    }

    const prohibited = matched.some((grant) => grant.effect === 'prohibit');
    const permitted = matched.some((grant) => grant.effect === 'permit');
    return {
      allowed: permitted && !prohibited,
      action: request.action,
      target: request.target,
      matchedGrantIds: matched.map(({ id }) => id),
      unresolvedConditions,
      policyVersion,
      decidedAt: evaluatedAt,
    };
  }

  private async evaluateCondition(condition: AccessCondition, request: AccessRequest): Promise<ConditionOutcome> {
    switch (condition.kind) {
      case 'role': {
        const roles = new Set(request.context.memberships.map(({ role }) => role));
        // Role hierarchy: owner ⊇ admin ⊇ member ⊇ viewer.
        const order = ['viewer', 'member', 'admin', 'owner'];
        const required = order.indexOf(condition.role);
        return { satisfied: [...roles].some((role) => order.indexOf(role) >= required) };
      }
      case 'scope':
        // Subject-data restriction composition: the grant applies only where its
        // scope condition CONTAINS the requested target — an org-wide permit
        // with scope(project X) narrows to X.
        return { satisfied: selectorContains(condition.selector, request.target) };
      case 'resolver': {
        const resolver = this.resolvers[condition.resolver];
        if (!resolver) return { satisfied: false, unresolved: condition.resolver };
        try {
          return { satisfied: await resolver(condition.config, request) };
        } catch {
          return { satisfied: false, unresolved: condition.resolver };
        }
      }
    }
  }
}

/** What a grant's delegation chain allows: whether it holds, and the conditions it inherits. */
export interface DelegationVerdict {
  holds: boolean;
  /** Every ancestor's conditions, root first: the grant applies only where they all hold too. */
  inherited: AccessCondition[];
}

interface ChainState extends DelegationVerdict {
  /** The grant's depth: 0 for a root, its parent's plus one below. */
  depth: number;
  /** The smallest `maxDepth` of every ancestor: the deepest a grant below may sit. */
  depthCap: number;
}

const ROOT: ChainState = { holds: true, inherited: [], depth: 0, depthCap: Infinity };
const BROKEN: ChainState = { holds: false, inherited: [], depth: -1, depthCap: 0 };

/**
 * The delegation verdict for `grant`, from grants `lookup` already has (pure, synchronous). Fail
 * closed: a derived grant holds only when, at every link up to its root,
 *
 * - the parent is present, a `permit`, delegable with attenuation bounds, and not revoked with
 *   `includeDelegated`;
 * - the child sits inside the parent's record: actions ⊆ attenuation actions, parent target ⊇ child
 *   target, child `until` ≤ parent `until`, not in force before the parent's `from`;
 * - the child was granted while the parent was in force: `grantedAt` not before the parent's
 *   `from`, and before its `until` and its revocation;
 * - the depth is the parent's plus one, and no deeper than the smallest `maxDepth` above it
 *   (a delegate cannot raise it) or {@link MAX_DELEGATION_DEPTH}.
 *
 * Depths strictly decrease towards the root, so every walk ends; a cycle can never satisfy them.
 * A parent that ended without `includeDelegated` does not void what it gave before it ended.
 */
export function delegationVerdict(
  grant: AccessGrant,
  lookup: (grantId: string) => AccessGrant | undefined,
  at: string,
  memo: Map<string, ChainState> = new Map(),
): DelegationVerdict {
  const { holds, inherited } = chainState(grant, lookup, at, memo);
  return { holds, inherited };
}

function chainState(grant: AccessGrant, lookup: (grantId: string) => AccessGrant | undefined, at: string, memo: Map<string, ChainState>): ChainState {
  if (!grant.derivedFrom) return ROOT;
  const known = memo.get(grant.id);
  if (known) return known;
  const state = linkState(grant, grant.derivedFrom, lookup, at, memo);
  memo.set(grant.id, state);
  return state;
}

function linkState(
  grant: AccessGrant,
  { grantId, depth }: { grantId: string; depth: number },
  lookup: (grantId: string) => AccessGrant | undefined,
  at: string,
  memo: Map<string, ChainState>,
): ChainState {
  if (!Number.isInteger(depth) || depth < 1 || depth > MAX_DELEGATION_DEPTH || grantId === grant.id) return BROKEN;
  const parent = lookup(grantId);
  if (!parent) return BROKEN;
  // Checked before walking further up, so the walk is never longer than `depth` links.
  if (depth !== (parent.derivedFrom?.depth ?? 0) + 1) return BROKEN;
  const above = chainState(parent, lookup, at, memo);
  if (!above.holds || parent.revocation?.includeDelegated || !linkHolds(grant, parent, at)) return BROKEN;
  const depthCap = Math.min(above.depthCap, parent.delegation!.attenuation!.maxDepth);
  if (depth > depthCap) return BROKEN;
  return { holds: true, inherited: [...above.inherited, ...parent.conditions], depth, depthCap };
}

/** One link: the child sits inside the parent's record, and was granted while the parent was in force. */
function linkHolds(child: AccessGrant, parent: AccessGrant, at: string): boolean {
  if (parent.effect !== 'permit') return false;
  if (!parent.delegation?.delegable || !parent.delegation.attenuation) return false;
  const bounds = parent.delegation.attenuation;
  if (!child.actions.every((action) => bounds.actions.includes(action))) return false;
  if (!selectorContains(parent.target, child.target)) return false;
  // The child's validity may not OUTLIVE the parent's…
  if (parent.validity?.until && (!child.validity?.until || child.validity.until > parent.validity.until)) return false;
  // …and nothing the parent gave is in force before the parent's own grant starts.
  if (parent.validity?.from && at < parent.validity.from) return false;
  // An ended grant mints nothing: the child was granted while the parent was in force.
  const grantedAt = Date.parse(child.provenance.grantedAt);
  if (Number.isNaN(grantedAt)) return false;
  if (parent.validity?.from && grantedAt < Date.parse(parent.validity.from)) return false;
  if (parent.validity?.until && grantedAt >= Date.parse(parent.validity.until)) return false;
  if (parent.revocation && grantedAt >= Date.parse(parent.revocation.revokedAt)) return false;
  return true;
}

/**
 * Checks delegation chains against a repository, reading each grant at most once per checker:
 * make one per evaluation (or per view), so a call over N grants costs O(N) reads, not O(N²).
 */
export class DelegationChecker {
  private readonly loaded = new Map<string, AccessGrant | undefined>();
  private readonly memo = new Map<string, ChainState>();

  constructor(
    private readonly repository: Pick<PolicyRepository, 'grantById'>,
    readonly at: string,
    known: Iterable<AccessGrant> = [],
  ) {
    for (const grant of known) this.loaded.set(grant.id, grant);
  }

  /** The grant as this checker has read it (after `load`). */
  lookup = (grantId: string): AccessGrant | undefined => this.loaded.get(grantId);

  /** Read `grant`'s ancestors (each at most once). */
  async load(grant: AccessGrant): Promise<void> {
    let current: AccessGrant | undefined = grant;
    for (let steps = 0; current?.derivedFrom && steps <= MAX_DELEGATION_DEPTH; steps += 1) {
      const parentId: string = current.derivedFrom.grantId;
      if (this.memo.has(parentId)) return;
      if (!this.loaded.has(parentId)) this.loaded.set(parentId, await this.repository.grantById(parentId));
      const parent = this.loaded.get(parentId);
      if (!parent || (parent.derivedFrom?.depth ?? 0) !== current.derivedFrom.depth - 1) return;
      current = parent;
    }
  }

  async check(grant: AccessGrant): Promise<DelegationVerdict> {
    if (!grant.derivedFrom) return ROOT;
    await this.load(grant);
    return delegationVerdict(grant, this.lookup, this.at, this.memo);
  }
}

/** Does a grant's delegation chain hold at `at`? (One-off; use a `DelegationChecker` for many.) */
export async function delegationHolds(
  repository: Pick<PolicyRepository, 'grantById'>,
  grant: AccessGrant,
  at: string,
): Promise<boolean> {
  return (await new DelegationChecker(repository, at).check(grant)).holds;
}

function withinValidity(grant: AccessGrant, at: string): boolean {
  // A revoked grant is dead at ANY instant — even one inside its validity
  // window and even for evaluations dated before the revocation: history is
  // for audit, not for retroactive decisions.
  if (grant.revocation) return false;
  if (grant.validity?.from && at < grant.validity.from) return false;
  if (grant.validity?.until && at >= grant.validity.until) return false;
  return true;
}
