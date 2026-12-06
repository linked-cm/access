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
  type AccessSelector, type AssigneeKind, type AuthorizationEvaluationService, canonicalSelector,
  type DelegationFailure, type DelegationOutcome, type Holding,
} from '../contracts/access.js';
import type { PolicyRepository } from './policyRepository.js';

/** The deepest a delegated grant can sit (links from its root), whatever the bounds say. */
export const MAX_DELEGATION_DEPTH = 256;

/**
 * Answers the memberships and posts `holder` holds (or held) that bear on `assignee`: the
 * membership itself, memberships in the role, memberships in the group, the post. Over-answering is
 * fine — the evaluator keeps only records that match the parent's `assigneeKind`. Throw = the holder
 * check is unresolved, and the delegation fails closed.
 */
export type HoldingResolver = (query: { holder: string; assignee: string; kind?: AssigneeKind }) => Promise<Holding[]>;

/** Options for the evaluator. */
export interface AccessEvaluatorOptions {
  /** Memberships and posts from the app, for the holder check of delegated grants. */
  holdings?: HoldingResolver;
}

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
    private readonly options: AccessEvaluatorOptions = {},
  ) {}

  async evaluate(request: AccessRequest): Promise<AccessDecision> {
    const evaluatedAt = this.clock();
    const policyVersion = await this.repository.policyVersion();
    const membershipIds = request.context.memberships.map(({ id }) => id);
    const candidates = await this.repository.grantsForActor(request.context.actorWebId, membershipIds);

    const delegations = new DelegationChecker(this.repository, evaluatedAt, candidates, this.options.holdings);
    const matched: AccessGrant[] = [];
    const unresolvedConditions: AccessDecision['unresolvedConditions'] = [];
    const delegationOutcomes: DelegationOutcome[] = [];

    for (const grant of candidates) {
      if (!withinValidity(grant, evaluatedAt)) continue;
      if (!grant.actions.includes(request.action)) continue;
      if (!selectorContains(grant.target, request.target)) continue;
      const delegation = await delegations.check(grant);
      if (grant.derivedFrom) {
        delegationOutcomes.push({
          grantId: grant.id,
          holds: delegation.holds,
          ...(delegation.reason ? { reason: delegation.reason } : {}),
          selfAssigned: delegation.selfAssigned,
        });
        // Not being able to check who held the parent is unresolved, not a denial on the merits.
        if (delegation.reason === 'no-holding-resolver' || delegation.reason === 'holding-resolver-failed') {
          unresolvedConditions.push({ grantId: grant.id, resolver: 'holdings' });
        }
      }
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
      delegations: delegationOutcomes,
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
  /** Why not, when it does not hold. */
  reason?: DelegationFailure;
  /** Some link rests on a holding its holder assigned to themselves. */
  selfAssigned: boolean;
  /** Every ancestor's conditions, root first: the grant applies only where they all hold too. */
  inherited: AccessCondition[];
}

/** What is known about one holder's holdings for one assignee: the records, or why there are none. */
export type HoldingAnswer = { records: Holding[] } | { failure: 'no-holding-resolver' | 'holding-resolver-failed' };

/** Holdings already fetched, by delegator, assignee and kind (undefined: not fetched). */
export type HoldingLookup = (holder: string, assignee: string, kind?: AssigneeKind) => HoldingAnswer | undefined;

const holdingKey = (holder: string, assignee: string, kind?: AssigneeKind) => JSON.stringify([holder, assignee, kind ?? null]);

/** Does the parent need holding records to tell whether `delegator` held it? */
function needsHoldings(parent: AccessGrant, delegator: string): boolean {
  if (parent.assigneeKind === 'person') return false;
  return !(parent.assigneeKind === undefined && delegator === parent.assignee);
}

/** Does `holding` make its holder a holder of `assignee`, held as `kind` (any kind when undefined)? */
function holdingMatches(holding: Holding, assignee: string, kind?: AssigneeKind): boolean {
  const asMembership = holding.kind === 'membership' && holding.held === assignee;
  const asRole = holding.kind === 'membership' && holding.role === assignee;
  const asGroup = holding.kind === 'membership' && holding.organization === assignee;
  const asPost = holding.kind === 'post' && holding.held === assignee;
  switch (kind) {
    case 'membership': return asMembership;
    case 'role': return asRole;
    case 'group': return asGroup;
    case 'post': return asPost;
    case 'person': return false;
    default: return asMembership || asRole || asGroup || asPost;
  }
}

/** Was the holding in force at `at`: started, not ended, not revoked yet? */
function heldAt(holding: Holding, at: number): boolean {
  if (Number.isNaN(at) || Number.isNaN(Date.parse(holding.interval.from)) || at < Date.parse(holding.interval.from)) return false;
  if (holding.interval.until && at >= Date.parse(holding.interval.until)) return false;
  return !(holding.revocation && at >= Date.parse(holding.revocation.revokedAt));
}

export type HolderCheck = { holds: true; selfAssigned: boolean } | { holds: false; reason: DelegationFailure };

/**
 * Did `delegator` hold `parent` at `at`? By the parent's `assigneeKind`: a person is the assignee
 * itself; a membership, role, post or group is held through the app's holding records, which must
 * be in force at `at`. A grant written before `assigneeKind` counts if the delegator IS the assignee,
 * or through any record. A record proves only who held the parent — the parent must still be
 * delegable, and the rest of the chain must hold.
 */
export function holderCheck(parent: AccessGrant, delegator: string, at: string, holdings?: HoldingLookup): HolderCheck {
  if (!needsHoldings(parent, delegator)) {
    return parent.assigneeKind === 'person' && delegator !== parent.assignee
      ? { holds: false, reason: 'not-holder' }
      : { holds: true, selfAssigned: false };
  }
  const answer = holdings?.(delegator, parent.assignee, parent.assigneeKind) ?? { failure: 'no-holding-resolver' as const };
  if ('failure' in answer) return { holds: false, reason: answer.failure };
  const instant = Date.parse(at);
  const covering = answer.records.filter((holding) =>
    holding.holder === delegator && holdingMatches(holding, parent.assignee, parent.assigneeKind) && heldAt(holding, instant));
  if (covering.length === 0) return { holds: false, reason: 'not-holder' };
  return { holds: true, selfAssigned: covering.every((holding) => holding.selfAssigned) };
}

interface ChainState extends DelegationVerdict {
  /** The grant's depth: 0 for a root, its parent's plus one below. */
  depth: number;
  /** The smallest `maxDepth` of every ancestor: the deepest a grant below may sit. */
  depthCap: number;
}

const ROOT: ChainState = { holds: true, selfAssigned: false, inherited: [], depth: 0, depthCap: Infinity };
const broken = (reason: DelegationFailure, selfAssigned = false): ChainState =>
  ({ holds: false, reason, selfAssigned, inherited: [], depth: -1, depthCap: 0 });
const BROKEN = broken('chain');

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
 *   (a delegate cannot raise it) or {@link MAX_DELEGATION_DEPTH};
 * - `provenance.grantedBy` held the parent at `grantedAt` (`holderCheck`).
 *
 * Depths strictly decrease towards the root, so every walk ends; a cycle can never satisfy them.
 * A parent that ended without `includeDelegated` does not void what it gave before it ended.
 */
export function delegationVerdict(
  grant: AccessGrant,
  lookup: (grantId: string) => AccessGrant | undefined,
  at: string,
  memo: Map<string, ChainState> = new Map(),
  holdings?: HoldingLookup,
): DelegationVerdict {
  const { holds, reason, selfAssigned, inherited } = chainState(grant, lookup, at, memo, holdings);
  return { holds, ...(reason ? { reason } : {}), selfAssigned, inherited };
}

function chainState(
  grant: AccessGrant,
  lookup: (grantId: string) => AccessGrant | undefined,
  at: string,
  memo: Map<string, ChainState>,
  holdings?: HoldingLookup,
): ChainState {
  if (!grant.derivedFrom) return ROOT;
  const known = memo.get(grant.id);
  if (known) return known;
  const state = linkState(grant, grant.derivedFrom, lookup, at, memo, holdings);
  memo.set(grant.id, state);
  return state;
}

function linkState(
  grant: AccessGrant,
  { grantId, depth }: { grantId: string; depth: number },
  lookup: (grantId: string) => AccessGrant | undefined,
  at: string,
  memo: Map<string, ChainState>,
  holdings?: HoldingLookup,
): ChainState {
  if (!Number.isInteger(depth) || depth < 1 || depth > MAX_DELEGATION_DEPTH || grantId === grant.id) return BROKEN;
  const parent = lookup(grantId);
  if (!parent) return BROKEN;
  // Checked before walking further up, so the walk is never longer than `depth` links.
  if (depth !== (parent.derivedFrom?.depth ?? 0) + 1) return BROKEN;
  const above = chainState(parent, lookup, at, memo, holdings);
  if (!above.holds) return broken(above.reason ?? 'chain', above.selfAssigned);
  // Who held the parent when this grant was given? (A holding proves only that.)
  const holder = holderCheck(parent, grant.provenance.grantedBy, grant.provenance.grantedAt, holdings);
  if ('reason' in holder) return broken(holder.reason, above.selfAssigned);
  const selfAssigned = above.selfAssigned || holder.selfAssigned;
  if (parent.revocation?.includeDelegated || !linkHolds(grant, parent, at)) return broken('chain', selfAssigned);
  const depthCap = Math.min(above.depthCap, parent.delegation!.attenuation!.maxDepth);
  if (depth > depthCap) return broken('chain', selfAssigned);
  return { holds: true, selfAssigned, inherited: [...above.inherited, ...parent.conditions], depth, depthCap };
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
  private readonly holdingAnswers = new Map<string, HoldingAnswer>();

  constructor(
    private readonly repository: Pick<PolicyRepository, 'grantById'>,
    readonly at: string,
    known: Iterable<AccessGrant> = [],
    private readonly holdings?: HoldingResolver,
  ) {
    for (const grant of known) this.loaded.set(grant.id, grant);
  }

  /** The grant as this checker has read it (after `load`). */
  lookup = (grantId: string): AccessGrant | undefined => this.loaded.get(grantId);

  /** The holdings this checker has fetched (after `load`). */
  holdingLookup: HoldingLookup = (holder, assignee, kind) => this.holdingAnswers.get(holdingKey(holder, assignee, kind));

  /** Read `grant`'s ancestors, and the holdings each link needs (each at most once). */
  async load(grant: AccessGrant): Promise<void> {
    let current: AccessGrant = grant;
    for (let steps = 0; current.derivedFrom && steps <= MAX_DELEGATION_DEPTH; steps += 1) {
      const parentId: string = current.derivedFrom.grantId;
      if (!this.loaded.has(parentId)) this.loaded.set(parentId, await this.repository.grantById(parentId));
      const parent = this.loaded.get(parentId);
      if (!parent) return;
      await this.loadHoldings(parent, current.provenance.grantedBy);
      if (this.memo.has(parentId) || (parent.derivedFrom?.depth ?? 0) !== current.derivedFrom.depth - 1) return;
      current = parent;
    }
  }

  /** Fetch what shows whether `delegator` held `parent` (once per delegator, assignee and kind). */
  async loadHoldings(parent: AccessGrant, delegator: string): Promise<void> {
    if (!needsHoldings(parent, delegator)) return;
    const key = holdingKey(delegator, parent.assignee, parent.assigneeKind);
    if (this.holdingAnswers.has(key)) return;
    if (!this.holdings) {
      this.holdingAnswers.set(key, { failure: 'no-holding-resolver' });
      return;
    }
    try {
      const records = await this.holdings({ holder: delegator, assignee: parent.assignee, kind: parent.assigneeKind });
      this.holdingAnswers.set(key, { records: Array.isArray(records) ? records : [] });
    } catch {
      this.holdingAnswers.set(key, { failure: 'holding-resolver-failed' });
    }
  }

  async check(grant: AccessGrant): Promise<DelegationVerdict> {
    if (!grant.derivedFrom) return ROOT;
    await this.load(grant);
    return delegationVerdict(grant, this.lookup, this.at, this.memo, this.holdingLookup);
  }
}

/** Does a grant's delegation chain hold at `at`? (One-off; use a `DelegationChecker` for many.) */
export async function delegationHolds(
  repository: Pick<PolicyRepository, 'grantById'>,
  grant: AccessGrant,
  at: string,
  holdings?: HoldingResolver,
): Promise<boolean> {
  return (await new DelegationChecker(repository, at, [], holdings).check(grant)).holds;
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
