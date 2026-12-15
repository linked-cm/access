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
 *     leaves the grant UNRESOLVED and recorded on the decision (the caller can
 *     see exactly what could not be checked). An unresolved `permit` never
 *     permits. An unresolved `prohibit` DENIES: a deny that cannot be checked
 *     is not a deny that was lifted. (A condition that is known to fail still
 *     takes the grant out, permit or prohibit.)
 *  5. Enforce delegation at evaluation time, along the WHOLE chain up to the
 *     root (`DelegationChecker`): a derived grant outside any link's bounds
 *     (effect, action, scope, validity, depth, when it was granted) contributes
 *     nothing, even if it was stored; so does one below a revocation with
 *     `includeDelegated`. Every ancestor's conditions apply to the request too.
 *     A parent that ended (revoked, expired, its holder left the position) does
 *     not void what it gave BEFORE it ended: its record still bounds it.
 *     A derived grant is permit-only: a derived `prohibit` in stored data is an
 *     invalid link (`derived-prohibit` in `delegations`) — it denies nothing.
 *     A derived grant never counts for the person who derived it, and nobody derives from a
 *     grant they derived (`self-derived`): revoking a holder's grant removes the holder's access.
 *  6. Explicit deny wins: any surviving `prohibit` (always a root grant) defeats
 *     every permit.
 */
import {
  type AccessCondition, type AccessDecision, type AccessGrant, type AccessRequest,
  type AccessSelector, type AssigneeKind, type AuthorizationEvaluationService, canonicalSelector,
  type DelegationFailure, type DelegationOutcome, type Holding, instantTime,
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
export type HoldingResolver = ((query: { holder: string; assignee: string; kind?: AssigneeKind }) => Promise<Holding[]>) & {
  /**
   * Optional reverse lookup returning all holding records (across all holders, including ended ones)
   * for `assignee`. When provided, `DelegationChecker` fetches each membership once (O(L + M) across
   * a chain of length L and M presented memberships) while staying exact across timestamps and
   * multi-holder graphs. Without `forAssignee`, forward-only resolvers incur O(L²) lookups on deep
   * membership chains and O(M × L) lookups when checking many memberships, so hosts should implement
   * `forAssignee` to preserve linear lookup cost.
   */
  forAssignee?: (query: { assignee: string; kind?: AssigneeKind }) => Promise<Holding[]>;
};

/**
 * A clock answered something that is not an ISO instant with `Z` or an offset. This is a
 * configuration error of the host, not a refusal or a denial: nothing was judged.
 */
export class PolicyClockError extends Error {
  constructor(readonly value: unknown) {
    super(`[access] the clock must return an ISO instant string with Z or an offset (for example new Date().toISOString()); it returned ${typeof value === 'string' ? JSON.stringify(value) : Object.prototype.toString.call(value)}`);
    this.name = 'PolicyClockError';
  }
}

/**
 * Read `clock`, or throw `PolicyClockError` (an error the clock itself throws propagates). A `Date`
 * is not accepted: return its `toISOString()`. The evaluator, the repositories and the views all
 * read their clock through this, so no decision ever compares against a time that is not one.
 */
export function clockInstant(clock: () => string): string {
  const value: unknown = clock();
  if (typeof value !== 'string' || Number.isNaN(instantTime(value))) throw new PolicyClockError(value);
  return value;
}

/** Options for the evaluator. */
export interface AccessEvaluatorOptions {
  /** Memberships and posts from the app, for the holder check of delegated grants. */
  holdings?: HoldingResolver;
}

/** What a resolver is told about the grant whose condition it answers. */
export interface ConditionSubject {
  /**
   * The effect of the grant being checked. A question that has no single answer for the request
   * (a class-wide read where only some records match) is "no" for a `permit` (it must not widen) but
   * cannot lift a `prohibit`: the resolver then answers unresolved, and the deny stands.
   */
  effect: AccessGrant['effect'];
}

/**
 * A condition resolver: `true` = satisfied, `false` = failed. A throw, or any other answer
 * (`undefined`, `null`, a string, a number, an object), is UNRESOLVED — never a yes and never a no.
 * The evaluator passes `subject` (the grant's effect); resolvers written without it keep working.
 */
export type ConditionResolver = (
  config: Record<string, unknown>,
  request: AccessRequest,
  subject?: ConditionSubject,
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
    const evaluatedAt = clockInstant(this.clock);
    const policyVersion = await this.repository.policyVersion();
    const membershipIds = request.context.memberships.map(({ id }) => id);
    const candidates = await this.repository.grantsForActor(request.context.actorWebId, membershipIds);

    const delegations = new DelegationChecker(this.repository, evaluatedAt, candidates, this.options.holdings);
    const matched: AccessGrant[] = [];
    const unresolvedConditions: AccessDecision['unresolvedConditions'] = [];
    const delegationOutcomes: DelegationOutcome[] = [];
    let uncheckedProhibit = false;

    for (const grant of candidates) {
      if (!withinValidity(grant, evaluatedAt)) continue;
      if (!grant.actions.includes(request.action)) continue;
      if (!selectorContains(grant.target, request.target)) continue;
      const checked = await delegations.check(grant);
      // Revoking a holder's grant removes the holder's access: what came down a chain holds for others,
      // never for anyone who already held a link above it (see `DelegationChecker.isUpstream`).
      let delegation: DelegationVerdict = checked;
      if (grant.derivedFrom && checked.holds) {
        const upstream = await delegations.isUpstream(checked, request.context.actorWebId, membershipIds, grant.assignee, grant.assigneeKind, grant.provenance.grantedAt);
        if (upstream !== false) delegation = { ...checked, holds: false, reason: upstream === true ? 'self-derived' : upstream };
      }
      if (grant.derivedFrom) {
        delegationOutcomes.push({
          grantId: grant.id,
          holds: delegation.holds,
          ...(delegation.reason ? { reason: delegation.reason } : {}),
          selfAssigned: delegation.selfAssigned,
          ...(delegation.legacy ? { legacy: true } : {}),
        });
        // Not being able to check who held the parent is unresolved, not a denial on the merits.
        if (delegation.reason === 'no-holding-resolver' || delegation.reason === 'holding-resolver-failed') {
          unresolvedConditions.push({ grantId: grant.id, resolver: 'holdings' });
        }
      }
      if (!delegation.holds) continue;

      // A delegate can only narrow: every ancestor's conditions bind the request as well.
      // A condition known to fail takes the grant out; one that cannot be checked leaves it unresolved.
      let failed = false;
      const unchecked: string[] = [];
      for (const condition of [...delegation.inherited, ...grant.conditions]) {
        const outcome = await this.evaluateCondition(condition, request, { effect: grant.effect });
        if (outcome.unresolved) unchecked.push(outcome.unresolved);
        else if (!outcome.satisfied) { failed = true; break; }
      }
      // Out for a known reason: nothing about it is reported as unresolved, in whatever order
      // its conditions stand.
      if (failed) continue;
      if (unchecked.length === 0) { matched.push(grant); continue; }
      // Fail closed both ways: an unresolved permit grants nothing, an unresolved prohibit denies.
      for (const resolver of unchecked) unresolvedConditions.push({ grantId: grant.id, resolver });
      if (grant.effect !== 'permit') uncheckedProhibit = true;
    }

    const prohibited = uncheckedProhibit || matched.some((grant) => grant.effect === 'prohibit');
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

  private async evaluateCondition(condition: AccessCondition, request: AccessRequest, subject: ConditionSubject): Promise<ConditionOutcome> {
    switch (condition.kind) {
      case 'role': {
        // No role is global: only a membership in the entity the request is about counts (its scope
        // contains the requested target). An admin elsewhere is nothing here.
        const roles = new Set(request.context.memberships
          .filter((membership) => Boolean(membership?.scope) && selectorContains(membership.scope, request.target))
          .map(({ role }) => role));
        // Role hierarchy: owner ⊇ admin ⊇ member ⊇ viewer. Unknown roles never match (fail closed).
        const order = ['viewer', 'member', 'admin', 'owner'];
        const required = order.indexOf(condition.role);
        if (required < 0) return { satisfied: false };
        return {
          satisfied: [...roles].some((role) => {
            const rank = order.indexOf(role);
            return rank >= 0 && rank >= required;
          }),
        };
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
          const answer: unknown = await resolver(condition.config, request, subject);
          // Only a boolean is an answer: anything else neither satisfies a permit nor lifts a prohibit.
          if (answer !== true && answer !== false) return { satisfied: false, unresolved: condition.resolver };
          return { satisfied: answer };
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
  /** Some link rests on a parent written before `assigneeKind`. */
  legacy?: boolean;
  /** Every ancestor's conditions, root first: the grant applies only where they all hold too. */
  inherited: AccessCondition[];
  /**
   * Who held a link above this grant's holder: every ancestor's assignee and every link's
   * `grantedBy` (a root's granter is not a holder). A grant never counts for any of them.
   */
  upstream?: readonly string[];
  /** The people among `upstream`: every `grantedBy`, and the assignees of person grants. */
  upstreamPersons?: readonly string[];
  /** The memberships among `upstream` (one holder each, so presenting one is being its holder). */
  upstreamMemberships?: readonly string[];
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

/**
 * Does `holding` show its holder held `assignee`? For a typed parent the record must be of the same
 * kind and name exactly that IRI. For a parent written before `assigneeKind`, any record naming
 * exactly that IRI counts (an organization or role merely mentioned on a membership does not).
 */
function holdingMatches(holding: Holding, assignee: string, kind?: AssigneeKind): boolean {
  if (holding.held !== assignee) return false;
  return kind === undefined || holding.kind === kind;
}

/**
 * Was the holding in force at `at`: started, not ended, not revoked yet? Fail closed: a record
 * without an interval, or with any date that is not an instant with `Z` or an offset, does not hold.
 */
function heldAt(holding: Holding, at: number): boolean {
  const from = instantTime(holding.interval?.from);
  if (Number.isNaN(at) || Number.isNaN(from) || at < from) return false;
  if (holding.interval.until !== undefined) {
    const until = instantTime(holding.interval.until);
    if (Number.isNaN(until) || at >= until) return false;
  }
  if (holding.revocation !== undefined) {
    const revokedAt = instantTime(holding.revocation?.revokedAt);
    if (Number.isNaN(revokedAt) || at >= revokedAt) return false;
  }
  return true;
}

export type HolderCheck =
  | { holds: true; selfAssigned: boolean; legacy: boolean; heldAsMembership?: boolean }
  | { holds: false; reason: DelegationFailure; legacy: boolean };

/**
 * Did `delegator` hold `parent` at `at`? By the parent's `assigneeKind`: a person is the assignee
 * itself; a membership, role, post or group is held through the app's holding records — a record of
 * that kind naming that IRI, in force at `at`. A grant written before `assigneeKind` (`legacy`)
 * counts if the delegator IS the assignee, or through a record naming exactly that IRI. A record
 * proves only who held the parent — the parent must still be delegable, and the chain must hold.
 * Malformed records never throw: they do not hold.
 */
export function holderCheck(parent: AccessGrant, delegator: string, at: string, holdings?: HoldingLookup): HolderCheck {
  const legacy = parent.assigneeKind === undefined;
  if (!needsHoldings(parent, delegator)) {
    return parent.assigneeKind === 'person' && delegator !== parent.assignee
      ? { holds: false, reason: 'not-holder', legacy }
      : { holds: true, selfAssigned: false, legacy };
  }
  const answer = holdings?.(delegator, parent.assignee, parent.assigneeKind) ?? { failure: 'no-holding-resolver' as const };
  if ('failure' in answer) return { holds: false, reason: answer.failure, legacy };
  const instant = instantTime(at);
  const covering = answer.records.filter((holding) => {
    try {
      // `selfAssigned` must be a boolean: a record that does not say is malformed, and does not count.
      return Boolean(holding) && typeof holding.selfAssigned === 'boolean' && holding.holder === delegator && holdingMatches(holding, parent.assignee, parent.assigneeKind) && heldAt(holding, instant);
    } catch {
      return false;
    }
  });
  if (covering.length === 0) return { holds: false, reason: 'not-holder', legacy };
  // Self-assigned only when every record that covers the instant is: a properly issued one counts.
  return {
    holds: true,
    selfAssigned: covering.every((holding) => holding.selfAssigned === true),
    legacy,
    ...(legacy && covering.some((holding) => holding.kind === 'membership') ? { heldAsMembership: true } : {}),
  };
}

interface ChainState extends DelegationVerdict {
  upstream: readonly string[];
  upstreamPersons: readonly string[];
  upstreamMemberships: readonly string[];
  /** The grant's depth: 0 for a root, its parent's plus one below. */
  depth: number;
  /** The smallest `maxDepth` of every ancestor: the deepest a grant below may sit. */
  depthCap: number;
}

const ROOT: ChainState = { holds: true, selfAssigned: false, legacy: false, inherited: [], upstream: [], upstreamPersons: [], upstreamMemberships: [], depth: 0, depthCap: Infinity };
const broken = (reason: DelegationFailure, selfAssigned = false, legacy = false): ChainState =>
  ({ holds: false, reason, selfAssigned, legacy, inherited: [], upstream: [], upstreamPersons: [], upstreamMemberships: [], depth: -1, depthCap: 0 });

/** Is `assignee` of a grant held by a person under that IRI (a person grant, or one written before kinds)? */
const personAssignee = (grant: AccessGrant) => grant.assigneeKind === 'person' || grant.assigneeKind === undefined;

/** Who sits above `child`'s holder, from its parent's state: the parent's upstream, its assignee, the delegator. */
function upstreamOf(child: AccessGrant, parent: AccessGrant, above: ChainState): { upstream: string[]; persons: string[]; memberships: string[] } {
  const upstream = new Set([...above.upstream, parent.assignee, child.provenance.grantedBy]);
  const persons = new Set([...above.upstreamPersons, child.provenance.grantedBy, ...(personAssignee(parent) ? [parent.assignee] : [])]);
  const memberships = new Set([...above.upstreamMemberships, ...(parent.assigneeKind === 'membership' ? [parent.assignee] : [])]);
  return { upstream: [...upstream], persons: [...persons], memberships: [...memberships] };
}

/** Did any of `persons` hold the membership `membership` at `at`? Undefined: the holdings are not known. */
function membershipHeldBy(persons: readonly string[], membership: string, at: string, holdings?: HoldingLookup): boolean | 'no-holding-resolver' | 'holding-resolver-failed' {
  const instant = instantTime(at);
  for (const person of persons) {
    const answer = holdings?.(person, membership, 'membership') ?? { failure: 'no-holding-resolver' as const };
    if ('failure' in answer) return answer.failure;
    if (answer.records.some((holding) => {
      try {
        return Boolean(holding) && holding.holder === person && holdingMatches(holding, membership, 'membership') && heldAt(holding, instant);
      } catch { return false; }
    })) return true;
  }
  return false;
}
const BROKEN = broken('chain');

/**
 * The delegation verdict for `grant`, from grants `lookup` already has (pure, synchronous). Fail
 * closed: a derived grant holds only when, at every link up to its root,
 *
 * - the grant itself is a `permit` (derived grants are permit-only: a derived `prohibit` is void,
 *   reason `derived-prohibit`);
 * - the grant is not assigned to its own `grantedBy`, and does not derive from a grant the same
 *   person derived (`self-derived`);
 * - the parent is present, a `permit`, delegable with attenuation bounds (an integer `maxDepth` >= 1),
 *   and not revoked with `includeDelegated`;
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
  const { holds, reason, selfAssigned, legacy, inherited, upstream, upstreamPersons, upstreamMemberships } = chainState(grant, lookup, at, memo, holdings);
  return { holds, ...(reason ? { reason } : {}), selfAssigned, legacy, inherited, upstream, upstreamPersons, upstreamMemberships };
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
  // A delegate can pass access on, never block someone: a derived prohibit is not a delegated grant.
  if (grant.effect !== 'permit') return broken('derived-prohibit');
  if (!Number.isInteger(depth) || depth < 1 || depth > MAX_DELEGATION_DEPTH || grantId === grant.id) return BROKEN;
  const parent = lookup(grantId);
  if (!parent) return BROKEN;
  // Checked before walking further up, so the walk is never longer than `depth` links.
  if (depth !== (parent.derivedFrom?.depth ?? 0) + 1) return BROKEN;
  const above = chainState(parent, lookup, at, memo, holdings);
  // A prohibit above is a broken chain for this grant; `derived-prohibit` names only the prohibit itself.
  if (!above.holds) return broken(above.reason === 'derived-prohibit' ? 'chain' : above.reason ?? 'chain', above.selfAssigned, above.legacy);
  // Nothing comes back up a chain. A delegator who already held a link above the parent's holder
  // hands on nothing (B minting from what came back to B), and a grant to anyone who already held a
  // link above it is void: to the delegator themselves, back round a chain (B→C→B), or to a
  // membership one of them holds.
  const { upstream, persons, memberships } = upstreamOf(grant, parent, above);
  if (above.upstream.includes(grant.provenance.grantedBy) || upstream.includes(grant.assignee)) return broken('self-derived', above.selfAssigned, above.legacy);
  if (grant.assigneeKind === 'membership' || (grant.assigneeKind === undefined && holdings)) {
    let held = membershipHeldBy(persons, grant.assignee, at, holdings);
    if (held === false) held = membershipHeldBy(persons, grant.assignee, grant.provenance.grantedAt, holdings);
    if (held === true) return broken('self-derived', above.selfAssigned, above.legacy);
    if (held !== false && !(grant.assigneeKind === undefined && held === 'no-holding-resolver')) {
      return broken(held, above.selfAssigned, above.legacy);
    }
  }
  // Who held the parent when this grant was given? (A holding proves only that.)
  const holder = holderCheck(parent, grant.provenance.grantedBy, grant.provenance.grantedAt, holdings);
  const legacy = above.legacy || holder.legacy;
  if ('reason' in holder) return broken(holder.reason, above.selfAssigned, legacy);
  const selfAssigned = above.selfAssigned || holder.selfAssigned;
  if (parent.revocation?.includeDelegated || !linkHolds(grant, parent, at)) return broken('chain', selfAssigned, legacy);
  // Fail closed on a cap that is not a whole number (stored data the write checks never saw).
  const maxDepth: unknown = parent.delegation!.attenuation!.maxDepth;
  if (typeof maxDepth !== 'number' || !Number.isInteger(maxDepth) || maxDepth < 1) return broken('chain', selfAssigned, legacy);
  const depthCap = Math.min(above.depthCap, maxDepth);
  if (!(depth <= depthCap)) return broken('chain', selfAssigned, legacy);
  const upstreamMemberships = holder.heldAsMembership && !memberships.includes(parent.assignee)
    ? [...memberships, parent.assignee]
    : memberships;
  return { holds: true, selfAssigned, legacy, inherited: [...above.inherited, ...parent.conditions], upstream, upstreamPersons: persons, upstreamMemberships, depth, depthCap };
}

/** Instants compare as times, never as strings (offsets differ); undefined stays undefined. */
const time = (value?: string) => (value === undefined ? undefined : Date.parse(value));

/**
 * Does `child` sit inside its parent's RECORD — the parent a delegable permit, the child's actions
 * within the attenuation, its target within the parent's, its `until` no later than the parent's?
 * (The parent's state — ended or not — is not part of it.)
 */
export function boundedByParent(child: AccessGrant, parent: AccessGrant): boolean {
  if (parent.effect !== 'permit') return false;
  if (!parent.delegation?.delegable || !parent.delegation.attenuation) return false;
  const bounds = parent.delegation.attenuation;
  if (!child.actions.every((action) => bounds.actions.includes(action))) return false;
  if (!selectorContains(parent.target, child.target)) return false;
  const parentUntil = time(parent.validity?.until);
  if (parentUntil !== undefined) {
    const childUntil = time(child.validity?.until);
    if (childUntil === undefined || !(childUntil <= parentUntil)) return false;
  }
  return true;
}

/** One link: the child sits inside the parent's record, and was granted while the parent was in force. */
function linkHolds(child: AccessGrant, parent: AccessGrant, at: string): boolean {
  if (!boundedByParent(child, parent)) return false;
  const parentFrom = time(parent.validity?.from);
  const parentUntil = time(parent.validity?.until);
  // …and nothing the parent gave is in force before the parent's own grant starts.
  if (parentFrom !== undefined && !(Date.parse(at) >= parentFrom)) return false;
  // An ended grant mints nothing: the child was granted while the parent was in force.
  const grantedAt = Date.parse(child.provenance.grantedAt);
  if (Number.isNaN(grantedAt)) return false;
  if (parentFrom !== undefined && !(grantedAt >= parentFrom)) return false;
  if (parentUntil !== undefined && !(grantedAt < parentUntil)) return false;
  if (parent.revocation && !(grantedAt < Date.parse(parent.revocation.revokedAt))) return false;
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
  private readonly assigneeHoldings = new Map<string, HoldingAnswer>();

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

  /**
   * The holdings this checker has fetched (after `load`). Checks per-(holder, assignee, kind) answers
   * first, then any full-assignee reverse lookup cached via `forAssignee` (filtered strictly to `holder`).
   */
  holdingLookup: HoldingLookup = (holder, assignee, kind) => {
    const exact = this.holdingAnswers.get(holdingKey(holder, assignee, kind));
    if (exact) return exact;
    if (kind !== undefined) {
      const byAssignee = this.assigneeHoldings.get(`${kind}::${assignee}`);
      if (byAssignee) {
        if ('failure' in byAssignee) return byAssignee;
        return {
          records: byAssignee.records.filter((h) => {
            try { return Boolean(h) && h.holder === holder; } catch { return false; }
          }),
        };
      }
    }
    return undefined;
  };

  /** Fetch every holding record of `assignee` once when `holdings.forAssignee` is available. */
  private async loadAssigneeHoldings(assignee: string, kind: AssigneeKind): Promise<boolean> {
    if (!this.holdings?.forAssignee) return false;
    const key = `${kind}::${assignee}`;
    if (this.assigneeHoldings.has(key)) return true;
    try {
      const records = await this.holdings.forAssignee({ assignee, kind });
      this.assigneeHoldings.set(key, Array.isArray(records) ? { records } : { failure: 'holding-resolver-failed' });
    } catch {
      this.assigneeHoldings.set(key, { failure: 'holding-resolver-failed' });
    }
    return true;
  }

  /** Read `grant`'s ancestors, and the holdings each link needs (each at most once). */
  async load(grant: AccessGrant): Promise<void> {
    const chain: AccessGrant[] = [grant];
    let current: AccessGrant = grant;
    for (let steps = 0; current.derivedFrom && steps <= MAX_DELEGATION_DEPTH; steps += 1) {
      const parentId: string = current.derivedFrom.grantId;
      if (!this.loaded.has(parentId)) this.loaded.set(parentId, await this.repository.grantById(parentId));
      const parent = this.loaded.get(parentId);
      if (!parent) break;
      await this.loadHoldings(parent, current.provenance.grantedBy);
      chain.push(parent);
      if (this.memo.has(parentId) || (parent.derivedFrom?.depth ?? 0) !== current.derivedFrom.depth - 1) break;
      current = parent;
    }
    // A derived grant to a membership: does anyone above it hold that membership? (Above a grant the
    // checker already judged, its recorded upstream stands in for the links not re-read.)
    const beyond = this.memo.get(chain[chain.length - 1]!.id)?.upstreamPersons ?? [];
    for (let index = 0; index < chain.length; index += 1) {
      const link = chain[index]!;
      if (!link.derivedFrom) continue;
      if (link.assigneeKind !== 'membership' && !(link.assigneeKind === undefined && this.holdings)) continue;
      if (await this.loadAssigneeHoldings(link.assignee, 'membership')) continue;
      const persons = new Set<string>(beyond);
      for (let above = index; above < chain.length; above += 1) {
        const upper = chain[above]!;
        if (upper.derivedFrom) persons.add(upper.provenance.grantedBy);
        if (above > index && personAssignee(upper)) persons.add(upper.assignee);
      }
      for (const person of persons) await this.loadHolding(person, link.assignee, 'membership');
    }
  }

  /** Fetch `holder`'s holdings of `assignee` (once per holder, assignee and kind). */
  private async loadHolding(holder: string, assignee: string, kind: AssigneeKind): Promise<void> {
    const key = holdingKey(holder, assignee, kind);
    if (this.holdingAnswers.has(key)) return;
    if (!this.holdings) {
      this.holdingAnswers.set(key, { failure: 'no-holding-resolver' });
      return;
    }
    try {
      const records = await this.holdings({ holder, assignee, kind });
      this.holdingAnswers.set(key, Array.isArray(records) ? { records } : { failure: 'holding-resolver-failed' });
    } catch {
      this.holdingAnswers.set(key, { failure: 'holding-resolver-failed' });
    }
  }

  /**
   * Is the acting principal someone who already held a link above this grant? True when the actor's
   * WebID is among `upstreamPersons`, a membership id it presents is among `upstreamMemberships`, or when a person in `upstreamPersons`
   * holds a membership the actor presents (an agent carrying that person's membership acts as them).
   * The answer comes from the identities the evaluator already uses, never from comparing names.
   * The membership check runs for a grant the actor reaches through a presented id (`assignee` is
   * not the actor's WebID): a grant addressed to the actor's own WebID is theirs. When it runs with
   * no holding resolver, it cannot be told: the failure is returned, and the grant does not count.
   */
  async isUpstream(
    verdict: DelegationVerdict,
    actorWebId: string,
    membershipIds: readonly string[],
    assignee?: string,
    assigneeKind?: AssigneeKind,
    grantedAt?: string,
  ): Promise<boolean | 'no-holding-resolver' | 'holding-resolver-failed'> {
    // Only people and memberships identify the actor. A group or role above is shared with others:
    // presenting it says nothing about who the actor is.
    const persons = verdict.upstreamPersons ?? [];
    const memberships = new Set(verdict.upstreamMemberships ?? []);
    if (persons.includes(actorWebId) || membershipIds.some((id) => memberships.has(id))) return true;
    if (assignee === actorWebId || persons.length === 0) return false;
    for (const membership of membershipIds) {
      // A typed grant's own assignee was either already checked as a membership along its chain
      // (`assigneeKind === 'membership'`) or is a shared group/role/post (`assigneeKind !== undefined`).
      // Only a legacy grant (`assigneeKind === undefined`) could target an unchecked membership.
      if (membership === assignee && assigneeKind !== undefined) continue;
      // When no holding resolver is configured, unrelated memberships alongside a grant that needed no
      // holdings cannot be checked for impersonation and should not break valid delegations.
      if (!this.holdings && !(assigneeKind === undefined && membership === assignee)) continue;
      const checkLegacyGrantedAt = assigneeKind === undefined && membership === assignee && Boolean(grantedAt);
      if (await this.loadAssigneeHoldings(membership, 'membership')) {
        let held = membershipHeldBy(persons, membership, this.at, this.holdingLookup);
        if (held === false && checkLegacyGrantedAt) held = membershipHeldBy(persons, membership, grantedAt!, this.holdingLookup);
        if (held !== false) return held;
        continue;
      }
      for (const person of persons) {
        await this.loadHolding(person, membership, 'membership');
        let held = membershipHeldBy([person], membership, this.at, this.holdingLookup);
        if (held === false && checkLegacyGrantedAt) held = membershipHeldBy([person], membership, grantedAt!, this.holdingLookup);
        if (held !== false) return held;
      }
    }
    return false;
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
    if (parent.assigneeKind === 'membership' && (await this.loadAssigneeHoldings(parent.assignee, 'membership'))) {
      return;
    }
    try {
      const records = await this.holdings({ holder: delegator, assignee: parent.assignee, kind: parent.assigneeKind });
      this.holdingAnswers.set(key, Array.isArray(records) ? { records } : { failure: 'holding-resolver-failed' });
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

/** Is the grant in force at `at`: not revoked, and inside its validity window? */
export function withinValidity(grant: AccessGrant, at: string): boolean {
  // A revoked grant is dead at ANY instant — even one inside its validity
  // window and even for evaluations dated before the revocation: history is
  // for audit, not for retroactive decisions.
  if (grant.revocation) return false;
  const now = Date.parse(at);
  if (grant.validity?.from && !(now >= Date.parse(grant.validity.from))) return false;
  if (grant.validity?.until && !(now < Date.parse(grant.validity.until))) return false;
  return true;
}
