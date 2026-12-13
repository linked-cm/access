/**
 * @_linked/access — the shared permission contract (plan-029 T7).
 *
 * ONE plain-data contract that the evaluator (T8), CN/EG enforcement (T9a),
 * frontend (T9b) and grant UI (T9c) all compile against. Everything here is
 * serializable JSON — no live shapes ever cross the EG/CN/frontend boundary
 * (the same rule the document contracts follow).
 *
 * Locked Stage-E decisions (Carlen, 2026-08-19 — plan-029 §8):
 *  1. Vocabulary: ODRL rules + CN selector extensions. A grant is an
 *     `odrl:Permission`; CN terms extend under the `cnacl:` namespace.
 *  2. Placement: portable app grants live in the app control/data plane, CN
 *     governance grants in Workspace CN. The exact graph is PROPOSED in
 *     `POLICY_PLACEMENT` below and FLAGGED FOR RENÉ — T9a enforcement must not
 *     land until he confirms it.
 *  3. Conditions: role/scope/class/instance/property grants evaluate in v1;
 *     boundary containment ships immediately after behind the same resolver
 *     interface (T8b); VC and on-chain resolvers later, same interface.
 *  4. Identity: the current dev WebID flows through `PermissionContext`
 *     unchanged; real webid.email/JWT verification replaces how the context is
 *     BUILT (T9d), never the contract itself.
 */

// ── Namespaces (decision 1) ──────────────────────────────────────────────────

export const ODRL = 'http://www.w3.org/ns/odrl/2/';
export const CNACL = 'https://data.create.now/access#';

/** ODRL terms this contract maps onto (kept minimal and closed). */
export const ODRL_TERMS = {
  Permission: `${ODRL}Permission`,
  Prohibition: `${ODRL}Prohibition`,
  action: `${ODRL}action`,
  target: `${ODRL}target`,
  assignee: `${ODRL}assignee`,
  constraint: `${ODRL}constraint`,
} as const;

// ── Actions (closed vocabulary, task 3) ──────────────────────────────────────

/**
 * The CLOSED action vocabulary. Namespaced `<capability>.<verb>` for capability
 * actions plus the CN governance verbs. Adding an action is a contract change,
 * not a string: `assertActionName` rejects anything else at every boundary.
 */
export const ACTION_NAMES = [
  // generic data-plane verbs (`data.aggregate` permits counts/rollups WITHOUT
  // implying instance reads — the aggregate-not-instance rule in the evaluator)
  'data.read', 'data.create', 'data.update', 'data.delete', 'data.aggregate',
  // Documents capability (T9b wires these to the studio surfaces)
  'documents.read', 'documents.ingest', 'documents.review', 'documents.map',
  'documents.commit', 'documents.remove', 'documents.invite',
  // governance (Workspace CN plane)
  'project.manage', 'project.members', 'capability.activate', 'grants.manage',
] as const;
export type ActionName = (typeof ACTION_NAMES)[number];

/** WAC/ODRL interop map — export/import only; internal code uses ActionName. */
export const ACTION_INTEROP: Partial<Record<ActionName, { odrl?: string; wac?: string }>> = {
  'data.read': { odrl: `${ODRL}read`, wac: 'http://www.w3.org/ns/auth/acl#Read' },
  'data.create': { odrl: `${ODRL}modify`, wac: 'http://www.w3.org/ns/auth/acl#Append' },
  'data.update': { odrl: `${ODRL}modify`, wac: 'http://www.w3.org/ns/auth/acl#Write' },
  'data.delete': { odrl: `${ODRL}delete`, wac: 'http://www.w3.org/ns/auth/acl#Write' },
  'documents.read': { odrl: `${ODRL}read` },
  'grants.manage': { wac: 'http://www.w3.org/ns/auth/acl#Control' },
};

export function assertActionName(value: string): asserts value is ActionName {
  if (!(ACTION_NAMES as readonly string[]).includes(value)) {
    throw new AccessContractError(`Unknown action name: ${value}`);
  }
}

// ── Selectors (what a grant targets) ─────────────────────────────────────────

export type AccessSelector =
  | { kind: 'workspace'; workspaceId: string }
  | { kind: 'project'; projectId: string }
  | { kind: 'capability'; projectId: string; capability: string }
  | { kind: 'class'; projectId: string; classIri: string }
  | { kind: 'instance'; projectId: string; instanceIri: string }
  | { kind: 'property'; projectId: string; classIri: string; propertyIri: string };
// Roles and posts are targeted as instances: `{kind: 'instance', projectId: <the app's project>,
// instanceIri: <the per-organization role or post IRI>}` (for example, who may assign it:
// `grants.manage` on that instance). Never target a role node shared across organizations: a grant
// on it would reach every organization that uses it.

const SELECTOR_KINDS = ['workspace', 'project', 'capability', 'class', 'instance', 'property'] as const;

// ── Conditions (decision 3) ──────────────────────────────────────────────────

/**
 * v1 evaluates `role` and `scope` inline. Everything else is addressed by a
 * RESOLVER ID behind one interface — `boundary` ships as T8b, `vc` and `chain`
 * later — so adding a condition kind never changes this contract.
 */
export type AccessCondition =
  | { kind: 'role'; role: 'owner' | 'admin' | 'member' | 'viewer' }
  | { kind: 'scope'; selector: AccessSelector }
  | { kind: 'resolver'; resolver: 'boundary' | 'vc' | 'chain'; config: Record<string, unknown> };

// ── Validity & delegation ────────────────────────────────────────────────────

export interface AccessValidity {
  /** ISO instants; open-ended sides omitted. `from` must precede `until`. */
  from?: string;
  until?: string;
}

/**
 * Delegation: may whoever holds this grant re-grant it? A grant derived from it (`derivedFrom`)
 * is checked against this grant's RECORD along the whole chain, when it is written and at every
 * evaluation: its actions within `attenuation.actions`, its target within this target, its depth
 * within the smallest `maxDepth` above, its `until` no later than this `until` (bounded when it is
 * created; it is not voided later when this grant ends), granted while this grant was in force,
 * and by whoever held this grant then (see `AssigneeKind`).
 */
export interface AccessDelegation {
  /** May the holder re-grant? A boolean. Attenuation bounds are REQUIRED when true. */
  delegable: boolean;
  /** The most a re-grant may carry — never more than the parent grant. `maxDepth` is an integer >= 1. */
  attenuation?: { actions: ActionName[]; maxDepth: number };
}

// ── Holders (who holds a grant, and who may derive from it) ──────────────────

/**
 * What a grant's `assignee` IRI is, which decides who HOLDS the grant — and so who may derive a
 * grant from it (`provenance.grantedBy` must be a holder at the child's `grantedAt`):
 *
 * - `person` — a WebID; the holder is that person.
 * - `membership` — an org:Membership; the holder is its member while it is in force.
 * - `role` — an org:Role of one organization; the holders are the members of memberships in that role.
 * - `post` — an org:Post; the holder is whoever holds the post.
 * - `group` — an organization, team or unit; the holders are its members.
 *
 * For every kind but `person`, the app answers holding records (`Holding`) of that kind naming that
 * IRI. Required on every new grant, and fixed once written. Grants written before it existed have
 * none: a grant derived from one counts if `grantedBy` IS the assignee, or through a record naming
 * exactly that IRI, and the decision marks it `legacy`.
 *
 * The package cannot tell a WebID from any other IRI, so a host MUST set `provenance.grantedBy` from
 * the authenticated actor, never from client input.
 */
export type AssigneeKind = 'person' | 'membership' | 'role' | 'post' | 'group';
export const ASSIGNEE_KINDS: readonly AssigneeKind[] = ['person', 'membership', 'role', 'post', 'group'];

/**
 * "This person held that membership or post, from … until …", as the APP records it (memberships
 * and posts live in the app's own graph, e.g. W3C ORG). The package never stores these: a host
 * supplies them through a holding resolver, and they are trusted as the app's word — the package
 * checks their dates and revocation, not who issued them.
 */
export interface Holding {
  /** The person (WebID). */
  holder: string;
  /** What is held, as a grant's `assigneeKind` names it. */
  kind: Exclude<AssigneeKind, 'person'>;
  /** The membership, role, post or group IRI that is held — what a grant's `assignee` would be. */
  held: string;
  /** The organization, team or unit the membership or post is in. */
  organization?: string;
  /** A membership's org:Role. */
  role?: string;
  /** When it is held: from (inclusive) until (exclusive, open when absent). */
  interval: { from: string; until?: string };
  issuedBy: string;
  issuedAt: string;
  /**
   * The holder assigned it to themselves. Counted, and reported on the decision. Must be a boolean:
   * a record with anything else is malformed and does not count.
   */
  selfAssigned: boolean;
  /** Ended early; the record stays. */
  revocation?: { revokedBy: string; revokedAt: string };
}

// ── Grants ───────────────────────────────────────────────────────────────────

/** Provenance mirrors the document activity model: who, when, on what basis. */
export interface AccessProvenance {
  grantedBy: string;
  /**
   * When the grant was created (an ISO instant with `Z` or an offset). The caller's value is stored as
   * given, never rewritten, but `put()` refuses a NEW grant whose `grantedAt` is not within
   * `CLOCK_SKEW_MS` of the repository's clock: a grant cannot be backdated or future-dated.
   */
  grantedAt: string;
  /** e.g. a membership IRI (reified org:Membership is the membership model). */
  basis?: string;
  /**
   * Display HINT for the assignee, never identity: e.g. the email an invite
   * was typed as, kept so a person who has never signed in still renders as
   * something human. Real names come from the profile store at read time and
   * always win over this.
   */
  assigneeLabel?: string;
  /**
   * Who last changed the grant, and when (an ISO instant with `Z` or an offset). Set by the host from
   * the authenticated actor on every write that changes an existing grant; `grantedBy`/`grantedAt`
   * keep saying who created it. Each revision's `revisedAt` is no earlier than the one before (or
   * than `grantedAt`), and within `CLOCK_SKEW_MS` of the repository's clock.
   */
  revisedBy?: string;
  revisedAt?: string;
}

export interface AccessRevocation {
  revokedBy: string;
  /**
   * An ISO instant with `Z` or an offset, within `CLOCK_SKEW_MS` of the repository's clock when it is
   * first recorded: a backdated revocation would void grants derived before it was really made. Once
   * stored it stays: sending the revocation again, or widening it with `includeDelegated`, keeps it.
   */
  revokedAt: string;
  /** Also void every grant derived from this one, transitively. Default: they stand on their own. */
  includeDelegated?: boolean;
}

export interface AccessGrant {
  id: string;
  /** odrl:Permission (allow) or odrl:Prohibition (deny; deny wins on tie). */
  effect: 'permit' | 'prohibit';
  assignee: string;
  actions: ActionName[];
  target: AccessSelector;
  conditions: AccessCondition[];
  validity?: AccessValidity;
  delegation?: AccessDelegation;
  /** What `assignee` is (see `AssigneeKind`). Required when a grant is first written. */
  assigneeKind?: AssigneeKind;
  provenance: AccessProvenance;
  /**
   * Present on RE-GRANTED (delegated) grants: the parent grant and this grant's
   * depth in the delegation chain — exactly the parent's depth + 1 (a root has
   * no `derivedFrom` and depth 0). Set once: it never changes after the grant
   * is created. The evaluator enforces every ancestor's record at EVALUATION
   * time (effect, attenuation, the smallest `maxDepth` above, conditions,
   * `provenance.grantedAt` falling while the parent was in force, and
   * `provenance.grantedBy` holding the parent then), so a stored-but-overbroad
   * delegation still never grants anything. A derived grant stands on its own:
   * when its parent ends later, it keeps working (see `revocation`). After it is
   * created it may only NARROW (fewer actions, a narrower target, a shorter
   * window, more conditions, less delegation), whether or not its ancestors
   * have ended. A derived grant is always a `permit`: a delegate can pass
   * access on, never block someone. `put()` refuses a derived `prohibit`, and
   * one found in stored data denies nothing and permits nothing (the decision
   * lists it under `delegations` with the reason `derived-prohibit`).
   * A derived grant that was already delegable when its parent
   * ended keeps its own delegation right, within its own record, and can
   * still grant onward.
   */
  derivedFrom?: { grantId: string; depth: number };
  /**
   * T9c: revocation is an EVENT, not a hard delete — the grant stays in the
   * store (history keeps actor + time) but never evaluates again.
   *
   * Final: a revoked grant is never written again (re-grant under a new id).
   * Grants derived from it BEFORE the revocation are NOT voided by default:
   * they stand on their own, still bounded by this grant's record (a manager
   * leaving a position does not strip what they gave people whose own position
   * did not change). An ended grant mints nothing new: a grant derived after
   * the revocation (or after `validity.until`) never holds.
   * `includeDelegated: true` voids every grant derived from this one, at any
   * depth — for compromise or misuse.
   */
  revocation?: AccessRevocation;
  /** Monotonic per policy dataset; part of every cache key and decision. */
  policyVersion: number;
}

// ── PermissionContext & decisions (task 4) ───────────────────────────────────

/** Fully serializable — built by the host (dev identity now, JWT via T9d). */
export interface PermissionContext {
  actorWebId: string;
  workspaceId?: string;
  projectId?: string;
  branchId?: string;
  /** Reified org:Membership summaries the host already resolved. */
  memberships: Array<{ id: string; role: string; scope: AccessSelector }>;
  capabilityActivations: string[];
}

export interface AccessRequest {
  context: PermissionContext;
  action: ActionName;
  target: AccessSelector;
}

export interface AccessDecision {
  allowed: boolean;
  action: ActionName;
  target: AccessSelector;
  /** Every grant that matched, permit or prohibit — the audit trail. */
  matchedGrantIds: string[];
  /**
   * Resolver conditions that could not be evaluated (kept, never guessed): no resolver, one that
   * threw, or one that answered anything but `true` or `false`. A grant is listed only when none of
   * its conditions is known to fail (such a grant is simply out, whatever else could not be checked).
   * So a `permit` listed here granted nothing, and a `prohibit` listed here DENIED the request (a deny
   * that cannot be checked is not lifted), though it is not among `matchedGrantIds`.
   */
  unresolvedConditions: Array<{ grantId: string; resolver: string }>;
  /**
   * Every DERIVED grant that matched the request before its delegation was checked: whether its
   * chain held, why not, and whether it rests on a self-assigned holding (apps may apply stricter
   * rules to those). Decision records are server-side: they name grants, holders and why access
   * failed, so do not return them to clients unfiltered.
   */
  delegations?: DelegationOutcome[];
  policyVersion: number;
  decidedAt: string;
}

/** Why a delegation chain did not hold. */
export type DelegationFailure =
  /** The chain's records: a missing or ended parent, effect, bounds, depth, a cascading revocation. */
  | 'chain'
  /** Nobody who held the parent at `grantedAt` derived it (`grantedBy` is not a holder). */
  | 'not-holder'
  /** The parent is held through memberships or posts, and no holding resolver is registered. */
  | 'no-holding-resolver'
  /** The holding resolver failed. */
  | 'holding-resolver-failed'
  /**
   * The derived grant is a `prohibit`. Derived grants are permit-only, so it is ignored: it denies
   * nothing (and permits nothing). Only a root grant can prohibit.
   */
  | 'derived-prohibit'
  /**
   * The grant routes access back up its chain: its assignee (or, in a decision, the actor) already held
   * a link above it — an ancestor's assignee or any link's `grantedBy`, at any depth, or a person among
   * them holds the membership it names — or its delegator got the parent back that way. Revoking a
   * holder's grant removes the holder's access, so nothing they derived ever counts for them.
   */
  | 'self-derived';

export interface DelegationOutcome {
  grantId: string;
  holds: boolean;
  reason?: DelegationFailure;
  /** Some link of the chain rests on a holding its holder assigned to themselves. */
  selfAssigned: boolean;
  /** Some link of the chain rests on a parent written before `assigneeKind` (checked more loosely). */
  legacy?: boolean;
}

export interface AuthorizationEvaluationService {
  evaluate(request: AccessRequest): Promise<AccessDecision>;
}

// ── Cache contract (task 6) ──────────────────────────────────────────────────

/**
 * Decisions cache under (actor, action, canonical target, policyVersion). Any
 * policy write bumps the dataset's version, invalidating every cached decision
 * at once; grant validity windows additionally bound each entry's TTL.
 */
export function decisionCacheKey(request: AccessRequest, policyVersion: number): string {
  const base = [request.context.actorWebId, request.action, canonicalSelector(request.target), policyVersion].join('|');
  if (request.context.memberships.length === 0) return base;
  const memberships = request.context.memberships
    .map((m) => `${m.id}:${m.role}:${canonicalSelector(m.scope)}`)
    .sort()
    .join(',');
  return `${base}|${memberships}`;
}

/**
 * The earliest `validity.until` after `now` (as written on the grant), or undefined when no grant
 * bounds the entry. Instants compare as times, never as strings (offsets differ). Fail closed: when
 * `now` or any `until` is not a date, the answer is `now` — the entry expires at once.
 */
export function cacheExpiry(grants: AccessGrant[], now: string): string | undefined {
  const at = Date.parse(now);
  if (Number.isNaN(at)) return now;
  let earliest: { until: string; time: number } | undefined;
  for (const grant of grants) {
    const until = grant.validity?.until;
    if (until === undefined) continue;
    const time = typeof until === 'string' ? Date.parse(until) : Number.NaN;
    if (Number.isNaN(time)) return now;
    if (time > at && (!earliest || time < earliest.time)) earliest = { until, time };
  }
  return earliest?.until;
}

// ── Serialization & validation ───────────────────────────────────────────────

export class AccessContractError extends Error {}

/** An ISO 8601 instant with a date, a time and `Z` or an offset — anything else is not a date here. */
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;

/**
 * The instant's time, or NaN when it is not an ISO instant with `Z` or an offset. A date without a
 * zone is not an instant: what it means would depend on the time zone of the host that reads it.
 */
export function instantTime(value: unknown): number {
  return typeof value === 'string' && INSTANT.test(value) ? Date.parse(value) : Number.NaN;
}

export function canonicalSelector(selector: AccessSelector): string {
  switch (selector.kind) {
    case 'workspace': return `workspace:${selector.workspaceId}`;
    case 'project': return `project:${selector.projectId}`;
    case 'capability': return `capability:${selector.projectId}#${selector.capability}`;
    case 'class': return `class:${selector.projectId}#${selector.classIri}`;
    case 'instance': return `instance:${selector.projectId}#${selector.instanceIri}`;
    case 'property': return `property:${selector.projectId}#${selector.classIri}#${selector.propertyIri}`;
  }
}

function assertSelector(value: unknown, path: string): asserts value is AccessSelector {
  const selector = value as AccessSelector;
  if (!selector || typeof selector !== 'object' || !(SELECTOR_KINDS as readonly string[]).includes((selector as { kind?: string }).kind ?? '')) {
    throw new AccessContractError(`${path}: unknown selector kind`);
  }
  const required: Record<AccessSelector['kind'], string[]> = {
    workspace: ['workspaceId'], project: ['projectId'], capability: ['projectId', 'capability'],
    class: ['projectId', 'classIri'], instance: ['projectId', 'instanceIri'], property: ['projectId', 'classIri', 'propertyIri'],
  };
  for (const field of required[selector.kind]) {
    if (typeof (selector as unknown as Record<string, unknown>)[field] !== 'string' || !(selector as unknown as Record<string, string>)[field]) {
      throw new AccessContractError(`${path}: selector '${selector.kind}' requires ${field}`);
    }
  }
}

export function assertAccessGrant(value: unknown): asserts value is AccessGrant {
  const grant = value as AccessGrant;
  if (!grant || typeof grant !== 'object') throw new AccessContractError('grant is not an object');
  if (typeof grant.id !== 'string' || !grant.id) throw new AccessContractError('grant.id is required and must be a string');
  if (grant.effect !== 'permit' && grant.effect !== 'prohibit') throw new AccessContractError(`grant.effect must be permit|prohibit`);
  if (typeof grant.assignee !== 'string' || !grant.assignee) throw new AccessContractError('grant.assignee is required and must be a string');
  if (!Array.isArray(grant.actions) || grant.actions.length === 0) throw new AccessContractError('grant.actions must be non-empty');
  for (const action of grant.actions) assertActionName(action);
  assertSelector(grant.target, 'grant.target');
  // Required, as the type says: a grant without conditions says so with an empty list.
  if (!Array.isArray(grant.conditions)) throw new AccessContractError('grant.conditions must be an array (empty when there are none)');
  for (const [index, condition] of grant.conditions.entries()) {
    if (!condition || typeof condition !== 'object') throw new AccessContractError(`grant.conditions[${index}]: unknown condition kind`);
    if (condition.kind === 'scope') assertSelector(condition.selector, `grant.conditions[${index}].selector`);
    else if (condition.kind === 'role') { if (!['owner', 'admin', 'member', 'viewer'].includes(condition.role)) throw new AccessContractError(`grant.conditions[${index}]: unknown role`); }
    else if (condition.kind === 'resolver') { if (!['boundary', 'vc', 'chain'].includes(condition.resolver)) throw new AccessContractError(`grant.conditions[${index}]: unknown resolver`); }
    else throw new AccessContractError(`grant.conditions[${index}]: unknown condition kind`);
  }
  if (grant.assigneeKind !== undefined && !ASSIGNEE_KINDS.includes(grant.assigneeKind)) {
    throw new AccessContractError(`grant.assigneeKind must be one of ${ASSIGNEE_KINDS.join(', ')}`);
  }
  if (grant.revocation) {
    if (!grant.revocation.revokedBy || Number.isNaN(instantTime(grant.revocation.revokedAt))) {
      throw new AccessContractError('grant.revocation requires revokedBy and a revokedAt that is an ISO instant with Z or an offset');
    }
    if (grant.revocation.includeDelegated !== undefined && typeof grant.revocation.includeDelegated !== 'boolean') {
      throw new AccessContractError('grant.revocation.includeDelegated must be a boolean');
    }
  }
  if (grant.validity) {
    const { from, until } = grant.validity;
    for (const bound of [from, until]) if (bound !== undefined && Number.isNaN(instantTime(bound))) throw new AccessContractError('grant.validity bounds must be ISO instants with Z or an offset');
    // As instants, never as strings: offsets differ.
    if (from !== undefined && until !== undefined && !(instantTime(from) < instantTime(until))) throw new AccessContractError('grant.validity.from must precede until');
  }
  if (grant.delegation !== undefined && (grant.delegation === null || typeof grant.delegation !== 'object' || typeof grant.delegation.delegable !== 'boolean')) {
    throw new AccessContractError('grant.delegation.delegable must be a boolean');
  }
  if (grant.delegation?.delegable) {
    const attenuation = grant.delegation.attenuation;
    // Delegation without bounds is unbounded re-granting — never valid. A depth that is not a whole
    // number (a string, NaN, Infinity) would lift the cap for everything below.
    if (!attenuation || typeof attenuation !== 'object' || !Array.isArray(attenuation.actions) || attenuation.actions.length === 0
      || !Number.isInteger(attenuation.maxDepth) || attenuation.maxDepth < 1) {
      throw new AccessContractError('delegable grants require attenuation bounds (actions + an integer maxDepth >= 1)');
    }
    for (const action of attenuation.actions) {
      assertActionName(action);
      if (!grant.actions.includes(action)) throw new AccessContractError(`attenuation action '${action}' exceeds the grant's own actions`);
    }
  }
  if (grant.derivedFrom !== undefined) {
    const origin = grant.derivedFrom;
    if (origin === null || typeof origin !== 'object' || typeof origin.grantId !== 'string' || !origin.grantId || !Number.isInteger(origin.depth) || origin.depth < 1) {
      throw new AccessContractError('grant.derivedFrom requires grantId and an integer depth >= 1');
    }
  }
  if (!grant.provenance?.grantedBy || !grant.provenance?.grantedAt) throw new AccessContractError('grant.provenance.grantedBy/grantedAt are required');
  // Every date is an instant with a zone, on write and on read: no decision may depend on the host's time zone.
  for (const [name, value] of [['grantedAt', grant.provenance.grantedAt], ['revisedAt', grant.provenance.revisedAt]] as const) {
    if (value !== undefined && Number.isNaN(instantTime(value))) throw new AccessContractError(`grant.provenance.${name} must be an ISO instant with Z or an offset`);
  }
  if (!Number.isInteger(grant.policyVersion) || grant.policyVersion < 0) throw new AccessContractError('grant.policyVersion must be a non-negative integer');
}

export function serializeGrant(grant: AccessGrant): string {
  assertAccessGrant(grant);
  return JSON.stringify(grant);
}

/**
 * The grant as it is stored: the plain-JSON copy of `value`, validated. Repositories check and store
 * THIS, never the caller's object, so what is checked is what is written — a `toJSON`, a `Date` or
 * any other value that serializes differently from how it reads cannot slip past a check. A value
 * that is not serializable is not a grant.
 */
export function storedForm(value: unknown): AccessGrant {
  let json: string | undefined;
  try { json = JSON.stringify(value); } catch { json = undefined; }
  if (typeof json !== 'string') throw new AccessContractError('grant is not serializable JSON');
  return deserializeGrant(json);
}

export function deserializeGrant(json: string): AccessGrant {
  let parsed: unknown;
  try { parsed = JSON.parse(json); } catch { throw new AccessContractError('grant JSON is malformed'); }
  assertAccessGrant(parsed);
  return parsed;
}

// ── Policy placement (decision 2 — PROPOSAL, flagged for René) ───────────────

/**
 * PROPOSED placement — NOT final until René confirms (Stage-E decision 2):
 *  - Portable app grants: `{appDataset}` graph `https://data.create.now/access`
 *    — travels with the app on eject, EG reads it directly.
 *  - CN governance grants: Workspace CN (cn-main) same graph IRI, so one
 *    reader; the EG snapshot is the UNION with app grants shadowing nothing
 *    (governance is additive, deny still wins).
 *  - The EG receives `{ policyVersion, grants }` as serialized JSON at spawn
 *    plus on every version bump — never live shapes.
 */
export const POLICY_PLACEMENT = {
  status: 'proposed-for-rene' as const,
  appGraph: 'https://data.create.now/access',
  governanceDataset: 'cn-main',
  egSnapshot: 'serialized-json-union',
};
