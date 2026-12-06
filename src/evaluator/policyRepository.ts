/**
 * Policy repository port (plan-029 T8 task 6). The evaluator depends on THIS,
 * never on storage: CN, the EG and tests each bring an adapter. The in-memory
 * adapter below is both the test double and the EG's snapshot holder (the EG
 * receives `{ policyVersion, grants }` as serialized JSON — decision 2).
 */
import { type AccessGrant, type AccessRevocation, assertAccessGrant, deserializeGrant } from '../contracts/access.js';
import {
  boundedByParent, DelegationChecker, delegationVerdict, holderCheck, type HoldingLookup, type HoldingResolver, instantTime,
  selectorContains,
} from './evaluator.js';

/**
 * A grant store that could not be read.
 *
 * Grants are an AUTHORIZATION INPUT. An adapter that cannot read them knows
 * nothing about the actor — which is not the same as knowing the actor holds
 * no grants, and must never be reported as the latter. Every adapter raises
 * this instead of returning `[]`, so the caller can render "policy
 * unavailable" rather than a successful denial (or, where a fallback exists,
 * an unintended permit).
 *
 * The policy VERSION is deliberately not covered by this: it is a
 * cache-invalidation counter that no decision depends on, and
 * `policyVersion()` stays tolerant of a failed read.
 */
export class PolicyReadError extends Error {
  constructor(message: string, readonly cause?: unknown) {
    super(message);
    this.name = 'PolicyReadError';
  }
}

/**
 * A hard delete refused because live grants were derived from the grant: deleting it would remove
 * the record that bounds them. Revoke it as an event instead (it keeps the record), or deal with the
 * grants listed in `grantIds` first.
 */
export class DelegatedGrantsError extends Error {
  constructor(readonly grantId: string, readonly grantIds: string[]) {
    super(`[access] grant ${grantId} cannot be deleted: grants were derived from it (${grantIds.join(', ')})`);
    this.name = 'DelegatedGrantsError';
  }
}

/** Why a write was refused. */
export type GrantWriteRefusal =
  /** The grant is revoked: a revocation is final; write a new grant under a new id. */
  | 'revoked'
  /** `derivedFrom` differs from the stored grant's: a grant's origin never changes. */
  | 'derivation-changed'
  /** A new derived grant whose parent cannot hand it on now (ended, prohibit, bounds, chain, holder). */
  | 'delegation-invalid'
  /** A new grant without `assigneeKind`. */
  | 'assignee-kind-missing'
  /** A change to who holds the grant or where it came from (a different holder means a new grant). */
  | 'immutable-changed'
  /** A new grant under an id that other grants already name as their parent. */
  | 'id-in-use'
  /** A date that is not an ISO instant with `Z` or an offset. */
  | 'invalid-instant'
  /** A change that widens a derived grant: after creation it may only narrow. */
  | 'widening-refused'
  /** A change to an existing grant without `provenance.revisedBy`/`revisedAt`, or going back in time. */
  | 'revision-unattributed'
  /** A `revisedAt` (or a new grant's `grantedAt`) beyond the repository's clock plus `CLOCK_SKEW_MS`. */
  | 'revision-in-future'
  /** The grant kept changing under the write; nothing was written. */
  | 'conflict';

/** A write the repository refused; nothing was written. */
export class GrantWriteError extends Error {
  constructor(readonly code: GrantWriteRefusal, readonly grantId: string, message: string) {
    super(`[access] ${message}`);
    this.name = 'GrantWriteError';
  }
}

/** A hard delete refused because the grant is revoked: its revocation is history and stays. */
export function revokedIsHistory(grantId: string): GrantWriteError {
  return new GrantWriteError('revoked', grantId, `grant ${grantId} is revoked; its record stays as history and is not deleted`);
}

/** Options shared by the shipped repositories. */
export interface PolicyRepositoryOptions {
  /** The repository's own clock (ISO instants) for write-time checks; never the caller's data. */
  clock?: () => string;
  /** Where memberships and posts come from, for the holder check of new derived grants. */
  holdings?: HoldingResolver;
}

/**
 * The revocation a grant should carry after `revocation` is applied, or undefined when nothing
 * changes: an unrevoked grant takes it; a plainly revoked grant only widens to `includeDelegated`
 * (keeping its original who/when); anything else stays as it is.
 */
export function revocationAfter(grant: AccessGrant, revocation: AccessRevocation): AccessRevocation | undefined {
  if (!grant.revocation) {
    return {
      revokedBy: revocation.revokedBy,
      revokedAt: revocation.revokedAt,
      ...(revocation.includeDelegated ? { includeDelegated: true } : {}),
    };
  }
  if (revocation.includeDelegated && !grant.revocation.includeDelegated) return { ...grant.revocation, includeDelegated: true };
  return undefined;
}

const systemClock = () => new Date().toISOString();

/** How far ahead of the repository's clock a write may date itself (clock skew between hosts). */
export const CLOCK_SKEW_MS = 5 * 60 * 1000;

/** Has the grant ended at `now` — revoked, or outside its validity window? Unreadable dates: ended. */
function endedAt(grant: AccessGrant, now: string): boolean {
  if (grant.revocation) return true;
  const at = Date.parse(now);
  if (grant.validity?.from && !(at >= Date.parse(grant.validity.from))) return true;
  return Boolean(grant.validity?.until && !(at < Date.parse(grant.validity.until)));
}

/** The grant's dates that are not ISO instants with `Z` or an offset. */
function nonInstants(grant: AccessGrant): string[] {
  const dates: Array<[string, string | undefined]> = [
    ['validity.from', grant.validity?.from],
    ['validity.until', grant.validity?.until],
    ['provenance.grantedAt', grant.provenance.grantedAt],
    ['revocation.revokedAt', grant.revocation?.revokedAt],
    ['provenance.revisedAt', grant.provenance.revisedAt],
  ];
  return dates.filter(([, value]) => value !== undefined && Number.isNaN(instantTime(value))).map(([name]) => name);
}

/** JSON with sorted keys, so equal values compare equal whatever order their keys were written in. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).filter((key) => (value as Record<string, unknown>)[key] !== undefined).sort()
      .map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/** What a change would widen on a grant (empty when it only narrows or keeps). */
function widenedFields(existing: AccessGrant, grant: AccessGrant): string[] {
  const widened: string[] = [];
  if (!grant.actions.every((action) => existing.actions.includes(action))) widened.push('actions');
  if (!selectorContains(existing.target, grant.target)) widened.push('target');
  if (existing.effect === 'prohibit' && grant.effect === 'permit') widened.push('effect');
  const oldFrom = Date.parse(existing.validity?.from ?? '');
  const newFrom = Date.parse(grant.validity?.from ?? '');
  if (existing.validity?.from !== undefined && !(newFrom >= oldFrom)) widened.push('validity.from');
  const oldUntil = Date.parse(existing.validity?.until ?? '');
  const newUntil = Date.parse(grant.validity?.until ?? '');
  if (existing.validity?.until !== undefined && !(newUntil <= oldUntil)) widened.push('validity.until');
  const kept = new Set(grant.conditions.map(canonical));
  if (!existing.conditions.every((condition) => kept.has(canonical(condition)))) widened.push('conditions');
  const before = existing.delegation?.delegable ? existing.delegation.attenuation : undefined;
  const after = grant.delegation?.delegable ? grant.delegation.attenuation : undefined;
  if (after) {
    if (!before) widened.push('delegation');
    else {
      if (after.maxDepth > before.maxDepth) widened.push('delegation.maxDepth');
      if (!after.actions.every((action) => before.actions.includes(action))) widened.push('delegation.actions');
    }
  }
  return widened;
}

/** Does `grant` change anything on `existing`, apart from who revised it and when? */
function changesAnything(existing: AccessGrant, grant: AccessGrant): boolean {
  const unrevised = (value: AccessGrant) => ({ ...value, provenance: { ...value.provenance, revisedBy: undefined, revisedAt: undefined } });
  return canonical(unrevised(existing)) !== canonical(unrevised(grant));
}

/** Who holds a grant and where it came from: fixed once the grant exists. */
function changedIdentity(existing: AccessGrant, grant: AccessGrant): string[] {
  const changed: string[] = [];
  if (existing.assignee !== grant.assignee) changed.push('assignee');
  // A grant written before assigneeKind may be given one; a kind it has never changes.
  if (existing.assigneeKind !== undefined && existing.assigneeKind !== grant.assigneeKind) changed.push('assigneeKind');
  if (existing.provenance.grantedBy !== grant.provenance.grantedBy) changed.push('provenance.grantedBy');
  if (existing.provenance.grantedAt !== grant.provenance.grantedAt) changed.push('provenance.grantedAt');
  return changed;
}

/**
 * Why `grant` may not be written over `existing` (the stored grant with its id, if any), or
 * undefined when it may. `lookup` must already hold the new grant's ancestors; `now` is the
 * repository's clock, never the caller's `grantedAt`.
 *
 * - Dates are ISO instants with `Z` or an offset.
 * - A revoked grant is final.
 * - Who holds a grant and where it came from never change once it exists: `assignee`,
 *   `assigneeKind` (one may be added to a grant written before it), `provenance.grantedBy`,
 *   `provenance.grantedAt` and `derivedFrom`. A different holder means a new grant.
 * - A derived grant only NARROWS after it is created (`widenedFields`), whether or not its ancestors
 *   have ended, and still sits inside its parent's record. A root grant is the app's to change.
 * - Every change to an existing grant names who made it and when (`provenance.revisedBy`/`revisedAt`),
 *   and `revisedAt` never goes back.
 * - A NEW grant says what its assignee is (`assigneeKind`), and may not take an id that other grants
 *   name as their parent (`referenced`): re-creating a deleted parent would revive its chain.
 * - A NEW derived grant needs a parent that is in force now, a delegator who holds it now (by the
 *   holdings `holdings` has fetched), and a chain that holds: an ended grant mints nothing, and a
 *   prohibit is nobody's parent.
 */
export function grantWriteRefusal(
  grant: AccessGrant,
  existing: AccessGrant | undefined,
  lookup: (grantId: string) => AccessGrant | undefined,
  now: string,
  holdings?: HoldingLookup,
  referenced = false,
): GrantWriteError | undefined {
  const badDates = nonInstants(grant);
  if (badDates.length > 0) {
    return new GrantWriteError('invalid-instant', grant.id, `grant ${grant.id}: ${badDates.join(', ')} must be ISO instants with Z or an offset`);
  }
  // A write may not date itself in the future: one revision dated 2999 would lock the grant.
  const latest = Date.parse(now) + CLOCK_SKEW_MS;
  const futureDated = [
    ...(grant.provenance.revisedAt !== undefined && grant.provenance.revisedAt !== existing?.provenance.revisedAt ? [['provenance.revisedAt', grant.provenance.revisedAt]] : []),
    ...(!existing ? [['provenance.grantedAt', grant.provenance.grantedAt]] : []),
  ].filter(([, value]) => !(Date.parse(value) <= latest));
  if (futureDated.length > 0) {
    return new GrantWriteError('revision-in-future', grant.id, `grant ${grant.id}: ${futureDated.map(([field]) => field).join(', ')} is later than the repository's clock`);
  }
  if (existing?.revocation) {
    return new GrantWriteError('revoked', grant.id, `grant ${grant.id} is revoked; a revocation is final, so write a new grant under a new id`);
  }
  if (existing && JSON.stringify(existing.derivedFrom ?? null) !== JSON.stringify(grant.derivedFrom ?? null)) {
    return new GrantWriteError('derivation-changed', grant.id, `grant ${grant.id}: derivedFrom cannot change after the grant is created`);
  }
  const changed = existing ? changedIdentity(existing, grant) : [];
  if (changed.length > 0) {
    return new GrantWriteError('immutable-changed', grant.id, `grant ${grant.id}: ${changed.join(', ')} cannot change; a different holder or origin is a new grant`);
  }
  if (existing?.derivedFrom) {
    const widened = widenedFields(existing, grant);
    if (widened.length > 0) {
      return new GrantWriteError('widening-refused', grant.id, `grant ${grant.id} is derived, so it may only narrow; this widens ${widened.join(', ')}`);
    }
    const parent = lookup(existing.derivedFrom.grantId);
    if (!parent || !boundedByParent(grant, parent)) {
      return new GrantWriteError('delegation-invalid', grant.id, `grant ${grant.id} is outside its parent's record`);
    }
  }
  if (existing) {
    const revisedAt = grant.provenance.revisedAt;
    if (changesAnything(existing, grant) && (!grant.provenance.revisedBy || !revisedAt)) {
      return new GrantWriteError('revision-unattributed', grant.id, `grant ${grant.id}: a change needs provenance.revisedBy and revisedAt (the authenticated actor and the time)`);
    }
    const floor = existing.provenance.revisedAt ?? existing.provenance.grantedAt;
    if (revisedAt !== undefined && !(Date.parse(revisedAt) >= Date.parse(floor))) {
      return new GrantWriteError('revision-unattributed', grant.id, `grant ${grant.id}: revisedAt ${revisedAt} is earlier than ${floor}`);
    }
  }
  if (!existing && !grant.assigneeKind) {
    return new GrantWriteError('assignee-kind-missing', grant.id, `grant ${grant.id}: a new grant needs assigneeKind (person, membership, role, post or group)`);
  }
  if (!existing && referenced) {
    return new GrantWriteError('id-in-use', grant.id, `grant ${grant.id}: other grants name this id as their parent, so it cannot be reused`);
  }
  if (!existing && grant.derivedFrom) {
    const parent = lookup(grant.derivedFrom.grantId);
    if (!parent || endedAt(parent, now)) {
      return new GrantWriteError('delegation-invalid', grant.id, `grant ${grant.id}: its parent ${grant.derivedFrom.grantId} is missing or not in force, so it cannot hand anything on`);
    }
    // The repository's clock, not the caller's grantedAt: the delegator must hold the parent now.
    if (!holderCheck(parent, grant.provenance.grantedBy, now, holdings).holds) {
      return new GrantWriteError('delegation-invalid', grant.id, `grant ${grant.id}: ${grant.provenance.grantedBy} does not hold its parent ${parent.id} now`);
    }
    if (!delegationVerdict(grant, lookup, now, new Map(), holdings).holds) {
      return new GrantWriteError('delegation-invalid', grant.id, `grant ${grant.id} is outside what its delegation chain allows (effect, bounds, depth or validity)`);
    }
  }
  return undefined;
}


export interface PolicyRepository {
  /** Every grant that could bear on the actor (direct + membership-derived). */
  grantsForActor(actorWebId: string, membershipIds: string[]): Promise<AccessGrant[]>;
  /** Parent lookup for delegation-attenuation enforcement. */
  grantById(grantId: string): Promise<AccessGrant | undefined>;
  /** Monotonic dataset version (cache keys, decision records). */
  policyVersion(): Promise<number>;
}

/** A repository that also accepts writes (both shipped adapters do). */
export interface WritablePolicyRepository extends PolicyRepository {
  /** Every stored grant, revoked ones included — the management/audit view (T9c). */
  allGrants(): Promise<AccessGrant[]> | AccessGrant[];
  /** Idempotent upsert, under the rules of `grantWriteRefusal`; bumps the policy version. */
  put(grant: AccessGrant): void | Promise<void>;
  /**
   * Hard delete: removes the grant if present and answers whether it did; bumps the version only
   * when it did. Only a grant that is neither revoked nor anybody's parent is deleted: a revoked grant
   * is history (`GrantWriteError('revoked')`), and a grant with ANY descendants, live or void, is
   * refused with `DelegatedGrantsError` — so deleting and re-creating a parent can never revive a
   * chain. Revoke it as an event instead (`revokeGrantAsEvent`).
   */
  revoke(grantId: string): boolean | Promise<boolean>;
  /**
   * Record a revocation event on the grant as ONE conditional write (see `revocationAfter`), so a
   * concurrent put cannot undo it. Answers the grant as stored afterwards (undefined if absent).
   */
  revokeAsEvent(grantId: string, revocation: AccessRevocation): AccessGrant | undefined | Promise<AccessGrant | undefined>;
  /** The repository's clock (ISO instant); the views use it. */
  now?(): string;
}

/** Every grant derived from `grantId`, at any depth, live or not (cycle-safe, sorted). */
export function descendantGrantIds(grantId: string, grants: Iterable<AccessGrant>): string[] {
  const children = new Map<string, AccessGrant[]>();
  for (const grant of grants) {
    if (!grant.derivedFrom) continue;
    children.set(grant.derivedFrom.grantId, [...(children.get(grant.derivedFrom.grantId) ?? []), grant]);
  }
  const found: string[] = [];
  const seen = new Set([grantId]);
  const queue = [grantId];
  while (queue.length > 0) {
    for (const child of children.get(queue.shift()!) ?? []) {
      if (seen.has(child.id)) continue;
      seen.add(child.id);
      found.push(child.id);
      queue.push(child.id);
    }
  }
  return found.sort();
}

export class InMemoryPolicyRepository implements WritablePolicyRepository {
  private readonly grants = new Map<string, AccessGrant>();
  private version = 0;

  private readonly clock: () => string;

  constructor(private readonly options: PolicyRepositoryOptions = {}) {
    this.clock = options.clock ?? systemClock;
  }

  /** Restores a snapshot as it was stored: the write checks are for new writes, not for restoring. */
  static fromSnapshot(snapshot: { policyVersion: number; grants: string[] }, options: PolicyRepositoryOptions = {}): InMemoryPolicyRepository {
    const repository = new InMemoryPolicyRepository(options);
    for (const json of snapshot.grants) {
      const grant = deserializeGrant(json);
      repository.grants.set(grant.id, grant);
    }
    repository.version = snapshot.policyVersion;
    return repository;
  }

  /**
   * Upsert; rejects with `GrantWriteError` (and writes nothing) when `grantWriteRefusal` says no.
   * Writes before it returns unless a new derived grant needs holdings from the resolver, so await it.
   */
  async put(grant: AccessGrant): Promise<void> {
    assertAccessGrant(grant);
    const existing = this.grants.get(grant.id);
    const now = this.clock();
    const checker = new DelegationChecker(this, now, this.grants.values(), this.options.holdings);
    if (!existing && grant.derivedFrom) await checker.load(grant);
    const referenced = !existing && [...this.grants.values()].some((other) => other.derivedFrom?.grantId === grant.id);
    const refusal = grantWriteRefusal(grant, existing, (grantId) => this.grants.get(grantId), now, checker.holdingLookup, referenced);
    if (refusal) throw refusal;
    this.grants.set(grant.id, grant);
    this.version += 1;
  }

  revoke(grantId: string): boolean {
    const grant = this.grants.get(grantId);
    if (!grant) return false;
    if (grant.revocation) throw revokedIsHistory(grantId);
    const descendants = descendantGrantIds(grantId, this.grants.values());
    if (descendants.length > 0) throw new DelegatedGrantsError(grantId, descendants);
    this.grants.delete(grantId);
    this.version += 1;
    return true;
  }

  now(): string {
    return this.clock();
  }

  revokeAsEvent(grantId: string, revocation: AccessRevocation): AccessGrant | undefined {
    const grant = this.grants.get(grantId);
    if (!grant) return undefined;
    const next = revocationAfter(grant, revocation);
    if (!next) return grant;
    const revoked = { ...grant, revocation: next };
    this.grants.set(grantId, revoked);
    this.version += 1;
    return revoked;
  }

  async grantsForActor(actorWebId: string, membershipIds: string[]): Promise<AccessGrant[]> {
    const assignees = new Set([actorWebId, ...membershipIds]);
    return [...this.grants.values()].filter((grant) => assignees.has(grant.assignee));
  }

  async grantById(grantId: string): Promise<AccessGrant | undefined> {
    return this.grants.get(grantId);
  }

  allGrants(): AccessGrant[] {
    return [...this.grants.values()];
  }

  async policyVersion(): Promise<number> {
    return this.version;
  }
}
