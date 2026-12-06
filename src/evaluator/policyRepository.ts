/**
 * Policy repository port (plan-029 T8 task 6). The evaluator depends on THIS,
 * never on storage: CN, the EG and tests each bring an adapter. The in-memory
 * adapter below is both the test double and the EG's snapshot holder (the EG
 * receives `{ policyVersion, grants }` as serialized JSON — decision 2).
 */
import { type AccessGrant, type AccessRevocation, assertAccessGrant, deserializeGrant } from '../contracts/access.js';
import { DelegationChecker, delegationVerdict, holderCheck, type HoldingLookup, type HoldingResolver } from './evaluator.js';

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
    super(`[access] grant ${grantId} cannot be deleted: live grants were derived from it (${grantIds.join(', ')})`);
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
  /** The grant kept changing under the write; nothing was written. */
  | 'conflict';

/** A write the repository refused; nothing was written. */
export class GrantWriteError extends Error {
  constructor(readonly code: GrantWriteRefusal, readonly grantId: string, message: string) {
    super(`[access] ${message}`);
    this.name = 'GrantWriteError';
  }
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

/** Has the grant ended at `now` — revoked, or outside its validity window? */
function endedAt(grant: AccessGrant, now: string): boolean {
  if (grant.revocation) return true;
  if (grant.validity?.from && now < grant.validity.from) return true;
  return Boolean(grant.validity?.until && now >= grant.validity.until);
}

/**
 * Why `grant` may not be written over `existing` (the stored grant with its id, if any), or
 * undefined when it may. `lookup` must already hold the new grant's ancestors; `now` is the
 * repository's clock, never the caller's `grantedAt`.
 *
 * - A revoked grant is final.
 * - `derivedFrom` never changes after a grant is created.
 * - A NEW grant says what its assignee is (`assigneeKind`).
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
): GrantWriteError | undefined {
  if (existing?.revocation) {
    return new GrantWriteError('revoked', grant.id, `grant ${grant.id} is revoked; a revocation is final, so write a new grant under a new id`);
  }
  if (existing && JSON.stringify(existing.derivedFrom ?? null) !== JSON.stringify(grant.derivedFrom ?? null)) {
    return new GrantWriteError('derivation-changed', grant.id, `grant ${grant.id}: derivedFrom cannot change after the grant is created`);
  }
  if (!existing && !grant.assigneeKind) {
    return new GrantWriteError('assignee-kind-missing', grant.id, `grant ${grant.id}: a new grant needs assigneeKind (person, membership, role, post or group)`);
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

/** A derived grant that still needs its parent's record: not revoked and not expired at `now`. */
export function isLiveDelegation(grant: AccessGrant, now: string): boolean {
  return !grant.revocation && !(grant.validity?.until && now >= grant.validity.until);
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
  /** Idempotent upsert; bumps the policy version. */
  put(grant: AccessGrant): void | Promise<void>;
  /**
   * Removes the grant if present and answers whether it did; bumps the version only when it did.
   * Throws `DelegatedGrantsError` (and removes nothing) while live grants derived from it depend on
   * its record: revoke it as an event instead (`revokeGrantAsEvent`), which keeps the record.
   */
  revoke(grantId: string): boolean | Promise<boolean>;
  /**
   * Record a revocation event on the grant as ONE conditional write (see `revocationAfter`), so a
   * concurrent put cannot undo it. Answers the grant as stored afterwards (undefined if absent).
   */
  revokeAsEvent(grantId: string, revocation: AccessRevocation): AccessGrant | undefined | Promise<AccessGrant | undefined>;
}

/**
 * The grants derived from `grantId`, at any depth, that are still live (`isLiveDelegation`) and not
 * below a revocation with `includeDelegated` (one above `grantId` included). A revoked or expired
 * grant is not live, but the grants below it may be. Cycle-safe. Sorted.
 */
export function liveDelegatedGrantIds(grantId: string, grants: Iterable<AccessGrant>, now: string): string[] {
  const all = [...grants];
  const byId = new Map(all.map((grant) => [grant.id, grant]));
  const seenAbove = new Set<string>();
  for (let current = byId.get(grantId); current && !seenAbove.has(current.id); current = current.derivedFrom ? byId.get(current.derivedFrom.grantId) : undefined) {
    if (current.revocation?.includeDelegated) return [];
    seenAbove.add(current.id);
  }
  const children = new Map<string, AccessGrant[]>();
  for (const grant of all) {
    if (!grant.derivedFrom) continue;
    children.set(grant.derivedFrom.grantId, [...(children.get(grant.derivedFrom.grantId) ?? []), grant]);
  }
  const live: string[] = [];
  const seen = new Set([grantId]);
  const queue = [grantId];
  while (queue.length > 0) {
    for (const child of children.get(queue.shift()!) ?? []) {
      if (seen.has(child.id)) continue;
      seen.add(child.id);
      if (child.revocation?.includeDelegated) continue;
      if (isLiveDelegation(child, now)) live.push(child.id);
      queue.push(child.id);
    }
  }
  return live.sort();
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
    const refusal = grantWriteRefusal(grant, existing, (grantId) => this.grants.get(grantId), now, checker.holdingLookup);
    if (refusal) throw refusal;
    this.grants.set(grant.id, grant);
    this.version += 1;
  }

  revoke(grantId: string): boolean {
    if (!this.grants.has(grantId)) return false;
    const live = liveDelegatedGrantIds(grantId, this.grants.values(), this.clock());
    if (live.length > 0) throw new DelegatedGrantsError(grantId, live);
    this.grants.delete(grantId);
    this.version += 1;
    return true;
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
