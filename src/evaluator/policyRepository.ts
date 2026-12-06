/**
 * Policy repository port (plan-029 T8 task 6). The evaluator depends on THIS,
 * never on storage: CN, the EG and tests each bring an adapter. The in-memory
 * adapter below is both the test double and the EG's snapshot holder (the EG
 * receives `{ policyVersion, grants }` as serialized JSON — decision 2).
 */
import { type AccessGrant, assertAccessGrant, deserializeGrant } from '../contracts/access.js';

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
   * Removes the grant if present; bumps the version only when it was. Throws
   * `DelegatedGrantsError` (and removes nothing) while live grants derived from it depend on its
   * record: revoke it as an event instead (`revokeGrantAsEvent`), which keeps the record.
   */
  revoke(grantId: string): void | Promise<void>;
}

/**
 * The grants derived from `grantId`, at any depth, that are still live: not revoked themselves and
 * not below a revocation with `includeDelegated` (one above `grantId` included). A plainly revoked
 * grant is not live, but the grants below it may be. Cycle-safe. Sorted.
 */
export function liveDelegatedGrantIds(grantId: string, grants: AccessGrant[]): string[] {
  const byId = new Map(grants.map((grant) => [grant.id, grant]));
  const seenAbove = new Set<string>();
  for (let current = byId.get(grantId); current && !seenAbove.has(current.id); current = current.derivedFrom ? byId.get(current.derivedFrom.grantId) : undefined) {
    if (current.revocation?.includeDelegated) return [];
    seenAbove.add(current.id);
  }
  const children = new Map<string, AccessGrant[]>();
  for (const grant of grants) {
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
      if (!child.revocation) live.push(child.id);
      queue.push(child.id);
    }
  }
  return live.sort();
}

export class InMemoryPolicyRepository implements WritablePolicyRepository {
  private readonly grants = new Map<string, AccessGrant>();
  private version = 0;

  static fromSnapshot(snapshot: { policyVersion: number; grants: string[] }): InMemoryPolicyRepository {
    const repository = new InMemoryPolicyRepository();
    for (const json of snapshot.grants) repository.put(deserializeGrant(json));
    repository.version = snapshot.policyVersion;
    return repository;
  }

  put(grant: AccessGrant): void {
    assertAccessGrant(grant);
    this.grants.set(grant.id, grant);
    this.version += 1;
  }

  revoke(grantId: string): void {
    if (!this.grants.has(grantId)) return;
    const live = liveDelegatedGrantIds(grantId, [...this.grants.values()]);
    if (live.length > 0) throw new DelegatedGrantsError(grantId, live);
    this.grants.delete(grantId);
    this.version += 1;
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
