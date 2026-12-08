/**
 * Linked Query policy repository (plan-029 T8 task 6, second half).
 *
 * DSL-only by contract — no raw SPARQL string appears anywhere in this file:
 * grants persist through AccessGrantEntity via the core query builders, so the
 * adapter works against ANY dataset the DSL can reach (CN's routed default, an
 * explicit FusekiStore in tests, the EG's store). The optional `ds` target
 * threads through every call, mirroring syncShapes' explicit-dataset pattern.
 *
 * Writes. A grant is written in ONE update over its own properties (never a
 * delete and a create: a typed delete also removes every link that points AT
 * the grant, such as a derived grant's `derivedFromGrant`). Whether it may be
 * written is decided from what is stored (`grantWriteRefusal`: a revoked grant
 * is final, `derivedFrom` never changes, an ended parent mints nothing), and
 * the write only lands if the grant is still what was read:
 *
 * - on a store that holds transactions (`supports: ['transactions']`), the
 *   read, the write and the version bump run in one transaction, and a commit
 *   that loses to another write is retried;
 * - on any other store (SPARQL), an existing grant is replaced by one
 *   `DELETE … INSERT … WHERE` whose WHERE pins the payload that was read, so a
 *   concurrent write makes it match nothing; the repository reads back, and
 *   retries if its write did not land. A new grant is one upsert.
 *
 * Either way a revocation recorded meanwhile is never overwritten, and a write
 * that keeps losing fails with `GrantWriteError('conflict')`. Every mutation
 * bumps the per-dataset PolicyRegistry version — the monotonic number cache
 * keys and decisions carry.
 */
import { DeleteBuilder } from '@_linked/core/queries/DeleteBuilder';
import { inTransaction } from '@_linked/core/queries/transactionQuery';
import type { IDataset } from '@_linked/core/interfaces/IDataset';
import { type AccessGrant, type AccessRevocation, serializeGrant, storedForm } from '../contracts/access.js';
import { clockInstant, DelegationChecker } from '../evaluator/evaluator.js';
import {
  assertRevocation, DelegatedGrantsError, grantWriteRefusal, GrantWriteError, PolicyReadError, revokedIsHistory,
  type PolicyRepositoryOptions, revocationAfter, revocationRefusal, type WritablePolicyRepository,
} from '../evaluator/policyRepository.js';
import { AccessGrantEntity, PolicyRegistryEntity } from '../shapes/AccessGrantEntity.js';
import { grantFromPayload, grantToValues } from './grantMapping.js';

const REGISTRY_ID = 'https://data.create.now/access#registry';

/** The optional stored properties: `undefined` deletes the old value in an upsert. */
const CLEARED_OPTIONAL_VALUES = { validFrom: undefined, validUntil: undefined, derivedFromGrant: undefined };

/** How often a write that keeps losing to concurrent writes is retried before it gives up. */
const WRITE_ATTEMPTS = 8;

type ExecTarget = { exec: (target?: IDataset) => Promise<unknown>; toJSON(): unknown };

/** A transaction id, or undefined to run outside one. */
type Tx = string | undefined;

export class LinkedPolicyRepository implements WritablePolicyRepository {
  private readonly clock: () => string;

  constructor(private readonly ds?: IDataset, private readonly options: PolicyRepositoryOptions = {}) {
    this.clock = options.clock ?? (() => new Date().toISOString());
  }

  /**
   * Upsert. Throws `GrantWriteError` (and writes nothing) when `grantWriteRefusal` says no: a revoked
   * grant, a changed holder or origin, a new grant without `assigneeKind` or under an id other grants
   * name as their parent, or a new derived grant its parent cannot hand on now. On a SPARQL store,
   * "other grants name this id" is read through the `derivedFromGrant` edges before the write.
   */
  async put(input: AccessGrant): Promise<void> {
    // The plain-JSON copy is what is checked and what is stored — never the caller's object.
    const grant = storedForm(input);
    // Every optional property is named, so a value the new grant no longer has is cleared
    // (an update replaces only the properties it names).
    const values = { ...CLEARED_OPTIONAL_VALUES, ...grantToValues(grant) };
    await this.writeGrant(grant.id, async (existing, tx) => {
      const checker = new DelegationChecker(this, clockInstant(this.clock), [], this.options.holdings);
      if (grant.derivedFrom) await checker.load(grant);
      const referenced = !existing && (await this.childrenOf(grant.id, tx)).length > 0;
      const refusal = grantWriteRefusal(grant, existing, checker.lookup, checker.at, checker.holdingLookup, referenced);
      if (refusal) throw refusal;
      return { values, payload: values.payload, result: undefined };
    });
  }

  now(): string {
    return clockInstant(this.clock);
  }

  /** Throws `GrantWriteError` (and records nothing) when `revocationRefusal` says no. */
  async revokeAsEvent(grantId: string, revocation: AccessRevocation): Promise<AccessGrant | undefined> {
    assertRevocation(revocation);
    return this.writeGrant(grantId, async (existing) => {
      if (!existing) return { result: undefined };
      const refusal = revocationRefusal(existing, revocation, clockInstant(this.clock));
      if (refusal) throw refusal;
      const next = revocationAfter(existing, revocation);
      if (!next) return { result: existing };
      const revoked: AccessGrant = { ...existing, revocation: next };
      const payload = serializeGrant(revoked);
      // The revocation lives in the payload: that is the only property that changes.
      return { values: { payload }, payload, result: revoked };
    });
  }

  /**
   * Read the grant, let `decide` say what to write (nothing, or `values` whose payload is
   * `payload`), and write it only if the grant is still what was read. Retries a write that lost
   * to a concurrent one; `decide` runs again on the fresh state each time.
   */
  private async writeGrant<R>(
    grantId: string,
    decide: (existing: AccessGrant | undefined, tx?: Tx) => Promise<{ values?: Record<string, unknown>; payload?: string; result: R }>,
  ): Promise<R> {
    const transactional = Boolean(this.ds?.supports?.includes('transactions') && this.ds.beginTransaction && this.ds.commit);
    for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt += 1) {
      if (transactional) {
        const ds = this.ds!;
        const tx = await ds.beginTransaction!();
        try {
          const raw = await this.readPayload(grantId, tx);
          const { values, result } = await decide(raw ? grantFromPayload(raw) : undefined, tx);
          if (!values) {
            await ds.rollback?.(tx);
            return result;
          }
          await this.run(AccessGrantEntity.upsert(values as never).for(grantId) as unknown as ExecTarget, tx);
          await this.bumpVersion(tx);
          try {
            await ds.commit!(tx);
          } catch {
            continue; // another write landed first: the transaction rolled back; read again
          }
          return result;
        } catch (error) {
          await ds.rollback?.(tx).catch(() => undefined);
          throw error;
        }
      }

      const raw = await this.readPayload(grantId);
      const { values, payload, result } = await decide(raw ? grantFromPayload(raw) : undefined);
      if (!values) return result;
      const write = raw
        ? AccessGrantEntity.update(values as never).where((item: any) => item.equals({ id: grantId }).and(item.payload.equals(raw)))
        : AccessGrantEntity.upsert(values as never).for(grantId);
      await this.run(write as unknown as ExecTarget);
      if ((await this.readPayload(grantId)) !== payload) continue; // the grant changed under us
      await this.bumpVersion();
      return result;
    }
    throw new GrantWriteError('conflict', grantId, `grant ${grantId} kept changing during the write; nothing was written`);
  }

  /**
   * Hard delete; answers whether it deleted. Throws `DelegatedGrantsError` (and deletes nothing)
   * while live grants derived from it depend on its record. Reads only the grant's ancestors and
   * descendants. On a transactional store the check and the delete are one transaction; on a
   * SPARQL store they are two requests (see the backlog).
   */
  async revoke(grantId: string): Promise<boolean> {
    const ds = this.ds;
    const transactional = Boolean(ds?.supports?.includes('transactions') && ds.beginTransaction && ds.commit);
    for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt += 1) {
      const tx = transactional ? await ds!.beginTransaction!() : undefined;
      try {
        const raw = await this.readPayload(grantId, tx);
        if (!raw) {
          if (tx) await ds!.rollback?.(tx);
          return false;
        }
        if (grantFromPayload(raw).revocation) throw revokedIsHistory(grantId);
        const descendants = await this.descendants(grantId, tx);
        if (descendants.length > 0) throw new DelegatedGrantsError(grantId, descendants);
        await this.run(DeleteBuilder.from(AccessGrantEntity, { id: grantId }) as unknown as ExecTarget, tx);
        await this.bumpVersion(tx);
      } catch (error) {
        if (tx) await ds!.rollback?.(tx).catch(() => undefined);
        throw error;
      }
      if (!tx) return true;
      try {
        await ds!.commit!(tx);
        return true;
      } catch {
        continue; // another write landed first: check again
      }
    }
    throw new GrantWriteError('conflict', grantId, `grant ${grantId} kept changing during the delete; nothing was deleted`);
  }

  /** Every grant derived from `grantId`, at any depth (through `derivedFromGrant` edges; cycle-safe, sorted). */
  private async descendants(grantId: string, tx?: Tx): Promise<string[]> {
    const found: string[] = [];
    const seen = new Set([grantId]);
    const queue = [grantId];
    while (queue.length > 0) {
      for (const child of await this.childrenOf(queue.shift()!, tx)) {
        if (seen.has(child.id)) continue;
        seen.add(child.id);
        found.push(child.id);
        queue.push(child.id);
      }
    }
    return found.sort();
  }

  /** The grants whose stored `derivedFromGrant` edge points at `grantId`. */
  private async childrenOf(grantId: string, tx?: Tx): Promise<AccessGrant[]> {
    const rows = (await this.run(AccessGrantEntity.select((item: any) => [item.payload])
      .where((item: any) => item.derivedFromGrant.equals({ id: grantId })) as unknown as ExecTarget, tx)) as Array<{ payload?: string }>;
    return (rows ?? []).filter((row) => row?.payload).map((row) => grantFromPayload(row.payload!));
  }

  private async readPayload(grantId: string, tx?: Tx): Promise<string | undefined> {
    const rows = (await this.run(AccessGrantEntity.select((item: any) => [item.payload])
      .where((item: any) => item.equals({ id: grantId })) as unknown as ExecTarget, tx)) as Array<{ payload?: string }>;
    return rows?.[0]?.payload;
  }

  /** Run a query on this repository's dataset, inside the transaction `tx` when there is one. */
  private run(query: ExecTarget, tx?: Tx): Promise<unknown> {
    return (tx ? inTransaction(query, tx) : query).exec(this.ds);
  }

  async grantsForActor(actorWebId: string, membershipIds: string[]): Promise<AccessGrant[]> {
    const assignees = [...new Set([actorWebId, ...membershipIds])];
    const collected: AccessGrant[] = [];
    for (const assignee of assignees) {
      /**
       * A grant read that fails RAISES. It does not degrade to "no grants".
       *
       * This is an authorization input: an unreadable grant store means the
       * adapter knows nothing about the actor, and reporting that as an empty
       * successful result silently demotes them to whatever a caller's
       * fallback allows — or, for a caller with no fallback, dresses a
       * malfunction up as a legitimate denial. Callers distinguish the two by
       * catching PolicyReadError.
       *
       * The query itself was malformed under @_linked/core 2.16 and earlier
       * (the builder emitted a block Fuseki rejected with `Parse error`), and
       * `@_linked/fuseki` 2.x turned that into an empty result set rather than
       * a throw — which is how "no grants" became the shipped behaviour. Both
       * halves are fixed upstream: core 2.18.1 emits a well-formed
       * `FILTER(?assignee = <iri>)` and fuseki 3.0.0 throws on a failed
       * request. Verified against a live Fuseki 5.5.0 on 2026-09-15.
       */
      let rows: Array<{ payload?: string }>;
      try {
        rows = (await (AccessGrantEntity.select((item: any) => [item.payload])
          .where((item: any) => item.assignee.equals({ id: assignee })) as unknown as ExecTarget)
          .exec(this.ds)) as Array<{ payload?: string }>;
      } catch (cause) {
        throw new PolicyReadError(
          `[access] grant lookup failed for ${assignee}: ${cause instanceof Error ? cause.message : String(cause)}`,
          cause,
        );
      }
      for (const row of rows ?? []) {
        if (row?.payload) collected.push(grantFromPayload(row.payload));
      }
    }
    return collected;
  }

  /** Parent lookup for delegation attenuation — also an authorization input, so it raises too. */
  async grantById(grantId: string): Promise<AccessGrant | undefined> {
    let rows: Array<{ payload?: string }>;
    try {
      rows = (await (AccessGrantEntity.select((item: any) => [item.payload])
        .where((item: any) => item.equals({ id: grantId })) as unknown as ExecTarget)
        .exec(this.ds)) as Array<{ payload?: string }>;
    } catch (cause) {
      throw new PolicyReadError(
        `[access] grant lookup failed for ${grantId}: ${cause instanceof Error ? cause.message : String(cause)}`,
        cause,
      );
    }
    const payload = rows?.[0]?.payload;
    return payload ? grantFromPayload(payload) : undefined;
  }

  async allGrants(): Promise<AccessGrant[]> {
    const rows = (await (AccessGrantEntity.select((item: any) => [item.payload]) as unknown as ExecTarget)
      .exec(this.ds)) as Array<{ payload?: string }>;
    return (rows ?? []).filter((row) => row?.payload).map((row) => grantFromPayload(row.payload!));
  }

  /**
   * The policy version — a cache-invalidation counter, NOT an authorization input.
   *
   * Tolerant on purpose, and it stays tolerant now that the query is correct. Failing to read a
   * counter is not a decision about anybody: no grant, role or condition depends on this number,
   * so an unreadable version degrades to "assume it moved", never to "deny". That is the whole
   * difference between this method and `grantsForActor`, which raises.
   *
   * History: under core 2.16 and earlier the builder emitted a block Fuseki rejected with
   * `Parse error`, and `@_linked/fuseki` 3.0.0 turned that rejection into a throw where 2.x had
   * returned an empty result. The throw propagated out of
   * `AccessGrantDocumentAuthorization.permissions()` BEFORE any authorization logic ran, so the
   * Documents route told people with access that they had none. Core 2.18.1 emits a well-formed
   * `FILTER(?s = <iri>)`; this guard now only covers a genuinely unreachable store.
   */
  async policyVersion(): Promise<number> {
    try {
      return await this.readVersion();
    } catch (cause) {
      console.warn(`[access] policy version unreadable, treating as 0: ${cause instanceof Error ? cause.message : cause}`);
      return 0;
    }
  }

  private async readVersion(tx?: Tx): Promise<number> {
    const rows = (await this.run(PolicyRegistryEntity.select((item: any) => [item.version])
      .where((item: any) => item.equals({ id: REGISTRY_ID })) as unknown as ExecTarget, tx)) as Array<{ version?: string }>;
    const version = rows?.[0]?.version;
    return version ? Number(version) : 0;
  }

  private async bumpVersion(tx?: Tx): Promise<void> {
    /**
     * STRICT here, deliberately. A read failure that degraded to 0 would make the next bump
     * write 1 and walk the counter backwards — and clients treat an unchanged-or-lower version
     * as "decisions cannot have changed", so they would serve stale permissions after a revoke.
     *
     * The write is one upsert, so there is no moment without a registry node (a failure between a
     * delete and a create used to leave none, and the next read reported 0). In a transaction it
     * lands with the grant write or not at all. Without one, two writers that read the same version
     * both write version + 1: see the backlog.
     */
    const current = await this.readVersion(tx);
    await this.run(PolicyRegistryEntity.upsert({ version: String(current + 1) } as never).for(REGISTRY_ID) as unknown as ExecTarget, tx);
  }
}
