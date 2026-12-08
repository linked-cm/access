/**
 * put() replaces a grant's own fields in ONE write and leaves everything else alone:
 * - links that point AT the grant survive (a derived grant's `cnacl:derivedFromGrant` edge to its
 *   parent, or any app node that links to the grant);
 * - the store never passes through a state where the grant is missing or doubled, whether the
 *   write fails or another put runs at the same time.
 *
 * - a revoked grant is final and a grant's origin (`derivedFrom`) never changes, even when a put
 *   races a revocation.
 *
 * Runs against core's InMemoryDataset (transactional, so the repository writes there in a
 * transaction) and a SPARQL dataset that answers reads from a fixed row and records every update
 * (no transactions, so the repository writes there with one conditional update). A real Fuseki run
 * lives in `fuseki.integration.test.ts`.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import { SparqlDataset } from '@_linked/core/sparql/SparqlDataset';
import type { IDataset } from '@_linked/core/interfaces/IDataset';
import { type AccessGrant, type AccessRevocation, serializeGrant } from '../contracts/access.js';
import { AccessGrantEntity } from '../shapes/AccessGrantEntity.js';
import { DelegatedGrantsError, GrantWriteError } from '../evaluator/policyRepository.js';
import { LinkedPolicyRepository } from './linkedPolicyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';

const parent: AccessGrant = {
  id: 'urn:grant:put:parent',
  effect: 'permit',
  assignee: 'https://webid.example/manager',
  assigneeKind: 'person',
  actions: ['documents.read', 'documents.commit'],
  target: { kind: 'project', projectId: PROJECT },
  conditions: [],
  delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 2 } },
  provenance: { grantedBy: 'https://webid.example/owner', grantedAt: '2026-08-01T00:00:00.000Z' },
  policyVersion: 1,
};

const child: AccessGrant = {
  id: 'urn:grant:put:child',
  effect: 'permit',
  assignee: 'https://webid.example/helper',
  assigneeKind: 'person',
  actions: ['documents.read'],
  target: { kind: 'project', projectId: PROJECT },
  conditions: [],
  validity: { until: '2026-12-31T00:00:00.000Z' },
  provenance: { grantedBy: parent.assignee, grantedAt: '2026-08-02T00:00:00.000Z' },
  derivedFrom: { grantId: parent.id, depth: 1 },
  policyVersion: 1,
};

/** A grant that is not derived from anything. */
const { derivedFrom: _derivedFrom, ...soloFields } = child;
const solo: AccessGrant = { ...soloFields, id: 'urn:grant:put:solo' };

/** The grant as changed by its owner: every change to an existing grant names who and when. */
const rev = (grant: AccessGrant): AccessGrant =>
  ({ ...grant, provenance: { ...grant.provenance, revisedBy: 'https://webid.example/owner', revisedAt: '2026-09-02T00:00:00.000Z' } });

const REVOCATION = { revokedBy: 'https://webid.example/owner', revokedAt: '2026-09-01T00:00:00.000Z' };

/**
 * The repositories' clock. A write dates itself by it, so the fixtures below move it to when each
 * record says it was written.
 */
let now = parent.provenance.grantedAt;
const clock = () => now;
/** Put a grant when it says it was granted (or revised). */
function written(repository: LinkedPolicyRepository, grant: AccessGrant): Promise<void> {
  now = grant.provenance.revisedAt ?? grant.provenance.grantedAt;
  return repository.put(grant);
}
/** Record a revocation when it says it was made. */
function revokedAt(repository: LinkedPolicyRepository, grantId: string, revocation: AccessRevocation): Promise<AccessGrant | undefined> {
  now = revocation.revokedAt;
  return repository.revokeAsEvent(grantId, revocation);
}

type Row = Record<string, any> & { id: string };

/** Every stored field of one grant, as the shape reads it. */
async function storedGrant(ds: IDataset, id: string): Promise<Row[]> {
  return (await (AccessGrantEntity.select((item: any) => [
    item.assignee, item.effect, item.actions, item.targetKey, item.validFrom, item.validUntil,
    item.derivedFromGrant, item.payload,
  ]).where((item: any) => item.equals({ id })) as any).exec(ds)) as Row[];
}

/** The grants whose stored `derivedFromGrant` edge points at `parentId`. */
async function derivedFrom(ds: IDataset, parentId: string): Promise<string[]> {
  const rows = (await (AccessGrantEntity.select((item: any) => [item.payload])
    .where((item: any) => item.derivedFromGrant.equals({ id: parentId })) as any).exec(ds)) as Row[];
  return rows.map(({ id }) => id).sort();
}

/** One grant, stored once, with every queryable field agreeing with its payload. */
function expectConsistent(rows: Row[], grant: AccessGrant) {
  expect(rows).toHaveLength(1);
  const [row] = rows;
  expect(row.payload).toBe(serializeGrant(grant));
  expect(row.assignee).toEqual({ id: grant.assignee });
  expect(row.effect).toBe(grant.effect);
  expect([...(row.actions ?? [])].sort()).toEqual([...grant.actions].sort());
  expect(row.validFrom ?? undefined).toBe(grant.validity?.from);
  expect(row.validUntil ?? undefined).toBe(grant.validity?.until);
  expect(row.derivedFromGrant ?? undefined).toEqual(grant.derivedFrom ? { id: grant.derivedFrom.grantId } : undefined);
}

/**
 * An InMemoryDataset that can fail writes on demand and that looks at the grant after every write
 * it lets through, so a test sees every state the store passes through, not just the last one.
 */
class WatchedDataset extends InMemoryDataset {
  failGrantWrites = false;
  watchedId?: string;
  readonly states: Row[][] = [];
  /** Runs once, just before the next grant write lands (outside that write's transaction). */
  beforeGrantWrite?: () => Promise<void>;

  private async afterWrite() {
    if (this.watchedId) this.states.push(await storedGrant(this, this.watchedId));
  }

  private async intercept(query: any) {
    if (!String(query?.shape?.id ?? '').includes('AccessGrant')) return;
    if (this.failGrantWrites) throw new Error('store unreachable');
    const hook = this.beforeGrantWrite;
    this.beforeGrantWrite = undefined;
    if (hook) await hook();
  }

  override async createQuery(query: any) {
    await this.intercept(query);
    const result = await super.createQuery(query);
    await this.afterWrite();
    return result;
  }

  override async updateQuery(query: any) {
    await this.intercept(query);
    const result = await super.updateQuery(query);
    await this.afterWrite();
    return result;
  }

  override async deleteQuery(query: any) {
    await this.intercept(query);
    const result = await super.deleteQuery(query);
    await this.afterWrite();
    return result;
  }

  override async commit(txId: string) {
    await super.commit(txId);
    await this.afterWrite();
  }
}

describe('LinkedPolicyRepository.put keeps links', () => {
  it('re-putting a parent keeps the derivedFromGrant edge of the grants derived from it', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, parent);
    await written(repository, child);
    expect(await derivedFrom(ds, parent.id)).toEqual([child.id]);

    await written(repository, rev({ ...parent, validity: { until: '2027-01-01T00:00:00.000Z' } }));

    expect(await derivedFrom(ds, parent.id)).toEqual([child.id]);
    expectConsistent(await storedGrant(ds, child.id), child);
  });

  it('revoking the parent as an event (a put) keeps the edge', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, parent);
    await written(repository, child);

    await revokedAt(repository, parent.id, REVOCATION);

    expect(await derivedFrom(ds, parent.id)).toEqual([child.id]);
  });

  it('a put() round trip keeps the grant\'s own derivedFromGrant and every field', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, parent);
    await written(repository, child);
    const updated: AccessGrant = rev({ ...child, validity: { from: '2026-08-03T00:00:00.000Z', until: '2026-11-30T00:00:00.000Z' } });

    await written(repository, updated);

    expectConsistent(await storedGrant(ds, child.id), updated);
    expect(await repository.grantById(child.id)).toEqual(updated);
  });

  it('a field the new grant no longer has is cleared, and lists are replaced, not merged', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, solo);
    const { validity: _validity, ...rest } = solo;
    const narrowed: AccessGrant = rev({ ...rest, actions: ['documents.commit'] });

    await written(repository, narrowed);

    expectConsistent(await storedGrant(ds, solo.id), narrowed);
  });
});

describe('LinkedPolicyRepository.put is atomic', () => {
  it('a store failure during put leaves the previous grant, whole', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, solo);

    ds.failGrantWrites = true;
    await expect(written(repository, rev({ ...solo, actions: ['documents.read'], validity: undefined }))).rejects.toThrow('store unreachable');
    ds.failGrantWrites = false;

    expectConsistent(await storedGrant(ds, solo.id), solo);
  });

  it('the store never holds the grant missing or doubled while put runs', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, solo);

    ds.watchedId = solo.id;
    const updated: AccessGrant = rev({ ...solo, validity: { until: '2026-10-31T00:00:00.000Z' } });
    await written(repository, updated);

    expect(ds.states.length).toBeGreaterThan(0);
    for (const state of ds.states) expect(state).toHaveLength(1);
    expectConsistent(await storedGrant(ds, solo.id), updated);
  });

  it('concurrent puts of one grant leave exactly one consistent grant, with no gap on the way', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, solo);

    ds.watchedId = solo.id;
    const first: AccessGrant = rev({ ...solo, validity: { until: '2026-10-01T00:00:00.000Z' } });
    const second: AccessGrant = rev({ ...solo, actions: ['documents.read'], validity: { from: '2026-08-05T00:00:00.000Z' } });
    const outcomes = await Promise.allSettled([written(repository, first), written(repository, second)]);

    for (const state of ds.states) expect(state).toHaveLength(1);
    const rows = await storedGrant(ds, solo.id);
    const winner = rows[0]?.payload === serializeGrant(first) ? first : second;
    expectConsistent(rows, winner);
    // Both carry the same revisedAt. The one that lands second finds a revision with that stamp
    // already stored, and a stamp is not reused for another change: it is refused, whole.
    const refused = outcomes.filter((outcome): outcome is PromiseRejectedResult => outcome.status === 'rejected');
    expect(refused.map(({ reason }) => (reason as GrantWriteError).code)).toEqual(['revision-unattributed']);
  });
});

describe('a revocation is final', () => {
  it('put() over a revoked grant is refused and changes nothing', async () => {
    const repository = new LinkedPolicyRepository(new InMemoryDataset(), { clock });
    await written(repository, solo);
    const revoked = await revokedAt(repository, solo.id, REVOCATION);

    const error = await written(repository, { ...solo, actions: ['documents.read'] }).then(() => undefined, (caught: unknown) => caught);

    expect((error as GrantWriteError)?.code).toBe('revoked');
    expect(await repository.grantById(solo.id)).toEqual(revoked);
  });

  it('a put that races a revocation never undoes it', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, solo);
    const cascade = { ...REVOCATION, includeDelegated: true };
    // The revocation lands after the put has read the grant and before its write lands.
    ds.beforeGrantWrite = async () => { await revokedAt(repository, solo.id, cascade); };

    const error = await written(repository, { ...solo, actions: ['documents.read'] }).then(() => undefined, (caught: unknown) => caught);

    expect((error as GrantWriteError)?.code).toBe('revoked');
    expect((await repository.grantById(solo.id))?.revocation).toEqual(cascade);
  });

  it('derivedFrom never changes: put() refuses to add, move or drop it', async () => {
    const repository = new LinkedPolicyRepository(new InMemoryDataset(), { clock });
    const other: AccessGrant = { ...parent, id: 'urn:grant:put:other-parent' };
    for (const entry of [parent, other, child, solo]) await written(repository, entry);
    const { derivedFrom: _dropped, ...withoutParent } = child;
    const attempts: AccessGrant[] = [
      { ...child, derivedFrom: { grantId: other.id, depth: 1 } },
      withoutParent,
      { ...solo, derivedFrom: { grantId: parent.id, depth: 1 } },
    ];
    for (const attempt of attempts) {
      const error = await written(repository, attempt).then(() => undefined, (caught: unknown) => caught);
      expect((error as GrantWriteError)?.code).toBe('derivation-changed');
    }
    expect(await repository.grantById(child.id)).toEqual(child);
  });
});

describe('LinkedPolicyRepository.revoke (hard delete)', () => {
  it('answers whether it deleted', async () => {
    const repository = new LinkedPolicyRepository(new InMemoryDataset(), { clock });
    await written(repository, solo);
    expect(await repository.revoke(solo.id)).toBe(true);
    expect(await repository.revoke(solo.id)).toBe(false);
  });

  it('a grant derived while the delete runs is not orphaned: the delete is refused', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds, { clock });
    await written(repository, parent);
    // The child lands after the delete has checked for live children and before the delete lands.
    ds.beforeGrantWrite = async () => { await written(repository, child); };

    const error = await repository.revoke(parent.id).then(() => undefined, (caught: unknown) => caught);

    expect((error as DelegatedGrantsError)?.grantIds).toEqual([child.id]);
    expect(await repository.grantById(parent.id)).toBeDefined();
  });
});

/**
 * A SPARQL store without transactions: every read answers the grant's CURRENT payload (and the
 * registry version), and every update is recorded. `next` is what the grant reads as once an update
 * has been sent, so a conditional write can confirm it landed.
 */
class RecordingSparqlDataset extends SparqlDataset {
  readonly updates: string[] = [];
  readonly selects: string[] = [];
  constructor(private current: AccessGrant | undefined, private next?: AccessGrant) { super(); }

  protected async executeSparqlSelect(sparql: string): Promise<any> {
    this.selects.push(sparql);
    const vars = (sparql.match(/SELECT DISTINCT ([^\n]*)/)?.[1] ?? '').split(/\s+/).map((v) => v.replace(/^\?/, '')).filter(Boolean);
    if (vars.includes('a0_version')) {
      return { head: { vars }, results: { bindings: [{ a0: { type: 'uri', value: 'https://data.create.now/access#registry' }, a0_version: { type: 'literal', value: '4' } }] } };
    }
    const asked = sparql.match(/FILTER\(\?a0 = <([^>]+)>\)/)?.[1];
    const grant = this.current && asked === this.current.id ? this.current : undefined;
    const bindings = grant && vars.includes('a0_payload')
      ? [{ a0: { type: 'uri', value: grant.id }, a0_payload: { type: 'literal', value: serializeGrant(grant) } }]
      : [];
    return { head: { vars }, results: { bindings } };
  }

  protected async executeSparqlUpdate(sparql: string): Promise<void> {
    this.updates.push(sparql);
    if (this.next && sparql.includes(`<${this.next.id}>`)) this.current = this.next;
  }
}

describe('LinkedPolicyRepository writes on a SPARQL store', () => {
  const grantUpdates = (ds: RecordingSparqlDataset, grantId: string) => ds.updates.filter((sparql) => sparql.includes(`<${grantId}>`));
  const incomingLink = (grantId: string) => new RegExp(`\\?\\w+\\s+\\?\\w+\\s+<${grantId}>`);

  it('a new grant is one update that never touches links pointing at it', async () => {
    const ds = new RecordingSparqlDataset(undefined, solo);
    await written(new LinkedPolicyRepository(ds, { clock }), solo);

    const updates = grantUpdates(ds, solo.id);
    expect(updates).toHaveLength(1);
    expect(updates[0]).not.toMatch(incomingLink(solo.id));
  });

  it('an existing grant is replaced by one update, conditional on what was read', async () => {
    const updated: AccessGrant = rev({ ...solo, validity: { until: '2026-11-01T00:00:00.000Z' } });
    const ds = new RecordingSparqlDataset(solo, updated);
    await written(new LinkedPolicyRepository(ds, { clock }), updated);

    const updates = grantUpdates(ds, solo.id);
    expect(updates).toHaveLength(1);
    expect(updates[0]).not.toMatch(incomingLink(solo.id));
    // The WHERE pins the payload that was read: a concurrent change makes it match nothing.
    expect(updates[0]).toContain(JSON.stringify(serializeGrant(solo)).slice(1, 40));
    expect(updates[0]).toMatch(/FILTER\(/);
  });

  it('a revocation is one conditional update of the payload', async () => {
    const revoked: AccessGrant = { ...solo, revocation: REVOCATION };
    const ds = new RecordingSparqlDataset(solo, revoked);
    await revokedAt(new LinkedPolicyRepository(ds, { clock }), solo.id, REVOCATION);

    const updates = grantUpdates(ds, solo.id);
    expect(updates).toHaveLength(1);
    expect(updates[0]).toMatch(/FILTER\(/);
    expect(updates[0]).not.toContain('#assignee>');
  });

  it('bumps the policy version in one update', async () => {
    const ds = new RecordingSparqlDataset(undefined, solo);
    await written(new LinkedPolicyRepository(ds, { clock }), solo);

    expect(ds.updates.filter((sparql) => sparql.includes('<https://data.create.now/access#registry>'))).toHaveLength(1);
  });

  it('a hard delete reads only the grant\'s own descendants, never the whole ledger', async () => {
    const ds = new RecordingSparqlDataset(solo);
    await new LinkedPolicyRepository(ds, { clock }).revoke(solo.id);

    const grantSelects = ds.selects.filter((sparql) => sparql.includes('access#AccessGrant>'));
    expect(grantSelects.length).toBeGreaterThan(0);
    for (const select of grantSelects) expect(select).toMatch(/FILTER\(/);
  });
});
