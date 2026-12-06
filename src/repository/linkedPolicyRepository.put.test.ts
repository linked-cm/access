/**
 * put() replaces a grant's own fields in ONE write and leaves everything else alone:
 * - links that point AT the grant survive (a derived grant's `cnacl:derivedFromGrant` edge to its
 *   parent, or any app node that links to the grant);
 * - the store never passes through a state where the grant is missing or doubled, whether the
 *   write fails or another put runs at the same time.
 *
 * Runs against core's InMemoryDataset (the store with real write semantics in this suite) and a
 * SPARQL dataset that only records what it is sent.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import { SparqlDataset } from '@_linked/core/sparql/SparqlDataset';
import type { IDataset } from '@_linked/core/interfaces/IDataset';
import { type AccessGrant, serializeGrant } from '../contracts/access.js';
import { AccessGrantEntity } from '../shapes/AccessGrantEntity.js';
import { revokeGrantAsEvent } from '../templates/grantTemplates.js';
import { LinkedPolicyRepository } from './linkedPolicyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';

const parent: AccessGrant = {
  id: 'urn:grant:put:parent',
  effect: 'permit',
  assignee: 'https://webid.example/manager',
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
  actions: ['documents.read'],
  target: { kind: 'project', projectId: PROJECT },
  conditions: [],
  validity: { until: '2026-12-31T00:00:00.000Z' },
  provenance: { grantedBy: parent.assignee, grantedAt: '2026-08-02T00:00:00.000Z' },
  derivedFrom: { grantId: parent.id, depth: 1 },
  policyVersion: 1,
};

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

  private async afterWrite() {
    if (this.watchedId) this.states.push(await storedGrant(this, this.watchedId));
  }

  private refuse(query: any) {
    if (this.failGrantWrites && String(query?.shape?.id ?? '').includes('AccessGrant')) {
      throw new Error('store unreachable');
    }
  }

  override async createQuery(query: any) {
    this.refuse(query);
    const result = await super.createQuery(query);
    await this.afterWrite();
    return result;
  }

  override async updateQuery(query: any) {
    this.refuse(query);
    const result = await super.updateQuery(query);
    await this.afterWrite();
    return result;
  }

  override async deleteQuery(query: any) {
    const result = await super.deleteQuery(query);
    await this.afterWrite();
    return result;
  }
}

describe('LinkedPolicyRepository.put keeps links', () => {
  it('re-putting a parent keeps the derivedFromGrant edge of the grants derived from it', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds);
    await repository.put(parent);
    await repository.put(child);
    expect(await derivedFrom(ds, parent.id)).toEqual([child.id]);

    await repository.put({ ...parent, validity: { until: '2027-01-01T00:00:00.000Z' } });

    expect(await derivedFrom(ds, parent.id)).toEqual([child.id]);
    expectConsistent(await storedGrant(ds, child.id), child);
  });

  it('revoking the parent as an event (a put) keeps the edge', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds);
    await repository.put(parent);
    await repository.put(child);

    await revokeGrantAsEvent(repository, parent.id, { revokedBy: 'https://webid.example/owner', revokedAt: '2026-09-01T00:00:00.000Z' });

    expect(await derivedFrom(ds, parent.id)).toEqual([child.id]);
  });

  it('a put() round trip keeps the grant\'s own derivedFromGrant and every field', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds);
    await repository.put(parent);
    await repository.put(child);
    const updated: AccessGrant = { ...child, validity: { from: '2026-08-03T00:00:00.000Z', until: '2026-11-30T00:00:00.000Z' } };

    await repository.put(updated);

    expectConsistent(await storedGrant(ds, child.id), updated);
    expect(await repository.grantById(child.id)).toEqual(updated);
  });

  it('a field the new grant no longer has is cleared, and lists are replaced, not merged', async () => {
    const ds = new InMemoryDataset();
    const repository = new LinkedPolicyRepository(ds);
    await repository.put(child);
    // No validity and no parent any more, and a different action list.
    const { validity: _validity, derivedFrom: _derivedFrom, ...rest } = child;
    const narrowed: AccessGrant = { ...rest, actions: ['documents.commit'] };

    await repository.put(narrowed);

    expectConsistent(await storedGrant(ds, child.id), narrowed);
  });
});

describe('LinkedPolicyRepository.put is atomic', () => {
  it('a store failure during put leaves the previous grant, whole', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds);
    await repository.put(child);

    ds.failGrantWrites = true;
    await expect(repository.put({ ...child, actions: ['documents.read'], validity: undefined })).rejects.toThrow('store unreachable');
    ds.failGrantWrites = false;

    expectConsistent(await storedGrant(ds, child.id), child);
  });

  it('the store never holds the grant missing or doubled while put runs', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds);
    await repository.put(child);

    ds.watchedId = child.id;
    const updated: AccessGrant = { ...child, validity: { until: '2026-10-31T00:00:00.000Z' } };
    await repository.put(updated);

    expect(ds.states.length).toBeGreaterThan(0);
    for (const state of ds.states) expect(state).toHaveLength(1);
    expectConsistent(await storedGrant(ds, child.id), updated);
  });

  it('concurrent puts of one grant leave exactly one consistent grant, with no gap on the way', async () => {
    const ds = new WatchedDataset();
    const repository = new LinkedPolicyRepository(ds);
    await repository.put(child);

    ds.watchedId = child.id;
    const first: AccessGrant = { ...child, validity: { until: '2026-10-01T00:00:00.000Z' } };
    const second: AccessGrant = { ...child, actions: ['documents.read'], validity: { from: '2026-08-05T00:00:00.000Z' } };
    await Promise.all([repository.put(first), repository.put(second)]);

    for (const state of ds.states) expect(state).toHaveLength(1);
    const rows = await storedGrant(ds, child.id);
    const winner = rows[0]?.payload === serializeGrant(first) ? first : second;
    expectConsistent(rows, winner);
  });
});

/** A SPARQL store that answers every read with no rows and records every update it is sent. */
class RecordingSparqlDataset extends SparqlDataset {
  readonly updates: string[] = [];
  protected async executeSparqlSelect(): Promise<any> {
    return { head: { vars: [] }, results: { bindings: [] } };
  }
  protected async executeSparqlUpdate(sparql: string): Promise<void> {
    this.updates.push(sparql);
  }
}

describe('LinkedPolicyRepository.put on a SPARQL store', () => {
  it('writes the grant in one update that never touches links pointing at it', async () => {
    const ds = new RecordingSparqlDataset();
    await new LinkedPolicyRepository(ds).put(child);

    const grantUpdates = ds.updates.filter((sparql) => sparql.includes(`<${child.id}>`));
    expect(grantUpdates).toHaveLength(1);
    // No triple pattern with the grant in object position (`?s ?p <grant>`).
    expect(grantUpdates[0]).not.toMatch(new RegExp(`\\?\\w+\\s+\\?\\w+\\s+<${child.id}>`));
    expect(grantUpdates[0]).toContain(`<https://data.create.now/access#derivedFromGrant> <${parent.id}>`);
  });

  it('bumps the policy version in one update', async () => {
    const ds = new RecordingSparqlDataset();
    await new LinkedPolicyRepository(ds).put(child);

    expect(ds.updates.filter((sparql) => sparql.includes('<https://data.create.now/access#registry>'))).toHaveLength(1);
  });
});
