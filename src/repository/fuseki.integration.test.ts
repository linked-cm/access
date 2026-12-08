/**
 * The repository against a real SPARQL store. Skipped unless ACCESS_TEST_FUSEKI_URL names a
 * THROWAWAY Fuseki dataset with update enabled (for example `http://127.0.0.1:3391/scratch`): every
 * test starts with `DROP ALL` on it.
 *
 *   docker run -d --rm --name access-test-fuseki -p 127.0.0.1:3391:3030 <fuseki image> \
 *     … FusekiServerCmd --mem --update /scratch
 *   ACCESS_TEST_FUSEKI_URL=http://127.0.0.1:3391/scratch npm test -- fuseki
 */
import { describe, expect, it, beforeEach } from '@jest/globals';
import { SparqlDataset } from '@_linked/core/sparql/SparqlDataset';
import type { AccessGrant } from '../contracts/access.js';
import { AccessEvaluator } from '../evaluator/evaluator.js';
import { DelegatedGrantsError, GrantWriteError } from '../evaluator/policyRepository.js';
import { LinkedPolicyRepository } from './linkedPolicyRepository.js';

const BASE = process.env.ACCESS_TEST_FUSEKI_URL;
const describeLive = BASE ? describe : describe.skip;

class FusekiDataset extends SparqlDataset {
  protected async executeSparqlSelect(sparql: string): Promise<any> {
    const response = await fetch(`${BASE}/query`, {
      method: 'POST',
      headers: { 'content-type': 'application/sparql-query', accept: 'application/sparql-results+json' },
      body: sparql,
    });
    if (!response.ok) throw new Error(`select failed: ${response.status} ${await response.text()}`);
    return response.json();
  }

  async executeSparqlUpdate(sparql: string): Promise<void> {
    const response = await fetch(`${BASE}/update`, { method: 'POST', headers: { 'content-type': 'application/sparql-update' }, body: sparql });
    if (!response.ok) throw new Error(`update failed: ${response.status} ${await response.text()}`);
  }

  async count(sparql: string): Promise<number> {
    const json = await this.executeSparqlSelect(sparql);
    return Number(json.results.bindings[0].n.value);
  }
}

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';
const CNACL = 'https://data.create.now/access#';
const NOW = '2026-08-19T12:00:00.000Z';
const holder = (level: string) => `https://webid.example/${level}`;
const id = (level: string) => `urn:grant:live:${level}`;

function grant(level: string, parent?: string, depth = 0, overrides: Partial<AccessGrant> = {}): AccessGrant {
  return {
    id: id(level),
    effect: 'permit',
    assignee: holder(level),
    assigneeKind: 'person',
    actions: ['documents.read'],
    target: { kind: 'project', projectId: PROJECT },
    conditions: [],
    delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 10 } },
    provenance: { grantedBy: parent ? holder(parent) : holder('owner'), grantedAt: '2026-08-01T00:00:00.000Z' },
    policyVersion: 1,
    ...(parent ? { derivedFrom: { grantId: id(parent), depth } } : {}),
    ...overrides,
  };
}
const chain = () => [grant('a'), grant('b', 'a', 1), grant('c', 'b', 2), grant('d', 'c', 3)];
const REVOCATION = { revokedBy: holder('owner'), revokedAt: '2026-08-18T00:00:00.000Z' };

async function access(repository: LinkedPolicyRepository) {
  const evaluator = new AccessEvaluator(repository, {}, () => NOW);
  const result: Record<string, boolean> = {};
  for (const level of ['a', 'b', 'c', 'd']) {
    result[level] = (await evaluator.evaluate({
      context: { actorWebId: holder(level), memberships: [], capabilityActivations: [] },
      action: 'documents.read',
      target: { kind: 'project', projectId: PROJECT },
    })).allowed;
  }
  return result;
}

describeLive('LinkedPolicyRepository on Fuseki', () => {
  const ds = new FusekiDataset();
  // A write dates itself by the repository's clock, so the fixtures move it to when each record
  // says it was written.
  let today = NOW;
  const repository = new LinkedPolicyRepository(ds, { clock: () => today });
  const seed = async (entries: AccessGrant[]) => {
    for (const entry of entries) {
      today = entry.provenance.grantedAt;
      await repository.put(entry);
    }
    today = NOW;
  };
  const revokeWhenItSays = async (grantId: string, revocation: typeof REVOCATION & { includeDelegated?: boolean }) => {
    today = revocation.revokedAt;
    try { return await repository.revokeAsEvent(grantId, revocation); } finally { today = NOW; }
  };
  /** A put that lost: to the other writers (`conflict`), or to a revision that already carries its stamp. */
  const lost = (error: unknown) => error instanceof GrantWriteError && (error.code === 'conflict' || error.code === 'revision-unattributed');

  beforeEach(async () => {
    await ds.executeSparqlUpdate('DROP ALL');
  });

  it('ten concurrent puts leave one payload, one registry version and the derived grant\'s edge', async () => {
    await seed(chain());
    await Promise.all(Array.from({ length: 10 }, (_, n) =>
      repository.put(grant('a', undefined, 0, { policyVersion: n + 2, provenance: { grantedBy: holder('owner'), grantedAt: '2026-08-01T00:00:00.000Z', revisedBy: holder('owner'), revisedAt: NOW } })).catch((error: unknown) => {
        // Losing to the other writers is allowed; writing a broken grant is not.
        if (!lost(error)) throw error;
      })));

    expect(await ds.count(`SELECT (COUNT(?p) AS ?n) WHERE { <${id('a')}> <${CNACL}payload> ?p }`)).toBe(1);
    expect(await ds.count(`SELECT (COUNT(?v) AS ?n) WHERE { <${CNACL}registry> <${CNACL}version> ?v }`)).toBe(1);
    expect(await ds.count(`SELECT (COUNT(*) AS ?n) WHERE { <${id('b')}> <${CNACL}derivedFromGrant> <${id('a')}> }`)).toBe(1);
  });

  it('a revocation racing puts is never undone', async () => {
    await seed([grant('a')]);
    const puts = Array.from({ length: 5 }, (_, n) =>
      repository.put(grant('a', undefined, 0, { policyVersion: n + 2, provenance: { grantedBy: holder('owner'), grantedAt: '2026-08-01T00:00:00.000Z', revisedBy: holder('owner'), revisedAt: NOW } })).catch((error: unknown) => error));
    // The revocation is made now, while the puts run.
    const cascade = { revokedBy: holder('owner'), revokedAt: NOW, includeDelegated: true };
    await Promise.all([...puts, repository.revokeAsEvent(id('a'), cascade)]);

    expect((await repository.grantById(id('a')))?.revocation).toEqual(cascade);
    expect(await ds.count(`SELECT (COUNT(?p) AS ?n) WHERE { <${id('a')}> <${CNACL}payload> ?p }`)).toBe(1);
  });

  it('a plain revocation of B keeps C and D; includeDelegated voids them; A is unaffected', async () => {
    await seed(chain());
    await revokeWhenItSays(id('b'), REVOCATION);
    expect(await access(repository)).toEqual({ a: true, b: false, c: true, d: true });

    await revokeWhenItSays(id('b'), { ...REVOCATION, includeDelegated: true });
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('a hard delete of B is refused while C and D are live', async () => {
    await seed(chain());
    const error = await repository.revoke(id('b')).then(() => undefined, (caught: unknown) => caught);
    expect((error as DelegatedGrantsError).grantIds).toEqual([id('c'), id('d')]);
    expect(await repository.grantById(id('b'))).toBeDefined();
  });
});
