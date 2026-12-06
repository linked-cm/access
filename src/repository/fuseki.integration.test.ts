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
  const repository = new LinkedPolicyRepository(ds, { clock: () => NOW });

  beforeEach(async () => {
    await ds.executeSparqlUpdate('DROP ALL');
  });

  it('ten concurrent puts leave one payload, one registry version and the derived grant\'s edge', async () => {
    for (const entry of chain()) await repository.put(entry);
    await Promise.all(Array.from({ length: 10 }, (_, n) =>
      repository.put(grant('a', undefined, 0, { policyVersion: n + 2, provenance: { grantedBy: holder('owner'), grantedAt: '2026-08-01T00:00:00.000Z', revisedBy: holder('owner'), revisedAt: NOW } })).catch((error: unknown) => {
        // Losing every retry to the other writers is allowed; writing a broken grant is not.
        if (!(error instanceof GrantWriteError && error.code === 'conflict')) throw error;
      })));

    expect(await ds.count(`SELECT (COUNT(?p) AS ?n) WHERE { <${id('a')}> <${CNACL}payload> ?p }`)).toBe(1);
    expect(await ds.count(`SELECT (COUNT(?v) AS ?n) WHERE { <${CNACL}registry> <${CNACL}version> ?v }`)).toBe(1);
    expect(await ds.count(`SELECT (COUNT(*) AS ?n) WHERE { <${id('b')}> <${CNACL}derivedFromGrant> <${id('a')}> }`)).toBe(1);
  });

  it('a revocation racing puts is never undone', async () => {
    await repository.put(grant('a'));
    const cascade = { ...REVOCATION, includeDelegated: true };
    const puts = Array.from({ length: 5 }, (_, n) =>
      repository.put(grant('a', undefined, 0, { policyVersion: n + 2, provenance: { grantedBy: holder('owner'), grantedAt: '2026-08-01T00:00:00.000Z', revisedBy: holder('owner'), revisedAt: NOW } })).catch((error: unknown) => error));
    await Promise.all([...puts, repository.revokeAsEvent(id('a'), cascade)]);

    expect((await repository.grantById(id('a')))?.revocation).toEqual(cascade);
    expect(await ds.count(`SELECT (COUNT(?p) AS ?n) WHERE { <${id('a')}> <${CNACL}payload> ?p }`)).toBe(1);
  });

  it('a plain revocation of B keeps C and D; includeDelegated voids them; A is unaffected', async () => {
    for (const entry of chain()) await repository.put(entry);
    await repository.revokeAsEvent(id('b'), REVOCATION);
    expect(await access(repository)).toEqual({ a: true, b: false, c: true, d: true });

    await repository.revokeAsEvent(id('b'), { ...REVOCATION, includeDelegated: true });
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('a hard delete of B is refused while C and D are live', async () => {
    for (const entry of chain()) await repository.put(entry);
    const error = await repository.revoke(id('b')).then(() => undefined, (caught: unknown) => caught);
    expect((error as DelegatedGrantsError).grantIds).toEqual([id('c'), id('d')]);
    expect(await repository.grantById(id('b'))).toBeDefined();
  });
});
