/**
 * Delegation: who keeps access when a grant in the middle of a chain ends.
 *
 * A derived grant stands on its own. When B's grant ends (revoked, expired, or B left the position
 * it came with), the grants B gave (C, and D below it) stay valid: their holders changed nothing.
 * B's RECORD still bounds them (actions, target, depth, `until`), at every level of the chain.
 * Only a revocation that says so (`includeDelegated`) voids everything below it, for compromise or
 * misuse. A hard delete may not remove a record that live grants below it depend on.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import type { AccessGrant, AccessRequest } from '../contracts/access.js';
import { effectiveAccessForActor } from '../queries/effectiveAccess.js';
import { LinkedPolicyRepository } from '../repository/linkedPolicyRepository.js';
import { revokeGrantAsEvent } from '../templates/grantTemplates.js';
import { AccessEvaluator } from './evaluator.js';
import { DelegatedGrantsError, InMemoryPolicyRepository, type WritablePolicyRepository } from './policyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';
const OTHER_PROJECT = 'https://create.now/data/workspace/acme/project/other';
const NOW = '2026-08-19T12:00:00.000Z';
const OWNER = 'https://webid.example/owner';
const PLAIN = { revokedBy: OWNER, revokedAt: '2026-08-18T00:00:00.000Z' };
const CASCADE = { ...PLAIN, includeDelegated: true };

const LEVELS = ['a', 'b', 'c', 'd'] as const;
type Level = (typeof LEVELS)[number] | string;
const holder = (level: Level) => `https://webid.example/${level}`;
const id = (level: Level) => `urn:grant:chain:${level}`;

/** A permit for `level`, derived from `parent` (if any) at `depth`; everyone may re-grant reads. */
function grant(level: Level, parent?: Level, depth = 0, overrides: Partial<AccessGrant> = {}): AccessGrant {
  return {
    id: id(level),
    effect: 'permit',
    assignee: holder(level),
    actions: ['documents.read'],
    target: { kind: 'project', projectId: PROJECT },
    conditions: [],
    delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 10 } },
    provenance: { grantedBy: parent ? holder(parent) : OWNER, grantedAt: '2026-08-01T00:00:00.000Z' },
    policyVersion: 1,
    ...(parent ? { derivedFrom: { grantId: id(parent), depth } } : {}),
    ...overrides,
  };
}

/** A → B → C → D. */
const chain = (overrides: Partial<Record<(typeof LEVELS)[number], Partial<AccessGrant>>> = {}) => [
  grant('a', undefined, 0, overrides.a),
  grant('b', 'a', 1, overrides.b),
  grant('c', 'b', 2, overrides.c),
  grant('d', 'c', 3, overrides.d),
];

function repositoryWith(grants: AccessGrant[]): InMemoryPolicyRepository {
  const repository = new InMemoryPolicyRepository();
  for (const entry of grants) repository.put(entry);
  return repository;
}

const readRequest = (level: Level, memberships: AccessRequest['context']['memberships'] = []): AccessRequest => ({
  context: { actorWebId: holder(level), memberships, capabilityActivations: [] },
  action: 'documents.read',
  target: { kind: 'project', projectId: PROJECT },
});

/** Which holders may read, by level. */
async function access(repository: WritablePolicyRepository, levels: readonly Level[] = LEVELS, at = NOW) {
  const evaluator = new AccessEvaluator(repository, {}, () => at);
  const result: Record<string, boolean> = {};
  for (const level of levels) result[level] = (await evaluator.evaluate(readRequest(level))).allowed;
  return result;
}

const ALL = { a: true, b: true, c: true, d: true };

describe('a derived grant stands on its own', () => {
  it('an intact chain permits every level', async () => {
    expect(await access(repositoryWith(chain()))).toEqual(ALL);
  });

  it('B revoked without includeDelegated: C and D keep access', async () => {
    const repository = repositoryWith(chain());
    await revokeGrantAsEvent(repository, id('b'), PLAIN);
    expect(await access(repository)).toEqual({ a: true, b: false, c: true, d: true });
  });

  it('B left the position its grant came with: C and D keep access', async () => {
    // B's grant is held through a membership; B no longer holds it, the grant itself is unchanged.
    const membership = 'urn:membership:b-manager';
    const repository = repositoryWith(chain({ b: { assignee: membership } }));
    const evaluator = new AccessEvaluator(repository, {}, () => NOW);
    const asManager = [{ id: membership, role: 'member', scope: { kind: 'project' as const, projectId: PROJECT } }];
    expect((await evaluator.evaluate(readRequest('b', asManager))).allowed).toBe(true);
    expect(await access(repository)).toEqual({ a: true, b: false, c: true, d: true });
  });

  it('B expired: C and D are not voided by it, and end by their own until, which may not pass B\'s', async () => {
    const until = '2026-09-01T00:00:00.000Z';
    // C and D were granted until B's own end: the most B's record allows.
    const repository = repositoryWith(chain({ b: { validity: { until } }, c: { validity: { until } }, d: { validity: { until } } }));
    expect(await access(repository, LEVELS, NOW)).toEqual(ALL);
    expect(await access(repository, LEVELS, until)).toEqual({ a: true, b: false, c: false, d: false });
    // A child that tried to outlive B's record is refused even while B is valid.
    const outliving = grant('e', 'b', 2, { validity: { until: '2026-10-01T00:00:00.000Z' } });
    repository.put(outliving);
    expect(await access(repository, ['e'], NOW)).toEqual({ e: false });
  });

  it('nothing B gave is in force before B\'s own grant starts', async () => {
    const repository = repositoryWith(chain({ b: { validity: { from: '2026-09-01T00:00:00.000Z' } } }));
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('after B ends, B\'s record still bounds what B gave', async () => {
    const repository = repositoryWith(chain());
    await revokeGrantAsEvent(repository, id('b'), PLAIN);
    repository.put(grant('wider-action', 'b', 2, { actions: ['documents.read', 'documents.commit'] }));
    repository.put(grant('wider-target', 'b', 2, { target: { kind: 'project', projectId: OTHER_PROJECT } }));
    repository.put(grant('within', 'b', 2));
    const shallow = repositoryWith([
      grant('a', undefined, 0, { delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 1 } } }),
      grant('b', 'a', 2),
    ]);
    expect(await access(repository, ['c', 'd', 'wider-action', 'within'])).toEqual({ c: true, d: true, 'wider-action': false, within: true });
    const otherTarget = await new AccessEvaluator(repository, {}, () => NOW).evaluate({
      ...readRequest('wider-target'), target: { kind: 'project', projectId: OTHER_PROJECT },
    });
    expect(otherTarget.allowed).toBe(false);
    expect(await access(shallow, ['b'])).toEqual({ b: false });
  });
});

describe('revocation with includeDelegated', () => {
  it('on B: C and D are void, A is unaffected', async () => {
    const repository = repositoryWith(chain());
    await revokeGrantAsEvent(repository, id('b'), CASCADE);
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('on A: B, C and D are void', async () => {
    const repository = repositoryWith(chain());
    await revokeGrantAsEvent(repository, id('a'), CASCADE);
    expect(await access(repository)).toEqual({ a: false, b: false, c: false, d: false });
  });

  it('a plain revocation can be widened later, keeping who revoked it and when', async () => {
    const repository = repositoryWith(chain());
    await revokeGrantAsEvent(repository, id('b'), PLAIN);
    const later = { revokedBy: 'https://webid.example/auditor', revokedAt: '2026-08-19T00:00:00.000Z', includeDelegated: true };
    const widened = await revokeGrantAsEvent(repository, id('b'), later);
    expect(widened?.revocation).toEqual(CASCADE);
    expect((await repository.grantById(id('b')))?.revocation).toEqual(CASCADE);
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('the explainability views agree with enforcement', async () => {
    const plain = repositoryWith(chain());
    await revokeGrantAsEvent(plain, id('b'), PLAIN);
    expect((await effectiveAccessForActor(plain, { actorWebId: holder('d'), membershipIds: [] })).map(({ grant: g }) => g.id)).toEqual([id('d')]);

    const cascaded = repositoryWith(chain());
    await revokeGrantAsEvent(cascaded, id('b'), CASCADE);
    expect(await effectiveAccessForActor(cascaded, { actorWebId: holder('d'), membershipIds: [] })).toEqual([]);
  });
});

describe('the whole chain is checked', () => {
  it('a link that breaks its parent\'s bounds voids every level below it', async () => {
    // C claims an action B may not hand on; D is derived from C.
    const repository = repositoryWith(chain({ c: { actions: ['documents.read', 'documents.commit'] } }));
    expect(await access(repository)).toEqual({ a: true, b: true, c: false, d: false });
  });

  it('a grant that understates its depth is void', async () => {
    const repository = repositoryWith(chain({ d: { derivedFrom: { grantId: id('c'), depth: 1 } } }));
    expect(await access(repository)).toEqual({ a: true, b: true, c: true, d: false });
  });

  it('a cycle has no root: it permits nobody and the walk terminates', async () => {
    // a → b → c → a
    const repository = repositoryWith([grant('a', 'c', 3), grant('b', 'a', 1), grant('c', 'b', 2)]);
    expect(await access(repository, ['a', 'b', 'c'])).toEqual({ a: false, b: false, c: false });
  });

  it('a chain that leads into a cycle permits nobody, and a cascade on it terminates', async () => {
    // d → c → b → a → c
    const repository = repositoryWith([grant('a', 'c', 9), grant('b', 'a', 9), grant('c', 'b', 9), grant('d', 'c', 9)]);
    expect(await access(repository)).toEqual({ a: false, b: false, c: false, d: false });
    await revokeGrantAsEvent(repository, id('b'), CASCADE);
    expect(await access(repository)).toEqual({ a: false, b: false, c: false, d: false });
  });

  it('a grant derived from itself permits nothing', async () => {
    expect(await access(repositoryWith([grant('a', 'a', 1)]), ['a'])).toEqual({ a: false });
  });
});

describe('hard delete never orphans live delegated grants', () => {
  const repositories: Array<[string, () => WritablePolicyRepository]> = [
    ['in memory', () => new InMemoryPolicyRepository()],
    ['linked', () => new LinkedPolicyRepository(new InMemoryDataset())],
  ];

  for (const [name, make] of repositories) {
    it(`${name}: deleting B while C and D depend on it is refused and changes nothing`, async () => {
      const repository = make();
      for (const entry of chain()) await repository.put(entry);
      const version = await repository.policyVersion();

      const error = await Promise.resolve().then(() => repository.revoke(id('b'))).then(() => undefined, (caught: unknown) => caught);

      expect(error).toBeInstanceOf(DelegatedGrantsError);
      expect((error as DelegatedGrantsError).grantIds).toEqual([id('c'), id('d')]);
      expect(await repository.grantById(id('b'))).toBeDefined();
      expect(await repository.policyVersion()).toBe(version);
      expect(await access(repository)).toEqual(ALL);
    });

    it(`${name}: a grant with nothing live below it deletes as before`, async () => {
      const repository = make();
      for (const entry of chain()) await repository.put(entry);
      await repository.revoke(id('d'));
      expect(await repository.grantById(id('d'))).toBeUndefined();

      // C revoked with includeDelegated: nothing below B is live any more.
      await revokeGrantAsEvent(repository, id('c'), CASCADE);
      await repository.revoke(id('b'));
      expect(await repository.grantById(id('b'))).toBeUndefined();
    });

    it(`${name}: a plainly revoked child still counts when a live grant hangs below it`, async () => {
      const repository = make();
      for (const entry of chain()) await repository.put(entry);
      await revokeGrantAsEvent(repository, id('c'), PLAIN);
      const error = await Promise.resolve().then(() => repository.revoke(id('b'))).then(() => undefined, (caught: unknown) => caught);
      expect((error as DelegatedGrantsError).grantIds).toEqual([id('d')]);
    });
  }
});
