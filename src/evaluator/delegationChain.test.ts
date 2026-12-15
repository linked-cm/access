/**
 * Delegation: who keeps access when a grant in the middle of a chain ends.
 *
 * A derived grant stands on its own. When B's grant ends (revoked, expired, or B left the position
 * it came with), the grants B gave BEFORE that (C, and D below it) stay valid: their holders changed
 * nothing. An ended grant never mints new ones. B's RECORD still bounds what B gave (actions,
 * target, depth, `until`, conditions, effect), at every level of the chain. Only a revocation that
 * says so (`includeDelegated`) voids everything below it, for compromise or misuse. A hard delete
 * may not remove a record that live grants below it depend on.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import { type AccessGrant, type AccessRequest, type AccessRevocation, type Holding, serializeGrant } from '../contracts/access.js';
import { effectiveAccessForActor, subjectsForTarget } from '../queries/effectiveAccess.js';
import { LinkedPolicyRepository } from '../repository/linkedPolicyRepository.js';
import { revokeGrantAsEvent } from '../templates/grantTemplates.js';
import { AccessEvaluator, type HoldingResolver, MAX_DELEGATION_DEPTH } from './evaluator.js';
import {
  DelegatedGrantsError, GrantWriteError, InMemoryPolicyRepository, type WritablePolicyRepository,
} from './policyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';
const OTHER_PROJECT = 'https://create.now/data/workspace/acme/project/other';
const NOW = '2026-08-19T12:00:00.000Z';
/**
 * The repositories' clock. A write dates itself by it, so a fixture moves it to when each record
 * says it was written (`at`), and back to NOW.
 */
let today = NOW;
const clock = () => today;
async function at<T>(time: string, write: () => T | Promise<T>): Promise<T> {
  today = time;
  try { return await write(); } finally { today = NOW; }
}
/** Put a grant when it says it was granted (or revised). */
const written = (repository: WritablePolicyRepository, entry: AccessGrant) =>
  at(entry.provenance.revisedAt ?? entry.provenance.grantedAt, () => repository.put(entry));
/** Record a revocation when it says it was made. */
const revoked = (repository: WritablePolicyRepository, grantId: string, revocation: AccessRevocation) =>
  at(revocation.revokedAt, () => revokeGrantAsEvent(repository, grantId, revocation));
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
    assigneeKind: 'person',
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

/** Grants written through put(), each when it says it was granted; the clock then reads NOW. */
async function repositoryWith(grants: AccessGrant[]): Promise<InMemoryPolicyRepository> {
  const repository = new InMemoryPolicyRepository({ clock });
  for (const entry of grants) await written(repository, entry);
  return repository;
}

/** Grants as they may sit in a store (older writers, other tools): loaded without write checks. */
function stored(grants: AccessGrant[]): InMemoryPolicyRepository {
  return InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: grants.map(serializeGrant) }, { clock });
}

const readRequest = (level: Level, memberships: AccessRequest['context']['memberships'] = [], target = PROJECT): AccessRequest => ({
  context: { actorWebId: holder(level), memberships, capabilityActivations: [] },
  action: 'documents.read',
  target: { kind: 'project', projectId: target },
});

/** Which holders may read, by level. */
async function access(repository: WritablePolicyRepository, levels: readonly Level[] = LEVELS, at = NOW, resolvers = {}, holdings?: HoldingResolver) {
  const evaluator = new AccessEvaluator(repository, resolvers, () => at, holdings ? { holdings } : {});
  const result: Record<string, boolean> = {};
  for (const level of levels) result[level] = (await evaluator.evaluate(readRequest(level))).allowed;
  return result;
}

const ALL = { a: true, b: true, c: true, d: true };

/** Run a write and answer what it threw (or undefined), for sync and async repositories alike. */
const thrown = (write: () => unknown) => Promise.resolve().then(write).then(() => undefined, (caught: unknown) => caught);

describe('a derived grant stands on its own', () => {
  it('an intact chain permits every level', async () => {
    expect(await access(await repositoryWith(chain()))).toEqual(ALL);
  });

  it('B revoked without includeDelegated: C and D keep access', async () => {
    const repository = await repositoryWith(chain());
    await revoked(repository, id('b'), PLAIN);
    expect(await access(repository)).toEqual({ a: true, b: false, c: true, d: true });
  });

  it('B left the position its grant came with: C and D keep access', async () => {
    // B's grant is held through a membership. B gave C its grant while holding it, and left on the
    // 15th; the grant itself is unchanged.
    const membership = 'urn:membership:b-manager';
    const left: Holding = {
      holder: holder('b'), kind: 'membership', held: membership, organization: 'urn:org:acme',
      interval: { from: '2026-07-01T00:00:00.000Z', until: '2026-08-15T00:00:00.000Z' },
      issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z', selfAssigned: false,
    };
    const holdings: HoldingResolver = async ({ holder: who }) => (who === left.holder ? [left] : []);
    const repository = stored(chain({ b: { assignee: membership, assigneeKind: 'membership' } }));
    const evaluator = new AccessEvaluator(repository, {}, () => NOW, { holdings });
    const asManager = [{ id: membership, role: 'member', scope: { kind: 'project' as const, projectId: PROJECT } }];
    expect((await evaluator.evaluate(readRequest('b', asManager))).allowed).toBe(true);
    expect(await access(repository, LEVELS, NOW, {}, holdings)).toEqual({ a: true, b: false, c: true, d: true });
    // Without the app's membership records nobody can tell who held it: C and D fail closed.
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('B expired: C and D are not voided by it, and end by their own until, which may not pass B\'s', async () => {
    const until = '2026-09-01T00:00:00.000Z';
    // C and D were granted until B's own end: the most B's record allows.
    const repository = await repositoryWith(chain({ b: { validity: { until } }, c: { validity: { until } }, d: { validity: { until } } }));
    expect(await access(repository, LEVELS, NOW)).toEqual(ALL);
    expect(await access(repository, LEVELS, until)).toEqual({ a: true, b: false, c: false, d: false });
    // A child that tried to outlive B's record is refused when written, and void if stored anyway.
    const outliving = grant('e', 'b', 2, { validity: { until: '2026-10-01T00:00:00.000Z' }, provenance: { grantedBy: holder('b'), grantedAt: NOW } });
    expect(((await thrown(() => repository.put(outliving))) as GrantWriteError)?.code).toBe('delegation-invalid');
    const withOutliving = stored([...chain({ b: { validity: { until } } }), outliving]);
    expect(await access(withOutliving, ['e'], NOW)).toEqual({ e: false });
  });

  it('nothing B gave is in force before B\'s own grant starts', async () => {
    const repository = stored(chain({ b: { validity: { from: '2026-09-01T00:00:00.000Z' } } }));
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('after B ends, B\'s record still bounds what B gave before it ended', async () => {
    const repository = stored([
      ...chain({ b: { revocation: PLAIN } }),
      grant('wider-action', 'b', 2, { actions: ['documents.read', 'documents.commit'] }),
      grant('wider-target', 'b', 2, { target: { kind: 'project', projectId: OTHER_PROJECT } }),
      grant('within', 'b', 2),
    ]);
    expect(await access(repository, ['c', 'd', 'wider-action', 'within'])).toEqual({ c: true, d: true, 'wider-action': false, within: true });
    const otherTarget = await new AccessEvaluator(repository, {}, () => NOW).evaluate(readRequest('wider-target', [], OTHER_PROJECT));
    expect(otherTarget.allowed).toBe(false);
  });
});

describe('an ended grant mints nothing', () => {
  it('a grant derived after its parent was revoked is void, one derived before keeps working', async () => {
    const repository = stored([
      ...chain({ b: { revocation: PLAIN } }),
      grant('late', 'b', 2, { provenance: { grantedBy: holder('b'), grantedAt: '2026-08-18T00:00:00.000Z' } }),
      grant('early', 'b', 2, { provenance: { grantedBy: holder('b'), grantedAt: '2026-08-17T23:59:59.999Z' } }),
    ]);
    expect(await access(repository, ['c', 'late', 'early'])).toEqual({ c: true, late: false, early: true });
  });

  it('a grant derived after its parent\'s until, or before its parent\'s from, is void', async () => {
    const repository = stored([
      grant('a'),
      grant('b', 'a', 1, { validity: { from: '2026-08-10T00:00:00.000Z', until: '2026-12-01T00:00:00.000Z' } }),
      grant('too-early', 'b', 2, { validity: { until: '2026-12-01T00:00:00.000Z' }, provenance: { grantedBy: holder('b'), grantedAt: '2026-08-05T00:00:00.000Z' } }),
      grant('too-late', 'b', 2, { validity: { until: '2026-12-01T00:00:00.000Z' }, provenance: { grantedBy: holder('b'), grantedAt: '2026-12-01T00:00:00.000Z' } }),
      grant('in-time', 'b', 2, { validity: { until: '2026-12-01T00:00:00.000Z' }, provenance: { grantedBy: holder('b'), grantedAt: '2026-08-11T00:00:00.000Z' } }),
    ]);
    expect(await access(repository, ['too-early', 'too-late', 'in-time'])).toEqual({ 'too-early': false, 'too-late': false, 'in-time': true });
  });

  it('put() refuses a new grant derived from a parent that has ended by the repository\'s clock', async () => {
    const cases: Array<[string, Partial<AccessGrant>]> = [
      ['revoked', { revocation: PLAIN }],
      ['expired', { validity: { until: '2026-08-19T00:00:00.000Z' } }],
      ['not started', { validity: { from: '2026-08-20T00:00:00.000Z' } }],
    ];
    for (const [label, b] of cases) {
      const repository = stored([grant('a'), grant('b', 'a', 1, b)]);
      // Granted now, by the repository's clock: the parent has ended (or not started) by then.
      const child = grant('c', 'b', 2, { validity: { until: '2026-08-19T00:00:00.000Z' }, provenance: { grantedBy: holder('b'), grantedAt: NOW } });
      const error = await thrown(() => repository.put(child));
      expect({ label, error: (error as GrantWriteError)?.code }).toEqual({ label, error: 'delegation-invalid' });
      expect(await repository.grantById(id('c'))).toBeUndefined();
    }
  });

  it('a grant derived before its parent ended can still be narrowed', async () => {
    const repository = await repositoryWith(chain());
    await revoked(repository, id('b'), PLAIN);
    const c = grant('c', 'b', 2);
    const narrowed = { ...c, validity: { until: '2026-08-30T00:00:00.000Z' }, provenance: { ...c.provenance, revisedBy: holder('b'), revisedAt: NOW } };
    await repository.put(narrowed);
    expect(await repository.grantById(id('c'))).toEqual(narrowed);
  });
});

describe('a parent\'s conditions and effect bind what it gave', () => {
  it('an unresolvable condition on the parent denies the unconditioned child', async () => {
    const repository = stored([grant('a', undefined, 0, { conditions: [{ kind: 'resolver', resolver: 'vc', config: {} }] }), grant('b', 'a', 1)]);
    const decision = await new AccessEvaluator(repository, {}, () => NOW).evaluate(readRequest('b'));
    expect(decision.allowed).toBe(false);
    expect(decision.unresolvedConditions).toEqual([{ grantId: id('b'), resolver: 'vc' }]);
    expect(await access(repository, ['b'], NOW, { vc: async () => true })).toEqual({ b: true });
    expect(await access(repository, ['b'], NOW, { vc: async () => false })).toEqual({ b: false });
  });

  it('the parent\'s scope and role conditions are checked against the child\'s request', async () => {
    const repository = stored([
      grant('a', undefined, 0, {
        target: { kind: 'workspace', workspaceId: 'https://create.now/data/workspace/acme' },
        conditions: [{ kind: 'scope', selector: { kind: 'project', projectId: PROJECT } }, { kind: 'role', role: 'admin' }],
      }),
      grant('b', 'a', 1, { target: { kind: 'workspace', workspaceId: 'https://create.now/data/workspace/acme' } }),
    ]);
    const evaluator = new AccessEvaluator(repository, {}, () => NOW);
    const as = (role: string) => [{ id: 'urn:membership:b', role, scope: { kind: 'project' as const, projectId: PROJECT } }];
    expect((await evaluator.evaluate(readRequest('b', as('admin')))).allowed).toBe(true);
    expect((await evaluator.evaluate(readRequest('b', as('member')))).allowed).toBe(false);
    expect((await evaluator.evaluate(readRequest('b', as('admin'), OTHER_PROJECT))).allowed).toBe(false);
  });

  it('only a permit can be a parent: a grant derived from a prohibit is void, and put() refuses it', async () => {
    const prohibit = grant('a', undefined, 0, { effect: 'prohibit', assignee: 'urn:membership:somebody-else' });
    expect(await access(stored([prohibit, grant('b', 'a', 1)]), ['b'])).toEqual({ b: false });
    const repository = stored([prohibit]);
    const fromProhibit = grant('b', 'a', 1, { provenance: { grantedBy: holder('a'), grantedAt: NOW } });
    expect(((await thrown(() => repository.put(fromProhibit))) as GrantWriteError)?.code).toBe('delegation-invalid');
  });
});

describe('depth', () => {
  it('the smallest maxDepth above a grant binds it: a delegate cannot raise it', async () => {
    const repository = stored(chain({
      a: { delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 1 } } },
      b: { delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 9 } } },
    }));
    expect(await access(repository)).toEqual({ a: true, b: true, c: false, d: false });
  });

  it('each depth must be its parent\'s plus one: a gap either way is void', async () => {
    for (const depth of [4, 2, 1]) {
      const repository = stored([...chain().slice(0, 3), grant('d', 'c', depth)]);
      expect({ depth, d: (await access(repository, ['d'])).d }).toEqual({ depth, d: false });
    }
  });

  it('a depth that is not a whole number >= 1 is not a grant', () => {
    for (const depth of [0, -1, 2.5]) expect(() => serializeGrant(grant('d', 'c', depth))).toThrow(/derivedFrom/);
  });

  it(`a chain deeper than ${MAX_DELEGATION_DEPTH} links is void`, async () => {
    const bounds = { delegable: true, attenuation: { actions: ['documents.read' as const], maxDepth: 1000 } };
    const levels = Array.from({ length: MAX_DELEGATION_DEPTH + 2 }, (_, level) =>
      grant(`l${level}`, level > 0 ? `l${level - 1}` : undefined, level, { delegation: bounds }));
    const repository = stored(levels);
    const last = `l${MAX_DELEGATION_DEPTH + 1}`;
    expect(await access(repository, [`l${MAX_DELEGATION_DEPTH}`, last])).toEqual({ [`l${MAX_DELEGATION_DEPTH}`]: true, [last]: false });
  });
});

describe('revocation with includeDelegated', () => {
  it('on B: C and D are void, A is unaffected', async () => {
    const repository = await repositoryWith(chain());
    await revoked(repository, id('b'), CASCADE);
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('on A: B, C and D are void', async () => {
    const repository = await repositoryWith(chain());
    await revoked(repository, id('a'), CASCADE);
    expect(await access(repository)).toEqual({ a: false, b: false, c: false, d: false });
  });

  it('a plain revocation can be widened later, keeping who revoked it and when', async () => {
    const repository = await repositoryWith(chain());
    await revoked(repository, id('b'), PLAIN);
    const later = { revokedBy: 'https://webid.example/auditor', revokedAt: '2026-08-19T00:00:00.000Z', includeDelegated: true };
    const widened = await revoked(repository, id('b'), later);
    expect(widened?.revocation).toEqual(CASCADE);
    expect((await repository.grantById(id('b')))?.revocation).toEqual(CASCADE);
    expect(await access(repository)).toEqual({ a: true, b: false, c: false, d: false });
  });

  it('the explainability views agree with enforcement', async () => {
    const plain = await repositoryWith(chain());
    await revoked(plain, id('b'), PLAIN);
    expect((await effectiveAccessForActor(plain, { actorWebId: holder('d'), membershipIds: [] })).map(({ grant: g }) => g.id)).toEqual([id('d')]);

    const cascaded = await repositoryWith(chain());
    await revoked(cascaded, id('b'), CASCADE);
    expect(await effectiveAccessForActor(cascaded, { actorWebId: holder('d'), membershipIds: [] })).toEqual([]);
  });
});

describe('the whole chain is checked', () => {
  it('a link that breaks its parent\'s bounds voids every level below it', async () => {
    // C claims an action B may not hand on; D is derived from C.
    const repository = stored(chain({ c: { actions: ['documents.read', 'documents.commit'] } }));
    expect(await access(repository)).toEqual({ a: true, b: true, c: false, d: false });
  });

  it('a cycle has no root: it permits nobody and the walk terminates', async () => {
    // a → b → c → a
    const repository = stored([grant('a', 'c', 3), grant('b', 'a', 1), grant('c', 'b', 2)]);
    expect(await access(repository, ['a', 'b', 'c'])).toEqual({ a: false, b: false, c: false });
  });

  it('a chain that leads into a cycle permits nobody, and a cascade on it terminates', async () => {
    // d → c → b → a → c
    const repository = stored([grant('a', 'c', 9), grant('b', 'a', 9), grant('c', 'b', 9), grant('d', 'c', 9)]);
    expect(await access(repository)).toEqual({ a: false, b: false, c: false, d: false });
    await revoked(repository, id('b'), CASCADE);
    expect(await access(repository)).toEqual({ a: false, b: false, c: false, d: false });
  });

  it('a grant derived from itself permits nothing', async () => {
    expect(await access(stored([grant('a', 'a', 1)]), ['a'])).toEqual({ a: false });
  });
});

describe('cost', () => {
  const LENGTH = 200;
  const bounds = { delegable: true, attenuation: { actions: ['documents.read' as const], maxDepth: 1000 } };
  // A chain of membership grants: person p<i> holds membership m<i>, and hands the grant on to m<i+1>.
  // Every link needs the holding records (who held the parent; does anyone above hold the membership).
  const person = (level: number) => holder(`p${level}`);
  const membership = (level: number) => `urn:membership:m${level}`;
  const deep = Array.from({ length: LENGTH }, (_, level) =>
    grant(`l${level}`, level > 0 ? `l${level - 1}` : undefined, level, {
      delegation: bounds,
      assignee: membership(level),
      assigneeKind: 'membership',
      provenance: { grantedBy: level > 0 ? person(level - 1) : OWNER, grantedAt: '2026-08-01T00:00:00.000Z' },
    }));

  /** Counts the store reads by id and the holding-resolver calls. */
  function counted() {
    const repository = stored(deep);
    let reads = 0;
    let holdingCalls = 0;
    const grantById = repository.grantById.bind(repository);
    repository.grantById = async (grantId: string) => { reads += 1; return grantById(grantId); };
    const recordsForAssignee = (assignee: string): Holding[] => {
      if (assignee === 'urn:membership:upstream-p0-extra') {
        return [{ holder: person(0), kind: 'membership', held: assignee, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }];
      }
      if (assignee.startsWith('urn:membership:unrelated-')) {
        return [{ holder: person(LENGTH - 1), kind: 'membership', held: assignee, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }];
      }
      if (assignee.startsWith('urn:group:legit-')) {
        return [{ holder: person(LENGTH - 1), kind: 'group', held: assignee, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }];
      }
      if (assignee.startsWith('urn:membership:expired-')) {
        return [{ holder: person(LENGTH - 1), kind: 'membership', held: assignee, interval: { from: '2026-07-01T00:00:00.000Z', until: '2026-08-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }];
      }
      if (assignee.startsWith('urn:membership:spoofed-')) {
        return [];
      }
      if (!assignee.startsWith('urn:membership:m')) return [];
      const level = Number(assignee.slice('urn:membership:m'.length));
      if (!Number.isInteger(level) || level < 0 || level >= LENGTH) return [];
      return [{ holder: person(level), kind: 'membership', held: assignee, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }];
    };
    const holdings: HoldingResolver = Object.assign(
      async ({ holder: who, assignee }: { holder: string; assignee: string }) => {
        holdingCalls += 1;
        return recordsForAssignee(assignee).filter((record) => record.holder === who);
      },
      {
        forAssignee: async ({ assignee }: { assignee: string }) => {
          holdingCalls += 1;
          return recordsForAssignee(assignee);
        },
      },
    );
    return { repository, holdings, reads: () => reads, holdingCalls: () => holdingCalls };
  }

  it(`one evaluation at the end of a ${LENGTH}-link chain reads each grant once and asks for holdings linearly`, async () => {
    const { repository, holdings, reads, holdingCalls } = counted();
    const last = LENGTH - 1;
    const asLast = [{ id: membership(last), role: 'member', scope: { kind: 'project' as const, projectId: PROJECT } }];
    const decision = await new AccessEvaluator(repository, {}, () => NOW, { holdings }).evaluate(readRequest(`p${last}`, asLast));
    expect(decision.allowed).toBe(true);
    expect(decision.matchedGrantIds).toEqual([id(`l${last}`)]);
    expect(reads()).toBeLessThanOrEqual(LENGTH);
    expect(holdingCalls()).toBeLessThanOrEqual(2 * LENGTH);
  });

  it(`one evaluation at the end of a ${LENGTH}-link chain with 50 unrelated memberships asks for holdings linearly`, async () => {
    const { repository, holdings, reads, holdingCalls } = counted();
    const last = LENGTH - 1;
    const unrelated = Array.from({ length: 50 }, (_, i) => ({
      id: `urn:membership:unrelated-${i}`,
      role: 'member' as const,
      scope: { kind: 'project' as const, projectId: PROJECT },
    }));
    const asLast = [{ id: membership(last), role: 'member' as const, scope: { kind: 'project' as const, projectId: PROJECT } }];
    const decision = await new AccessEvaluator(repository, {}, () => NOW, { holdings }).evaluate(readRequest(`p${last}`, [...asLast, ...unrelated]));
    expect(decision.allowed).toBe(true);
    expect(decision.matchedGrantIds).toEqual([id(`l${last}`)]);
    expect(reads()).toBeLessThanOrEqual(LENGTH);
    expect(holdingCalls()).toBeLessThanOrEqual(2 * LENGTH + 50);
  });

  it(`${LENGTH}-link chain with 50 unrelated memberships plus an upstream membership still denies self-derived`, async () => {
    const { repository, holdings } = counted();
    const last = LENGTH - 1;
    const unrelated = Array.from({ length: 50 }, (_, i) => ({
      id: `urn:membership:unrelated-${i}`,
      role: 'member' as const,
      scope: { kind: 'project' as const, projectId: PROJECT },
    }));
    const presented = [
      { id: membership(last), role: 'member' as const, scope: { kind: 'project' as const, projectId: PROJECT } },
      { id: 'urn:membership:upstream-p0-extra', role: 'member' as const, scope: { kind: 'project' as const, projectId: PROJECT } },
      ...unrelated,
    ];
    const decision = await new AccessEvaluator(repository, {}, () => NOW, { holdings }).evaluate(readRequest(`p${last}`, presented));
    expect(decision.allowed).toBe(false);
    expect(decision.delegations.find((d) => d.grantId === id(`l${last}`))).toMatchObject({ holds: false, reason: 'self-derived' });
  });

  it(`one evaluation at the end of a ${LENGTH}-link chain with 50 groups, expired, or spoofed IDs stays linear via forAssignee`, async () => {
    const last = LENGTH - 1;
    for (const prefix of ['urn:group:legit-', 'urn:membership:expired-', 'urn:membership:spoofed-']) {
      const { repository, holdings, holdingCalls } = counted();
      const extra = Array.from({ length: 50 }, (_, i) => ({
        id: `${prefix}${i}`,
        role: 'member' as const,
        scope: { kind: 'project' as const, projectId: PROJECT },
      }));
      const asLast = [{ id: membership(last), role: 'member' as const, scope: { kind: 'project' as const, projectId: PROJECT } }];
      const decision = await new AccessEvaluator(repository, {}, () => NOW, { holdings }).evaluate(readRequest(`p${last}`, [...asLast, ...extra]));
      expect(decision.allowed).toBe(true);
      expect(holdingCalls()).toBeLessThanOrEqual(2 * LENGTH + 50);
    }
  });

  it(`one subjectsForTarget call over a ${LENGTH}-link chain lists all ${LENGTH}, reads each grant once and asks for holdings linearly`, async () => {
    const { repository, holdings, reads, holdingCalls } = counted();
    expect(await subjectsForTarget(repository, { kind: 'project', projectId: PROJECT }, { holdings })).toHaveLength(LENGTH);
    expect(reads()).toBeLessThanOrEqual(LENGTH);
    expect(holdingCalls()).toBeLessThanOrEqual(2 * LENGTH);
  });
});

describe('hard delete never orphans live delegated grants', () => {
  const repositories: Array<[string, () => WritablePolicyRepository]> = [
    ['in memory', () => new InMemoryPolicyRepository({ clock })],
    ['linked', () => new LinkedPolicyRepository(new InMemoryDataset(), { clock })],
  ];

  /** A repository over the same grants whose clock reads `at`. */
  function laterView(repository: WritablePolicyRepository, at: string): WritablePolicyRepository {
    if (repository instanceof InMemoryPolicyRepository) {
      return InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: repository.allGrants().map(serializeGrant) }, { clock: () => at });
    }
    return new LinkedPolicyRepository((repository as unknown as { ds: InMemoryDataset }).ds, { clock: () => at });
  }

  for (const [name, make] of repositories) {
    it(`${name}: deleting B while C and D depend on it is refused and changes nothing`, async () => {
      const repository = make();
      for (const entry of chain()) await written(repository, entry);
      const version = await repository.policyVersion();

      const error = await thrown(() => repository.revoke(id('b')));

      expect(error).toBeInstanceOf(DelegatedGrantsError);
      expect((error as DelegatedGrantsError).grantIds).toEqual([id('c'), id('d')]);
      expect(await repository.grantById(id('b'))).toBeDefined();
      expect(await repository.policyVersion()).toBe(version);
      expect(await access(repository)).toEqual(ALL);
    });

    it(`${name}: only a grant that is neither revoked nor anybody's parent deletes`, async () => {
      const repository = make();
      for (const entry of chain()) await written(repository, entry);
      expect(await repository.revoke(id('d'))).toBe(true);
      expect(await repository.grantById(id('d'))).toBeUndefined();
      // C has no descendants left, but once revoked it is history and stays.
      await revoked(repository, id('c'), CASCADE);
      expect(((await thrown(() => repository.revoke(id('c')))) as GrantWriteError)?.code).toBe('revoked');
      // B still has C below it, revoked or not.
      expect(((await thrown(() => repository.revoke(id('b')))) as DelegatedGrantsError)?.grantIds).toEqual([id('c')]);
    });

    it(`${name}: void and expired descendants block a delete too`, async () => {
      const until = '2026-08-30T00:00:00.000Z';
      const repository = make();
      for (const entry of chain({ c: { validity: { until } }, d: { validity: { until } } })) await written(repository, entry);
      await revoked(repository, id('c'), PLAIN);
      const later = laterView(repository, '2026-09-15T00:00:00.000Z');
      expect(((await thrown(() => later.revoke(id('b')))) as DelegatedGrantsError)?.grantIds).toEqual([id('c'), id('d')]);
    });
  }
});
