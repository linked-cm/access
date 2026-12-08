/**
 * What a write may claim, and what a caller may do with the objects it holds.
 *
 * - `maxDepth` is a whole number >= 1, and a grant's shape is strict (conditions, delegable, assignee).
 * - A derived grant is a permit: a delegate can pass access on, never block someone.
 * - The in-memory repository shares no object with its callers, and a slow put never overwrites what
 *   landed while it waited.
 * - A new grant's `grantedAt`, a revision's `revisedAt` and a revocation's `revokedAt` are near the
 *   repository's clock; a revision stamp is never reused.
 * - Dates stored before the instant rule can still be revised.
 *
 * Every refusal is checked with its control (the same write, well-formed, is accepted), and that it
 * left the store as it was. Both repositories answer the same.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import {
  AccessContractError, type AccessGrant, type AccessRequest, type ActionName, deserializeGrant, type Holding, serializeGrant,
} from '../contracts/access.js';
import { grantToValues } from '../repository/grantMapping.js';
import { LinkedPolicyRepository } from '../repository/linkedPolicyRepository.js';
import { AccessGrantEntity } from '../shapes/AccessGrantEntity.js';
import { applyTemplate } from '../templates/grantTemplates.js';
import { AccessEvaluator, type HoldingResolver } from './evaluator.js';
import {
  CLOCK_SKEW_MS, type GrantWriteError, InMemoryPolicyRepository, type PolicyRepository, type PolicyRepositoryOptions,
  type WritablePolicyRepository,
} from './policyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';
const OWNER = 'https://webid.example/owner';
const MANAGER = 'https://webid.example/manager';
const HELPER = 'https://webid.example/helper';
const THIRD = 'https://webid.example/third';
const ROLE = 'https://org.example/acme/role/coordinator';

const T0 = '2026-09-01T00:00:00.000Z';
const T1 = '2026-09-02T00:00:00.000Z';
const NOW = '2026-10-01T00:00:00.000Z';
const plus = (instant: string, ms: number) => new Date(Date.parse(instant) + ms).toISOString();

/** The repositories' clock; a fixture moves it to when each record says it was written. */
let now = NOW;
const clock = () => now;

const root = (overrides: Partial<AccessGrant> = {}): AccessGrant => ({
  id: 'urn:grant:bounds:root', effect: 'permit', assignee: MANAGER, assigneeKind: 'person',
  actions: ['documents.read', 'documents.commit'], target: { kind: 'project', projectId: PROJECT }, conditions: [],
  delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 1 } },
  provenance: { grantedBy: OWNER, grantedAt: T0 }, policyVersion: 1, ...overrides,
});
const child = (overrides: Partial<AccessGrant> = {}): AccessGrant => ({
  id: 'urn:grant:bounds:child', effect: 'permit', assignee: HELPER, assigneeKind: 'person',
  actions: ['documents.read'], target: { kind: 'project', projectId: PROJECT }, conditions: [],
  provenance: { grantedBy: MANAGER, grantedAt: T1 }, derivedFrom: { grantId: 'urn:grant:bounds:root', depth: 1 },
  policyVersion: 1, ...overrides,
});
const grandchild = (overrides: Partial<AccessGrant> = {}): AccessGrant => child({
  id: 'urn:grant:bounds:grandchild', assignee: THIRD, provenance: { grantedBy: HELPER, grantedAt: NOW },
  derivedFrom: { grantId: 'urn:grant:bounds:child', depth: 2 }, ...overrides,
});
const delegable = (maxDepth: unknown) => ({ delegable: true, attenuation: { actions: ['documents.read' as const], maxDepth: maxDepth as number } });
const revised = (grant: AccessGrant, by: string, at: string): AccessGrant => ({ ...grant, provenance: { ...grant.provenance, revisedBy: by, revisedAt: at } });
const holding = (overrides: Partial<Holding> = {}): Holding => ({
  holder: MANAGER, kind: 'role', held: ROLE, interval: { from: '2026-01-01T00:00:00.000Z' }, issuedBy: OWNER,
  issuedAt: '2026-01-01T00:00:00.000Z', selfAssigned: false, ...overrides,
});

const request = (actor: string, action: ActionName = 'documents.read'): AccessRequest => ({
  context: { actorWebId: actor, memberships: [], capabilityActivations: [] }, action, target: { kind: 'project', projectId: PROJECT },
});
const decide = (repository: PolicyRepository, actor: string, holdings?: HoldingResolver, action: ActionName = 'documents.read') =>
  new AccessEvaluator(repository, {}, clock, holdings ? { holdings } : {}).evaluate(request(actor, action));
const allowed = async (repository: PolicyRepository, actor: string, holdings?: HoldingResolver) => (await decide(repository, actor, holdings)).allowed;

/** What a write threw: a refusal's code, `contract` for a grant that is not one, `ok` when it was accepted. */
async function outcome(write: () => unknown): Promise<string> {
  try {
    await write();
    return 'ok';
  } catch (caught) {
    if (caught instanceof AccessContractError) return 'contract';
    return (caught as GrantWriteError)?.code ?? String(caught);
  }
}
/** Everything stored, to check a refused write changed nothing. */
const ledger = async (repository: WritablePolicyRepository) =>
  JSON.stringify([...(await repository.allGrants())].sort((a, b) => a.id.localeCompare(b.id)));

/** Put a seed grant when it says it was granted. */
async function seeded(repository: WritablePolicyRepository, ...grants: AccessGrant[]): Promise<void> {
  const was = now;
  try {
    for (const grant of grants) {
      now = grant.provenance.grantedAt;
      await repository.put(grant);
    }
  } finally { now = was; }
}

interface Kind {
  name: string;
  make(options?: PolicyRepositoryOptions): WritablePolicyRepository;
  /** A repository over grants as they sit in a store (older writers, other tools): no write checks. */
  holding(grants: AccessGrant[], options?: PolicyRepositoryOptions): Promise<WritablePolicyRepository>;
}
const kinds: Kind[] = [
  {
    name: 'in memory',
    make: (options = {}) => new InMemoryPolicyRepository({ clock, ...options }),
    holding: async (grants, options = {}) =>
      InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: grants.map(serializeGrant) }, { clock, ...options }),
  },
  {
    name: 'linked',
    make: (options = {}) => new LinkedPolicyRepository(new InMemoryDataset(), { clock, ...options }),
    holding: async (grants, options = {}) => {
      const ds = new InMemoryDataset();
      for (const grant of grants) {
        await (AccessGrantEntity.create(grantToValues(grant) as never).withId(grant.id) as unknown as { exec(d: unknown): Promise<unknown> }).exec(ds);
      }
      return new LinkedPolicyRepository(ds, { clock, ...options });
    },
  },
];

for (const { name, make, holding: holdingGrants } of kinds) {
  describe(`${name}: maxDepth is a whole number`, () => {
    it('control: a maxDepth of 1 refuses a grandchild, and 2 allows it', async () => {
      now = NOW;
      const one = make();
      await seeded(one, root(), child({ delegation: delegable(5) }));
      expect(await outcome(() => one.put(grandchild()))).toBe('delegation-invalid');

      const two = make();
      await seeded(two, root({ delegation: delegable(2) }), child({ delegation: delegable(5) }));
      expect(await outcome(() => two.put(grandchild()))).toBe('ok');
      expect(await allowed(two, THIRD)).toBe(true);
    });

    for (const bad of ['x', Number.NaN, Number.POSITIVE_INFINITY, {}, '99', 1.5, 0, null] as unknown[]) {
      it(`refuses a maxDepth of ${typeof bad === 'number' ? String(bad) : JSON.stringify(bad)}, so it cannot lift the cap above it`, async () => {
        now = NOW;
        const repository = make();
        await seeded(repository, root());
        const before = await ledger(repository);
        // On a new grant…
        expect(await outcome(() => repository.put(child({ delegation: delegable(bad), provenance: { grantedBy: MANAGER, grantedAt: NOW } })))).toBe('contract');
        expect(await ledger(repository)).toBe(before);
        // …and on a revision of an existing one.
        await seeded(repository, child({ delegation: delegable(1) }));
        const withChild = await ledger(repository);
        expect(await outcome(() => repository.put(revised(child({ delegation: delegable(bad) }), MANAGER, NOW)))).toBe('contract');
        expect(await ledger(repository)).toBe(withChild);
        expect(await outcome(() => repository.put(grandchild()))).toBe('delegation-invalid');
        expect(await allowed(repository, THIRD)).toBe(false);
      });
    }

    it('a derived grant cannot raise its own maxDepth afterwards', async () => {
      now = NOW;
      const repository = make();
      await seeded(repository, root({ delegation: delegable(3) }), child({ delegation: delegable(1) }));
      expect(await outcome(() => repository.put(revised(child({ delegation: delegable(2) }), MANAGER, NOW)))).toBe('widening-refused');
    });
  });

  describe(`${name}: a grant's shape is strict`, () => {
    const malformed: Array<[string, (grant: AccessGrant) => unknown]> = [
      ['no conditions', ({ conditions: _conditions, ...rest }) => rest],
      ['conditions that are not a list', (grant) => ({ ...grant, conditions: {} })],
      ['a condition that is not an object', (grant) => ({ ...grant, conditions: [null] })],
      ['a delegable that is not a boolean', (grant) => ({ ...grant, delegation: { delegable: 'no' } })],
      ['an assignee that is not a string', (grant) => ({ ...grant, assignee: { id: MANAGER } })],
    ];
    for (const [label, breakIt] of malformed) {
      it(`refuses ${label}, new or revised`, async () => {
        now = T0;
        const repository = make();
        expect(await outcome(() => repository.put(breakIt(root()) as AccessGrant))).toBe('contract');
        expect(await ledger(repository)).toBe('[]');
        // Control: the well-formed grant is accepted and evaluates.
        await repository.put(root());
        expect(await allowed(repository, MANAGER)).toBe(true);
        const before = await ledger(repository);
        now = NOW;
        expect(await outcome(() => repository.put(breakIt(revised(root(), OWNER, NOW)) as AccessGrant))).toBe('contract');
        expect(await ledger(repository)).toBe(before);
        expect(await allowed(repository, MANAGER)).toBe(true);
      });
    }
  });

  describe(`${name}: a derived grant is a permit`, () => {
    const ownerGrant = root({ id: 'urn:grant:bounds:owner', assignee: OWNER, delegation: undefined });
    const deny = (overrides: Partial<AccessGrant> = {}) =>
      child({ id: 'urn:grant:bounds:deny', effect: 'prohibit', assignee: OWNER, provenance: { grantedBy: MANAGER, grantedAt: NOW }, ...overrides });

    it('control: a delegate hands read on, and a root prohibit still denies', async () => {
      now = NOW;
      const repository = make();
      await seeded(repository, root(), child(), ownerGrant);
      expect(await allowed(repository, HELPER)).toBe(true);
      expect(await allowed(repository, OWNER)).toBe(true);
      await repository.put(root({ id: 'urn:grant:bounds:root-deny', effect: 'prohibit', assignee: OWNER, delegation: undefined, provenance: { grantedBy: OWNER, grantedAt: NOW } }));
      expect(await allowed(repository, OWNER)).toBe(false);
    });

    it('refuses a new derived prohibit: a delegate cannot block someone', async () => {
      now = NOW;
      const repository = make();
      await seeded(repository, root(), ownerGrant);
      const before = await ledger(repository);
      expect(await outcome(() => repository.put(deny()))).toBe('derived-prohibit');
      expect(await ledger(repository)).toBe(before);
      expect(await allowed(repository, OWNER)).toBe(true);
    });

    it('refuses turning a derived permit into a prohibit', async () => {
      now = NOW;
      const repository = make();
      await seeded(repository, root(), child());
      const before = await ledger(repository);
      expect(await outcome(() => repository.put(revised(child({ effect: 'prohibit' }), MANAGER, NOW)))).toBe('derived-prohibit');
      expect(await ledger(repository)).toBe(before);
      // Control: the same revision that keeps the effect is accepted.
      expect(await outcome(() => repository.put(revised(child({ validity: { until: '2026-12-01T00:00:00.000Z' } }), MANAGER, NOW)))).toBe('ok');
    });

    it('a stored derived prohibit denies nothing, with or without a holding resolver, and the decision says why', async () => {
      now = NOW;
      const holdings: HoldingResolver = async () => [holding()];
      const stored = deny({ provenance: { grantedBy: MANAGER, grantedAt: T1 } });
      const below = child({ id: 'urn:grant:bounds:below', assignee: THIRD, provenance: { grantedBy: OWNER, grantedAt: T1 }, derivedFrom: { grantId: stored.id, depth: 2 } });
      const repository = await holdingGrants([root({ assignee: ROLE, assigneeKind: 'role' }), ownerGrant, stored, below]);
      for (const resolver of [holdings, undefined]) {
        const decision = await decide(repository, OWNER, resolver);
        expect(decision.allowed).toBe(true);
        expect(decision.matchedGrantIds).toEqual([ownerGrant.id]);
        expect(decision.delegations).toEqual([{ grantId: stored.id, holds: false, reason: 'derived-prohibit', selfAssigned: false }]);
        expect(decision.unresolvedConditions).toEqual([]);
      }
      // Nothing can be derived from it either, and it cannot be written again.
      expect((await decide(repository, THIRD, holdings)).delegations).toEqual([expect.objectContaining({ grantId: below.id, holds: false, reason: 'chain' })]);
      expect(await outcome(() => repository.put(stored))).toBe('derived-prohibit');
    });
  });

  describe(`${name}: a new grant's grantedAt is near the repository clock`, () => {
    it('control: granted now, or within the skew either way', async () => {
      now = NOW;
      const repository = make();
      await repository.put(root({ provenance: { grantedBy: OWNER, grantedAt: plus(NOW, -CLOCK_SKEW_MS) } }));
      await repository.put(child({ provenance: { grantedBy: MANAGER, grantedAt: plus(NOW, CLOCK_SKEW_MS) } }));
      expect(await allowed(repository, HELPER)).toBe(true);
    });

    it('refuses a backdated or future-dated grantedAt, and stores the caller\'s value as given otherwise', async () => {
      now = NOW;
      const repository = make();
      const at = (grantedAt: string) => root({ provenance: { grantedBy: OWNER, grantedAt } });
      expect(await outcome(() => repository.put(at('2001-06-01T00:00:00Z')))).toBe('backdated');
      expect(await outcome(() => repository.put(at(plus(NOW, -CLOCK_SKEW_MS - 1))))).toBe('backdated');
      expect(await outcome(() => repository.put(at(plus(NOW, CLOCK_SKEW_MS + 1))))).toBe('revision-in-future');
      expect(await ledger(repository)).toBe('[]');
      const offset = '2026-10-01T02:00:00+02:00';
      await repository.put(at(offset));
      expect((await repository.grantById(root().id))?.provenance.grantedAt).toBe(offset);
    });

    it('a self-assigned holding cannot be hidden by backdating into an older, properly issued one', async () => {
      // The manager held the role properly until 10 September, and assigned it to themselves again on the 20th.
      const holdings: HoldingResolver = async () => [
        holding({ interval: { from: '2026-01-01T00:00:00.000Z', until: '2026-09-10T00:00:00.000Z' } }),
        holding({ interval: { from: '2026-09-20T00:00:00.000Z' }, selfAssigned: true, issuedBy: MANAGER }),
      ];
      now = NOW;
      const repository = make({ holdings });
      await seeded(repository, root({ assignee: ROLE, assigneeKind: 'role' }));
      const before = await ledger(repository);
      expect(await outcome(() => repository.put(child()))).toBe('backdated');
      expect(await ledger(repository)).toBe(before);
      // Control: granted now, it is written and the decision flags the self-assigned holding.
      await repository.put(child({ provenance: { grantedBy: MANAGER, grantedAt: NOW } }));
      expect((await decide(repository, HELPER, holdings)).delegations).toEqual([{ grantId: child().id, holds: true, selfAssigned: true }]);
    });

    it('templates: the caller\'s `now` is the grant\'s grantedAt, so a stale one is refused', async () => {
      now = NOW;
      const repository = make();
      const input = { template: 'viewer' as const, assignee: HELPER, assigneeKind: 'person' as const, scope: { kind: 'project' as const, projectId: PROJECT }, grantedBy: OWNER, policyVersion: 1 };
      expect(await outcome(() => applyTemplate(repository, { ...input, now: '1999-01-01T00:00:00Z' }))).toBe('backdated');
      expect(await ledger(repository)).toBe('[]');
      await applyTemplate(repository, { ...input, now: NOW });
      expect((await repository.allGrants()).map(({ provenance }) => provenance.grantedAt)).toEqual([NOW]);
    });
  });

  describe(`${name}: a revocation's revokedAt is an instant near the repository clock`, () => {
    it('control: a plain revocation dated now keeps what the grant gave', async () => {
      now = NOW;
      const repository = make();
      await seeded(repository, root(), child());
      const revoked = await repository.revokeAsEvent(root().id, { revokedBy: OWNER, revokedAt: NOW });
      expect(revoked?.revocation).toEqual({ revokedBy: OWNER, revokedAt: NOW });
      expect(await allowed(repository, HELPER)).toBe(true);
      expect(() => serializeGrant(revoked!)).not.toThrow();
    });

    const refused: Array<[unknown, string]> = [
      ['2000-01-01T00:00:00Z', 'backdated'],
      [plus(NOW, -CLOCK_SKEW_MS - 1), 'backdated'],
      [plus(NOW, CLOCK_SKEW_MS + 1), 'revision-in-future'],
      ['garbage', 'invalid-instant'],
      ['2026-09-30', 'invalid-instant'],
      ['2026-10-01T00:00:00', 'invalid-instant'],
      [undefined, 'invalid-instant'],
      [1790812800000, 'invalid-instant'],
    ];
    for (const [revokedAt, expected] of refused) {
      it(`refuses a revokedAt of ${String(revokedAt)} (${expected}): a plain revocation never becomes a cascade`, async () => {
        now = NOW;
        const repository = make();
        await seeded(repository, root(), child());
        const before = await ledger(repository);
        const version = await repository.policyVersion();
        expect(await outcome(() => repository.revokeAsEvent(root().id, { revokedBy: OWNER, revokedAt: revokedAt as string }))).toBe(expected);
        expect(await ledger(repository)).toBe(before);
        expect(await repository.policyVersion()).toBe(version);
        expect(await allowed(repository, HELPER)).toBe(true);
        // The same refusal for a grant that is not there, and when a revocation is put directly.
        expect(await outcome(() => repository.revokeAsEvent('urn:grant:bounds:absent', { revokedBy: OWNER, revokedAt: revokedAt as string }))).toBe(expected);
        const put = revised({ ...root(), revocation: { revokedBy: OWNER, revokedAt: revokedAt as string } }, OWNER, NOW);
        // (The contract itself turns away what is not a date at all.)
        const aDate = typeof revokedAt === 'string' && !Number.isNaN(Date.parse(revokedAt));
        expect(await outcome(() => repository.put(put))).toBe(aDate ? expected : 'contract');
        expect(await ledger(repository)).toBe(before);
      });
    }

    it('refuses a revocation without revokedBy, or with an includeDelegated that is not a boolean', async () => {
      now = NOW;
      const repository = make();
      await seeded(repository, root(), child());
      const before = await ledger(repository);
      expect(await outcome(() => repository.revokeAsEvent(root().id, { revokedBy: '', revokedAt: NOW }))).toBe('contract');
      expect(await outcome(() => repository.revokeAsEvent(root().id, { revokedBy: OWNER, revokedAt: NOW, includeDelegated: 'no' as never }))).toBe('contract');
      expect(await ledger(repository)).toBe(before);
    });
  });

  describe(`${name}: a revision stamp is used once`, () => {
    it('refuses another change that sends an earlier revision\'s stamp again', async () => {
      now = T1;
      const repository = make();
      await seeded(repository, root());
      await repository.put(revised(root({ validity: { until: '2026-12-31T00:00:00.000Z' } }), OWNER, T1));
      now = NOW;
      const before = await ledger(repository);
      const wider = root({ actions: ['documents.read', 'documents.commit', 'data.delete'] });
      expect(await outcome(() => repository.put(revised(wider, OWNER, T1)))).toBe('revision-unattributed');
      expect(await ledger(repository)).toBe(before);
      // Control: the same change, stamped now.
      expect(await outcome(() => repository.put(revised(wider, OWNER, NOW)))).toBe('ok');
    });

    it('a first revision is strictly later than grantedAt', async () => {
      now = T0;
      const repository = make();
      await repository.put(root());
      const narrowed = root({ actions: ['documents.read'], delegation: undefined });
      expect(await outcome(() => repository.put(revised(narrowed, OWNER, T0)))).toBe('revision-unattributed');
      now = plus(T0, 1);
      expect(await outcome(() => repository.put(revised(narrowed, OWNER, now)))).toBe('ok');
    });

    it('a stamp ahead of the clock (within the skew) holds later revisions back only until the clock passes it', async () => {
      now = NOW;
      const repository = make();
      await seeded(repository, root());
      const ahead = plus(NOW, CLOCK_SKEW_MS);
      await repository.put(revised(root({ actions: ['documents.read'], delegation: undefined }), HELPER, ahead));
      expect(await outcome(() => repository.put(revised(root(), OWNER, NOW)))).toBe('revision-unattributed');
      now = plus(ahead, 1);
      expect(await outcome(() => repository.put(revised(root(), OWNER, now)))).toBe('ok');
    });
  });

  describe(`${name}: dates stored before the instant rule`, () => {
    // A 0.2.x grant: no assigneeKind, and a grantedAt without a zone.
    const { assigneeKind: _kind, ...withoutKind } = root({ delegation: undefined, validity: { until: '2027-01-01T00:00:00' }, provenance: { grantedBy: OWNER, grantedAt: '2026-08-01T00:00:00' } });
    const old = withoutKind as AccessGrant;

    it('can still be revised: an unchanged date is compared, not validated again', async () => {
      now = NOW;
      const repository = await holdingGrants([old]);
      expect(await allowed(repository, MANAGER)).toBe(true);
      const narrowed = revised({ ...old, actions: ['documents.read'], assigneeKind: 'person' }, OWNER, NOW);
      expect(await outcome(() => repository.put(narrowed))).toBe('ok');
      expect(await repository.grantById(old.id)).toEqual(narrowed);
    });

    it('a date this write sets or changes must be an instant, and grantedAt stays fixed', async () => {
      now = NOW;
      const repository = await holdingGrants([old]);
      const before = await ledger(repository);
      expect(await outcome(() => repository.put(revised({ ...old, validity: { until: '2026-12-01T00:00:00' } }, OWNER, NOW)))).toBe('invalid-instant');
      expect(await outcome(() => repository.put(revised({ ...old, validity: { from: '2026-09-01T00:00:00', until: '2027-01-01T00:00:00' } }, OWNER, NOW)))).toBe('invalid-instant');
      expect(await outcome(() => repository.put(revised({ ...old, provenance: { grantedBy: OWNER, grantedAt: '2026-08-01T00:00:00Z' } }, OWNER, NOW)))).toBe('immutable-changed');
      expect(await ledger(repository)).toBe(before);
    });

    it('templates re-apply over one', async () => {
      now = T0;
      const fresh = make();
      const input = { template: 'viewer' as const, assignee: HELPER, assigneeKind: 'person' as const, scope: { kind: 'project' as const, projectId: PROJECT }, grantedBy: OWNER, policyVersion: 1 };
      await applyTemplate(fresh, { ...input, now: T0 });
      const [written] = await fresh.allGrants();
      const { assigneeKind: _written, ...legacy } = { ...written, provenance: { ...written.provenance, grantedAt: '2026-08-01T00:00:00' } };
      now = NOW;
      const repository = await holdingGrants([legacy as AccessGrant]);
      const changes = await applyTemplate(repository, { ...input, template: 'reviewer', now: NOW });
      expect(changes.map(({ kind }) => kind)).toEqual(['replace']);
      expect((await repository.grantById(written.id))?.provenance).toMatchObject({ grantedAt: '2026-08-01T00:00:00', revisedBy: OWNER, revisedAt: NOW });
    });
  });
}

describe('in memory: the repository shares no object with its callers', () => {
  const make = (options: PolicyRepositoryOptions = {}) => new InMemoryPolicyRepository({ clock, ...options });

  it('control: a fresh object that changes the holder is refused', async () => {
    now = NOW;
    const repository = make();
    await seeded(repository, root(), child());
    expect(await outcome(() => repository.put(child({ assignee: THIRD })))).toBe('immutable-changed');
  });

  it('changing a grant a read handed out changes nothing, and putting it back is checked like any write', async () => {
    now = NOW;
    const repository = make();
    await seeded(repository, root(), child());
    const before = await ledger(repository);
    for (const read of [
      () => repository.grantById(child().id),
      async () => repository.allGrants().find(({ id }) => id === child().id),
      async () => (await repository.grantsForActor(HELPER, []))[0],
    ]) {
      const handed = (await read())!;
      handed.assignee = THIRD;
      handed.actions.push('documents.commit');
      handed.provenance.grantedBy = OWNER;
      expect(await ledger(repository)).toBe(before);
      expect(await outcome(() => repository.put(handed))).toBe('immutable-changed');
      expect(await ledger(repository)).toBe(before);
    }
    expect(await allowed(repository, THIRD)).toBe(false);
  });

  it('a revocation cannot be undone through the object revokeAsEvent answered', async () => {
    now = NOW;
    const repository = make();
    await seeded(repository, root(), child());
    const revoked = repository.revokeAsEvent(child().id, { revokedBy: OWNER, revokedAt: NOW })!;
    expect(await allowed(repository, HELPER)).toBe(false);
    delete revoked.revocation;
    expect((await repository.grantById(child().id))?.revocation).toEqual({ revokedBy: OWNER, revokedAt: NOW });
    expect(await outcome(() => repository.put(revoked))).toBe('revoked');
    expect(await allowed(repository, HELPER)).toBe(false);
    // Nor through the one a second, no-op revocation answers.
    const again = repository.revokeAsEvent(child().id, { revokedBy: OWNER, revokedAt: NOW })!;
    delete again.revocation;
    expect(await allowed(repository, HELPER)).toBe(false);
  });

  it('the object that was put is the caller\'s: changing it later changes nothing', async () => {
    now = NOW;
    const repository = make();
    await seeded(repository, root());
    const mine = child({ provenance: { grantedBy: MANAGER, grantedAt: NOW } });
    await repository.put(mine);
    const version = await repository.policyVersion();
    mine.actions.push('documents.commit');
    mine.target = { kind: 'workspace', workspaceId: 'https://create.now/data/workspace/acme' };
    const stored = await repository.grantById(mine.id);
    expect(stored?.actions).toEqual(['documents.read']);
    expect(stored?.target).toEqual({ kind: 'project', projectId: PROJECT });
    expect(await repository.policyVersion()).toBe(version);
  });

  it('a snapshot restored from strings shares nothing either', async () => {
    now = NOW;
    const repository = InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: [root(), child()].map(serializeGrant) }, { clock });
    const handed = (await repository.grantById(root().id))!;
    handed.delegation!.attenuation!.maxDepth = 99;
    expect((await repository.grantById(root().id))?.delegation?.attenuation?.maxDepth).toBe(1);
  });
});

describe('in memory: a put that waits never overwrites what landed meanwhile', () => {
  /** A holding resolver whose first answer waits for `release`. */
  function gated() {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let calls = 0;
    const holdings: HoldingResolver = async () => {
      calls += 1;
      if (calls === 1) await gate;
      return [holding()];
    };
    return { holdings, release };
  }
  const roleRoot = () => root({ assignee: ROLE, assigneeKind: 'role' });
  const fresh = (overrides: Partial<AccessGrant> = {}) => child({ provenance: { grantedBy: MANAGER, grantedAt: NOW }, ...overrides });

  it('control: one after the other, the second put with another assignee is refused', async () => {
    now = NOW;
    const repository = new InMemoryPolicyRepository({ clock, holdings: async () => [holding()] });
    await seeded(repository, roleRoot());
    await repository.put(fresh());
    expect(await outcome(() => repository.put(fresh({ assignee: THIRD })))).toBe('immutable-changed');
  });

  it('a slow create loses to a fast create and its cascading revocation', async () => {
    now = NOW;
    const { holdings, release } = gated();
    const repository = new InMemoryPolicyRepository({ clock, holdings });
    await seeded(repository, roleRoot());
    const slow = outcome(() => repository.put(fresh({ assignee: THIRD }))); // waits on the resolver
    expect(await outcome(() => repository.put(fresh()))).toBe('ok'); // lands
    const cascade = { revokedBy: OWNER, revokedAt: NOW, includeDelegated: true };
    repository.revokeAsEvent(child().id, cascade);
    release();
    expect(await slow).toBe('revoked');
    const stored = await repository.grantById(child().id);
    expect(stored?.assignee).toBe(HELPER);
    expect(stored?.revocation).toEqual(cascade);
    expect(await allowed(repository, THIRD, holdings)).toBe(false);
  });

  it('a slow create loses to a fast create under the same id (no silent overwrite of the holder)', async () => {
    now = NOW;
    const { holdings, release } = gated();
    const repository = new InMemoryPolicyRepository({ clock, holdings });
    await seeded(repository, roleRoot());
    const slow = outcome(() => repository.put(fresh({ assignee: THIRD })));
    expect(await outcome(() => repository.put(fresh()))).toBe('ok');
    release();
    expect(await slow).toBe('immutable-changed');
    expect((await repository.grantById(child().id))?.assignee).toBe(HELPER);
  });

  it('a slow create is refused when its parent was revoked while it waited', async () => {
    now = NOW;
    const { holdings, release } = gated();
    const repository = new InMemoryPolicyRepository({ clock, holdings });
    await seeded(repository, roleRoot());
    const slow = outcome(() => repository.put(fresh()));
    repository.revokeAsEvent(root().id, { revokedBy: OWNER, revokedAt: NOW });
    release();
    expect(await slow).toBe('delegation-invalid');
    expect(await repository.grantById(child().id)).toBeUndefined();
  });
});

describe('the evaluator fails closed on a depth cap that is not a whole number', () => {
  /** A store whose grants never went through the contract (another tool wrote them). */
  const rawStore = (grants: AccessGrant[]): PolicyRepository => ({
    grantsForActor: async (actor) => grants.filter(({ assignee }) => assignee === actor),
    grantById: async (grantId) => grants.find(({ id }) => id === grantId),
    policyVersion: async () => 1,
  });

  it('control: a whole-number cap of 2 lets the grandchild through', async () => {
    now = NOW;
    const store = rawStore([root({ delegation: delegable(2) }), child({ delegation: delegable(2) }), grandchild({ provenance: { grantedBy: HELPER, grantedAt: T1 } })]);
    expect(await allowed(store, THIRD)).toBe(true);
  });

  for (const bad of ['x', Number.NaN, Number.POSITIVE_INFINITY, {}, '99', 2.5] as unknown[]) {
    it(`a stored maxDepth of ${typeof bad === 'number' ? String(bad) : JSON.stringify(bad)} hands nothing on`, async () => {
      now = NOW;
      // On the child (it would lift the root's cap of 1), and on the root itself.
      const onChild = rawStore([root(), child({ delegation: delegable(bad) }), grandchild({ provenance: { grantedBy: HELPER, grantedAt: T1 } })]);
      expect(await allowed(onChild, THIRD)).toBe(false);
      const onRoot = rawStore([root({ delegation: delegable(bad) }), child()]);
      const decision = await decide(onRoot, HELPER);
      expect(decision.allowed).toBe(false);
      expect(decision.delegations).toEqual([{ grantId: child().id, holds: false, reason: 'chain', selfAssigned: false }]);
    });
  }

  it('reading refuses such a grant as well', () => {
    for (const bad of ['x', Number.POSITIVE_INFINITY, 1.5, 0]) {
      expect(() => deserializeGrant(JSON.stringify(root({ delegation: delegable(bad) })))).toThrow(AccessContractError);
    }
    // NaN and Infinity are null in JSON.
    expect(() => deserializeGrant(JSON.stringify(root({ delegation: delegable(Number.NaN) })))).toThrow(AccessContractError);
    expect(() => deserializeGrant(JSON.stringify(root()))).not.toThrow();
  });
});

describe('holding records are taken strictly', () => {
  const roleRoot = root({ assignee: ROLE, assigneeKind: 'role' });
  const stored = () => InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: [roleRoot, child()].map(serializeGrant) }, { clock });

  it('control: selfAssigned true and false are reported as given', async () => {
    now = NOW;
    expect((await decide(stored(), HELPER, async () => [holding({ selfAssigned: true })])).delegations).toEqual([{ grantId: child().id, holds: true, selfAssigned: true }]);
    expect((await decide(stored(), HELPER, async () => [holding()])).delegations).toEqual([{ grantId: child().id, holds: true, selfAssigned: false }]);
  });

  for (const [label, value] of [['the string "true"', 'true'], ['missing', undefined], ['1', 1], ['null', null]] as Array<[string, unknown]>) {
    it(`a record whose selfAssigned is ${label} is malformed and does not count`, async () => {
      now = NOW;
      const record = { ...holding(), selfAssigned: value } as unknown as Holding;
      const decision = await decide(stored(), HELPER, async () => [record]);
      expect(decision.allowed).toBe(false);
      expect(decision.delegations).toEqual([{ grantId: child().id, holds: false, reason: 'not-holder', selfAssigned: false }]);
      // Beside a well-formed record, the well-formed one decides.
      expect((await decide(stored(), HELPER, async () => [record, holding({ selfAssigned: true })])).delegations)
        .toEqual([{ grantId: child().id, holds: true, selfAssigned: true }]);
    });
  }

  it('records that are not records at all do not count, and evaluation does not throw', async () => {
    now = NOW;
    for (const junk of [null, 'holding', 7, [], {}] as unknown[]) {
      const decision = await decide(stored(), HELPER, async () => [junk as Holding]);
      expect(decision.allowed).toBe(false);
      expect(decision.delegations?.[0]?.reason).toBe('not-holder');
    }
  });
});
