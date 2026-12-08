/**
 * Who may derive a grant: only whoever HELD the parent when the child was granted.
 *
 * A grant's `assigneeKind` says what its assignee is, and so who holds it: a person (the WebID
 * itself), a membership (its member), a role (members of memberships in that role), a post (its
 * holder) or a group (its members). Memberships and posts are the app's records, supplied through a
 * holding resolver and trusted as the app's word; the package checks their dates and revocation
 * against the child's `grantedAt`. No resolver, a failing resolver or no covering record: the
 * delegation fails closed, and the decision says why.
 */
import { describe, expect, it } from '@jest/globals';
import { type AccessGrant, type AssigneeKind, type Holding, serializeGrant } from '../contracts/access.js';
import { subjectsForTarget } from '../queries/effectiveAccess.js';
import { AccessEvaluator, type HoldingResolver } from './evaluator.js';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import { LinkedPolicyRepository } from '../repository/linkedPolicyRepository.js';
import { GrantWriteError, InMemoryPolicyRepository } from './policyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';
const NOW = '2026-08-19T12:00:00.000Z';
const GRANTED_AT = '2026-08-10T00:00:00.000Z';
const DELEGATOR = 'https://webid.example/delegator';
const HELPER = 'https://webid.example/helper';
const ORG = 'https://data.example/org/example-harbour-club';
const MEMBERSHIP = 'https://data.example/membership/delegator-harbour';
const ROLE = 'https://data.example/org/example-harbour-club/role/manager';
const POST = 'https://data.example/org/example-harbour-club/post/safeguarding-lead';

/** The parent's assignee for each kind. */
const ASSIGNEE: Record<AssigneeKind, string> = { person: DELEGATOR, membership: MEMBERSHIP, role: ROLE, post: POST, group: ORG };

const bounds = { delegable: true, attenuation: { actions: ['documents.read' as const], maxDepth: 3 } };

function parentFor(kind: AssigneeKind | undefined, overrides: Partial<AccessGrant> = {}): AccessGrant {
  return {
    id: 'urn:grant:holder:parent',
    effect: 'permit',
    assignee: ASSIGNEE[kind ?? 'membership'],
    ...(kind ? { assigneeKind: kind } : {}),
    actions: ['documents.read'],
    target: { kind: 'project', projectId: PROJECT },
    conditions: [],
    delegation: bounds,
    provenance: { grantedBy: 'https://webid.example/owner', grantedAt: '2026-08-01T00:00:00.000Z' },
    policyVersion: 1,
    ...overrides,
  };
}

const child: AccessGrant = {
  id: 'urn:grant:holder:child',
  effect: 'permit',
  assignee: HELPER,
  assigneeKind: 'person',
  actions: ['documents.read'],
  target: { kind: 'project', projectId: PROJECT },
  conditions: [],
  provenance: { grantedBy: DELEGATOR, grantedAt: GRANTED_AT },
  derivedFrom: { grantId: 'urn:grant:holder:parent', depth: 1 },
  policyVersion: 1,
};

/** The app's record that DELEGATOR held what `kind` needs, in force over `interval`. */
function holdingFor(kind: Exclude<AssigneeKind, 'person'>, interval: Holding['interval'], extra: Partial<Holding> = {}): Holding {
  const base = { holder: DELEGATOR, interval, issuedBy: 'https://webid.example/owner', issuedAt: interval.from, selfAssigned: false, ...extra };
  switch (kind) {
    case 'membership': return { kind: 'membership', held: MEMBERSHIP, organization: ORG, role: ROLE, ...base };
    case 'role': return { kind: 'role', held: ROLE, organization: ORG, ...base };
    case 'group': return { kind: 'group', held: ORG, ...base };
    case 'post': return { kind: 'post', held: POST, organization: ORG, ...base };
  }
}

const resolverOf = (holdings: Holding[]): HoldingResolver => async ({ holder }) => holdings.filter((holding) => holding.holder === holder);

function stored(grants: AccessGrant[]) {
  return InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: grants.map(serializeGrant) }, { clock: () => NOW });
}

async function decide(parent: AccessGrant, holdings?: HoldingResolver) {
  const evaluator = new AccessEvaluator(stored([parent, child]), {}, () => NOW, holdings ? { holdings } : {});
  return evaluator.evaluate({
    context: { actorWebId: HELPER, memberships: [], capabilityActivations: [] },
    action: 'documents.read',
    target: { kind: 'project', projectId: PROJECT },
  });
}

describe('the holder check, by assigneeKind', () => {
  it('person: the delegator must be the assignee, and no resolver is needed', async () => {
    expect((await decide(parentFor('person'))).allowed).toBe(true);
    const other = await decide(parentFor('person', { assignee: 'https://webid.example/somebody-else' }));
    expect(other.allowed).toBe(false);
    expect(other.delegations).toEqual([{ grantId: child.id, holds: false, reason: 'not-holder', selfAssigned: false }]);
  });

  for (const kind of ['membership', 'role', 'post', 'group'] as const) {
    describe(kind, () => {
      const cases: Array<[string, Holding[], boolean]> = [
        ['in force at grantedAt', [holdingFor(kind, { from: '2026-08-01T00:00:00.000Z' })], true],
        ['ended before grantedAt', [holdingFor(kind, { from: '2026-08-01T00:00:00.000Z', until: '2026-08-05T00:00:00.000Z' })], false],
        ['ended after grantedAt (what was given stands)', [holdingFor(kind, { from: '2026-08-01T00:00:00.000Z', until: '2026-08-15T00:00:00.000Z' })], true],
        ['started after grantedAt', [holdingFor(kind, { from: '2026-08-11T00:00:00.000Z' })], false],
        ['revoked before grantedAt', [holdingFor(kind, { from: '2026-08-01T00:00:00.000Z' }, { revocation: { revokedBy: 'https://webid.example/owner', revokedAt: '2026-08-09T00:00:00.000Z' } })], false],
        ['missing', [], false],
      ];
      for (const [label, holdings, allowed] of cases) {
        it(`a holding ${label}: ${allowed ? 'holds' : 'void'}`, async () => {
          const decision = await decide(parentFor(kind), resolverOf(holdings));
          expect(decision.allowed).toBe(allowed);
          expect(decision.delegations).toEqual([
            allowed
              ? { grantId: child.id, holds: true, selfAssigned: false }
              : { grantId: child.id, holds: false, reason: 'not-holder', selfAssigned: false },
          ]);
        });
      }
    });
  }

  it('a record proves only its own kind and IRI', async () => {
    const from = { from: '2026-08-01T00:00:00.000Z' };
    // A membership whose role is R is not a record of holding R: the app answers role records for roles.
    expect((await decide(parentFor('role'), resolverOf([holdingFor('membership', from)]))).allowed).toBe(false);
    // Another role.
    expect((await decide(parentFor('role'), resolverOf([holdingFor('role', from, { held: `${ORG}/role/member` })]))).allowed).toBe(false);
    // The right IRI under the wrong kind.
    expect((await decide(parentFor('post'), resolverOf([holdingFor('membership', from, { held: POST })]))).allowed).toBe(false);
    expect((await decide(parentFor('group'), resolverOf([holdingFor('membership', from, { held: ORG })]))).allowed).toBe(false);
  });

  it('another person\'s holding proves nothing', async () => {
    const theirs = holdingFor('membership', { from: '2026-08-01T00:00:00.000Z' }, { holder: 'https://webid.example/someone' });
    expect((await decide(parentFor('membership'), async () => [theirs])).allowed).toBe(false);
  });
});

describe('fail closed, and say why', () => {
  it('no holding resolver: the delegation is unresolved', async () => {
    const decision = await decide(parentFor('role'));
    expect(decision.allowed).toBe(false);
    expect(decision.unresolvedConditions).toEqual([{ grantId: child.id, resolver: 'holdings' }]);
    expect(decision.delegations).toEqual([{ grantId: child.id, holds: false, reason: 'no-holding-resolver', selfAssigned: false }]);
  });

  it('a failing holding resolver: the delegation is unresolved', async () => {
    const decision = await decide(parentFor('post'), async () => { throw new Error('org graph unreachable'); });
    expect(decision.allowed).toBe(false);
    expect(decision.unresolvedConditions).toEqual([{ grantId: child.id, resolver: 'holdings' }]);
    expect(decision.delegations).toEqual([{ grantId: child.id, holds: false, reason: 'holding-resolver-failed', selfAssigned: false }]);
  });

  it('each holder and assignee is asked once per evaluation', async () => {
    let calls = 0;
    const counting: HoldingResolver = async (query) => { calls += 1; return resolverOf([holdingFor('role', { from: '2026-08-01T00:00:00.000Z' })])(query); };
    const siblings = Array.from({ length: 20 }, (_, n) => ({ ...child, id: `urn:grant:holder:child-${n}` }));
    const evaluator = new AccessEvaluator(stored([parentFor('role'), ...siblings]), {}, () => NOW, { holdings: counting });
    const decision = await evaluator.evaluate({
      context: { actorWebId: HELPER, memberships: [], capabilityActivations: [] },
      action: 'documents.read',
      target: { kind: 'project', projectId: PROJECT },
    });
    expect(decision.matchedGrantIds).toHaveLength(20);
    expect(calls).toBe(1);
  });
});

describe('self-assigned holdings', () => {
  const selfAssigned = holdingFor('post', { from: '2026-08-01T00:00:00.000Z' }, { selfAssigned: true, issuedBy: DELEGATOR });

  it('count as holding, but cannot make a non-delegable parent delegable', async () => {
    const decision = await decide(parentFor('post', { delegation: { delegable: false } }), resolverOf([selfAssigned]));
    expect(decision.allowed).toBe(false);
    expect(decision.delegations).toEqual([{ grantId: child.id, holds: false, reason: 'chain', selfAssigned: true }]);
  });

  it('with a delegable parent the child holds, and the decision flags it', async () => {
    const decision = await decide(parentFor('post'), resolverOf([selfAssigned]));
    expect(decision.allowed).toBe(true);
    expect(decision.delegations).toEqual([{ grantId: child.id, holds: true, selfAssigned: true }]);
  });
});

describe('grants written before assigneeKind', () => {
  const from = { from: '2026-08-01T00:00:00.000Z' };

  it('count if the delegator is the assignee, or a record holds exactly that IRI, and say so', async () => {
    const self = await decide(parentFor(undefined, { assignee: DELEGATOR }));
    expect(self.allowed).toBe(true);
    expect(self.delegations).toEqual([{ grantId: child.id, holds: true, selfAssigned: false, legacy: true }]);
    expect((await decide(parentFor(undefined), resolverOf([holdingFor('membership', from)]))).allowed).toBe(true);
    expect((await decide(parentFor(undefined, { assignee: POST }), resolverOf([holdingFor('post', from)]))).allowed).toBe(true);
    expect((await decide(parentFor(undefined), resolverOf([]))).allowed).toBe(false);
  });

  it('a record that only mentions the assignee as its organization or role does not count', async () => {
    const legacyGroup = parentFor(undefined, { assignee: ORG });
    expect((await decide(legacyGroup, resolverOf([holdingFor('membership', from)]))).allowed).toBe(false);
    expect((await decide(parentFor(undefined, { assignee: ROLE }), resolverOf([holdingFor('membership', from)]))).allowed).toBe(false);
  });
});

describe('holding dates fail closed', () => {
  const from = '2026-08-01T00:00:00.000Z';
  const bad: Array<[string, Partial<Holding>]> = [
    ['an unparseable until', { interval: { from, until: '01/02/2026x' } }],
    ['an empty until', { interval: { from, until: '' } }],
    ['an unparseable revokedAt', { revocation: { revokedBy: 'https://webid.example/owner', revokedAt: 'yesterday' } }],
    ['an until without Z or offset', { interval: { from, until: '2026-12-01T00:00:00' } }],
    ['a from without Z or offset', { interval: { from: '2026-08-01T00:00:00' } }],
    ['no interval', { interval: undefined as never }],
  ];
  for (const [label, extra] of bad) {
    it(`${label} does not hold, and evaluation does not throw`, async () => {
      const decision = await decide(parentFor('membership'), resolverOf([holdingFor('membership', { from }, extra)]));
      expect(decision.allowed).toBe(false);
      expect(decision.delegations?.[0]?.reason).toBe('not-holder');
    });
  }
});

describe('the views use the repository\'s clock', () => {
  it('subjectsForTarget judges a chain at the repository\'s time, not the wall clock', async () => {
    // The parent starts on 1 September; by the repository's clock (19 August) nothing it gave is in force yet.
    const later = parentFor('person', { assignee: DELEGATOR, validity: { from: '2026-09-01T00:00:00.000Z' } });
    const early = { ...child, provenance: { grantedBy: DELEGATOR, grantedAt: '2026-09-02T00:00:00.000Z' } };
    const repository = InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: [later, early].map(serializeGrant) }, { clock: () => NOW });
    const subjects = await subjectsForTarget(repository, { kind: 'project', projectId: PROJECT });
    expect(subjects.map(({ grant }) => grant.id)).not.toContain(child.id);
  });
});

describe('put() and assigneeKind', () => {
  const thrown = (write: () => unknown) => Promise.resolve().then(write).then(() => undefined, (caught: unknown) => caught);
  /** The child, granted now by the repository's clock (a new grant cannot be backdated). */
  const newChild: AccessGrant = { ...child, provenance: { grantedBy: DELEGATOR, grantedAt: NOW } };

  it('refuses a new grant without assigneeKind; an existing one may be re-put without it', async () => {
    const repository = new InMemoryPolicyRepository({ clock: () => NOW });
    const { assigneeKind: _kind, ...withoutKind } = parentFor('person', { provenance: { grantedBy: 'https://webid.example/owner', grantedAt: NOW } });
    expect(((await thrown(() => repository.put(withoutKind as AccessGrant))) as GrantWriteError)?.code).toBe('assignee-kind-missing');

    const legacy = InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: [serializeGrant(withoutKind as AccessGrant)] }, { clock: () => NOW });
    await legacy.put({ ...(withoutKind as AccessGrant), actions: ['documents.read'] });
    expect((await legacy.grantById(withoutKind.id))?.assigneeKind).toBeUndefined();
  });

  it('refuses a new derived grant whose delegator does not hold the parent by the repository\'s clock', async () => {
    const ended = holdingFor('role', { from: '2026-08-01T00:00:00.000Z', until: '2026-08-15T00:00:00.000Z' });
    const repository = InMemoryPolicyRepository.fromSnapshot(
      { policyVersion: 1, grants: [serializeGrant(parentFor('role'))] },
      { clock: () => NOW, holdings: resolverOf([ended]) },
    );
    // By the repository's clock the holding ended on the 15th.
    expect(((await thrown(() => repository.put(newChild))) as GrantWriteError)?.code).toBe('delegation-invalid');
    // And a grantedAt that says "while held" is refused: a new grant cannot be backdated.
    expect(((await thrown(() => repository.put(child))) as GrantWriteError)?.code).toBe('backdated');

    const inForce = InMemoryPolicyRepository.fromSnapshot(
      { policyVersion: 1, grants: [serializeGrant(parentFor('role'))] },
      { clock: () => NOW, holdings: resolverOf([holdingFor('role', { from: '2026-08-01T00:00:00.000Z' })]) },
    );
    await inForce.put(newChild);
    expect(await inForce.grantById(child.id)).toEqual(newChild);
  });

  it('refuses a new derived grant from a membership-held parent when no holding resolver is configured', async () => {
    const repository = InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: [serializeGrant(parentFor('membership'))] }, { clock: () => NOW });
    expect(((await thrown(() => repository.put(newChild))) as GrantWriteError)?.code).toBe('delegation-invalid');
  });

  it('LinkedPolicyRepository applies the same holder check when writing', async () => {
    const ds = new InMemoryDataset();
    const writer = new LinkedPolicyRepository(ds, { clock: () => parentFor('role').provenance.grantedAt });
    await writer.put(parentFor('role'));
    const without = new LinkedPolicyRepository(ds, { clock: () => NOW, holdings: resolverOf([]) });
    expect(((await without.put(newChild).then(() => undefined, (caught: unknown) => caught)) as GrantWriteError)?.code).toBe('delegation-invalid');
    const withHolding = new LinkedPolicyRepository(ds, { clock: () => NOW, holdings: resolverOf([holdingFor('role', { from: '2026-08-01T00:00:00.000Z' })]) });
    await withHolding.put(newChild);
    expect(await withHolding.grantById(child.id)).toEqual(newChild);
  });
});
