/**
 * Regression tests for the 2026-12-12 access review (A1, A3), each paired with a positive control.
 *
 * A1: a holder who derives a copy of their grant to themselves (directly, or through a role they are
 * in) kept full access, and kept minting, after a plain revocation of their grant.
 * A3: a boundary-conditioned prohibit did not apply to class- or project-wide reads.
 * Owner rule (2026-12-12), A4: no role is global — a `role` condition counts only a membership whose
 * scope contains the requested target.
 * A5: the management views listed expired and not-yet-valid grants, and a workspace by bare prefix.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import { type AccessGrant, type AccessRequest, type Holding, serializeGrant } from '../contracts/access.js';
import { effectiveAccessForActor, grantHistoryForProject, subjectsForTarget } from '../queries/effectiveAccess.js';
import { createBoundaryResolver } from '../resolvers/boundary.js';
import { LinkedPolicyRepository } from '../repository/linkedPolicyRepository.js';
import { AccessEvaluator, DelegationChecker, type HoldingResolver } from './evaluator.js';
import { GrantWriteError, InMemoryPolicyRepository, type PolicyRepository } from './policyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/lego';
const OWNER = 'https://webid.example/owner';
const B = 'https://webid.example/b';
const C = 'https://webid.example/c';
const D = 'https://webid.example/d';
const E = 'https://webid.example/e';
const ROLE = 'https://create.now/data/workspace/acme/role/editors';
const GRANTED = '2026-08-01T00:00:00.000Z';
const REVOKED = '2026-08-10T00:00:00.000Z';
const NOW = '2026-08-19T12:00:00.000Z';

const base = (over: Partial<AccessGrant>): AccessGrant => ({
  id: 'urn:g:b', effect: 'permit', assignee: B, assigneeKind: 'person',
  actions: ['documents.read'], target: { kind: 'project', projectId: PROJECT }, conditions: [],
  delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 5 } },
  provenance: { grantedBy: OWNER, grantedAt: GRANTED }, policyVersion: 1,
  ...over,
});
const rootB = base({});
const revokedB = { ...rootB, revocation: { revokedBy: OWNER, revokedAt: REVOKED } };
const derived = (id: string, parent: AccessGrant, grantedBy: string, assignee: string, over: Partial<AccessGrant> = {}) => base({
  id, assignee, provenance: { grantedBy, grantedAt: '2026-08-02T00:00:00.000Z' },
  derivedFrom: { grantId: parent.id, depth: (parent.derivedFrom?.depth ?? 0) + 1 }, ...over,
});

/** A store that answers what it holds, with no write checks: grants a 0.3.0 store may already hold. */
function stored(grants: AccessGrant[], memberships: Record<string, string[]> = {}): PolicyRepository {
  return {
    async grantsForActor(actor, membershipIds) {
      const mine = new Set([actor, ...membershipIds, ...(memberships[actor] ?? [])]);
      return grants.filter((grant) => mine.has(grant.assignee));
    },
    async grantById(grantId) { return grants.find((grant) => grant.id === grantId); },
    async policyVersion() { return 1; },
  };
}
const request = (actor: string, target: AccessRequest['target'] = { kind: 'project', projectId: PROJECT }): AccessRequest => ({
  context: { actorWebId: actor, projectId: PROJECT, memberships: [], capabilityActivations: [] },
  action: 'documents.read', target,
});
/** Everyone named in `members` holds the role since before the grants. */
const roleHoldings = (members: string[]): HoldingResolver => async ({ holder, assignee }) =>
  members.includes(holder) && assignee === ROLE
    ? [{ holder, kind: 'role', held: ROLE, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }]
    : [];
const evaluator = (repository: PolicyRepository, holdings?: HoldingResolver) =>
  new AccessEvaluator(repository, {}, () => NOW, holdings ? { holdings } : {});

describe('A1: a plain revocation removes the holder, whatever they derived', () => {
  const selfCopy = derived('urn:g:b-self', rootB, B, B);

  it('a stored self-copy gives the revoked holder nothing', async () => {
    const decision = await evaluator(stored([revokedB, selfCopy])).evaluate(request(B));
    expect(decision.allowed).toBe(false);
    expect(decision.delegations).toEqual([expect.objectContaining({ grantId: 'urn:g:b-self', holds: false, reason: 'self-derived' })]);
  });

  it('the revoked holder cannot keep minting through the self-copy', async () => {
    const minted = derived('urn:g:d', selfCopy, B, D, { provenance: { grantedBy: B, grantedAt: '2026-08-12T00:00:00.000Z' }, derivedFrom: { grantId: 'urn:g:b-self', depth: 2 } });
    const decision = await evaluator(stored([revokedB, selfCopy, minted])).evaluate(request(D));
    expect(decision.allowed).toBe(false);
    expect(decision.delegations).toEqual([expect.objectContaining({ grantId: 'urn:g:d', holds: false, reason: 'self-derived' })]);
  });

  it('a copy routed through a role the holder is in holds for the others in it, never for the holder', async () => {
    const toRole = derived('urn:g:role', rootB, B, ROLE, { assigneeKind: 'role' });
    const repository = stored([revokedB, toRole], { [B]: [ROLE], [E]: [ROLE] });
    const forB = await evaluator(repository).evaluate(request(B));
    expect(forB.allowed).toBe(false);
    expect(forB.delegations).toEqual([expect.objectContaining({ grantId: 'urn:g:role', reason: 'self-derived' })]);
    // Positive control: the owner's rule — B losing access never strips the others B gave it to.
    expect((await evaluator(repository).evaluate(request(E))).allowed).toBe(true);
  });

  it('nobody mints from a grant they derived themselves, even through a role they are in', async () => {
    const toRole = derived('urn:g:role', rootB, B, ROLE, { assigneeKind: 'role' });
    const fromRole = derived('urn:g:d2', toRole, B, D, { derivedFrom: { grantId: 'urn:g:role', depth: 2 } });
    const holdings = roleHoldings([B, E]);
    expect((await evaluator(stored([rootB, toRole, fromRole]), holdings).evaluate(request(D))).allowed).toBe(false);
    // Positive control: another member of the role may hand it on.
    const fromE = derived('urn:g:d3', toRole, E, D, { derivedFrom: { grantId: 'urn:g:role', depth: 2 } });
    expect((await evaluator(stored([rootB, toRole, fromE]), holdings).evaluate(request(D))).allowed).toBe(true);
  });

  it('put() refuses a derived grant to its own delegator', async () => {
    let now = GRANTED;
    const repository = new InMemoryPolicyRepository({ clock: () => now });
    await repository.put(rootB);
    now = '2026-08-02T00:00:00.000Z';
    await expect(repository.put(selfCopy)).rejects.toMatchObject({ name: 'GrantWriteError', code: 'delegation-invalid' });
    await expect(repository.put(selfCopy)).rejects.toBeInstanceOf(GrantWriteError);
  });

  it('positive control: a legitimate delegation is written, and survives a plain revocation of its grantor', async () => {
    let now = GRANTED;
    const repository = new InMemoryPolicyRepository({ clock: () => now });
    await repository.put(rootB);
    now = '2026-08-02T00:00:00.000Z';
    await repository.put(derived('urn:g:c', rootB, B, C));
    now = REVOKED;
    await repository.revokeAsEvent(rootB.id, { revokedBy: OWNER, revokedAt: REVOKED });
    const decisions = evaluator(repository);
    expect((await decisions.evaluate(request(C))).allowed).toBe(true);
    expect((await decisions.evaluate(request(B))).allowed).toBe(false);
  });

  it('positive control: before any revocation the holder keeps their own access', async () => {
    expect((await evaluator(stored([rootB, selfCopy])).evaluate(request(B))).allowed).toBe(true);
  });
});

describe('A3: a boundary-limited deny covers class- and project-wide reads', () => {
  const FOLDER = 'https://x/folder/youth';
  const CLASS = 'https://x/Record';
  const permit = base({ id: 'urn:g:permit', assignee: C, delegation: undefined });
  const deny = base({
    id: 'urn:g:deny', effect: 'prohibit', assignee: C, delegation: undefined,
    conditions: [{ kind: 'resolver', resolver: 'boundary', config: { within: FOLDER } }],
  });
  const resolvers = { boundary: createBoundaryResolver({ contains: async (root, instance) => root === FOLDER && instance === 'https://x/r/inside' }) };
  const decide = (grants: AccessGrant[], target: AccessRequest['target']) =>
    new AccessEvaluator(stored(grants), resolvers, () => NOW).evaluate(request(C, target));

  it('denies a class-wide read of records the boundary covers', async () => {
    const decision = await decide([permit, deny], { kind: 'class', projectId: PROJECT, classIri: CLASS });
    expect(decision.allowed).toBe(false);
    expect(decision.unresolvedConditions).toEqual([expect.objectContaining({ grantId: 'urn:g:deny', resolver: 'boundary' })]);
  });

  it('denies a project-wide read', async () => {
    expect((await decide([permit, deny], { kind: 'project', projectId: PROJECT })).allowed).toBe(false);
  });

  it('positive control: the deny still lets a read of a record outside the boundary through', async () => {
    const decision = await decide([permit, deny], { kind: 'instance', projectId: PROJECT, instanceIri: 'https://x/r/outside' });
    expect(decision.allowed).toBe(true);
    expect(decision.unresolvedConditions).toEqual([]);
  });

  it('positive control: the deny applies to a record inside the boundary', async () => {
    expect((await decide([permit, deny], { kind: 'instance', projectId: PROJECT, instanceIri: 'https://x/r/inside' })).allowed).toBe(false);
  });

  it('positive control: a boundary-limited permit still does not widen into a class-wide one, and is not unresolved', async () => {
    const scoped = { ...permit, conditions: deny.conditions };
    const decision = await decide([scoped], { kind: 'class', projectId: PROJECT, classIri: CLASS });
    expect(decision.allowed).toBe(false);
    expect(decision.unresolvedConditions).toEqual([]);
  });
});

describe('A5: the management views agree with enforcement', () => {
  const fixture = async () => {
    let now = GRANTED;
    const repository = new InMemoryPolicyRepository({ clock: () => now });
    await repository.put(base({ id: 'urn:g:live', assignee: C }));
    await repository.put(base({ id: 'urn:g:expired', assignee: C, validity: { until: '2026-08-05T00:00:00.000Z' } }));
    await repository.put(base({ id: 'urn:g:later', assignee: C, validity: { from: '2026-09-01T00:00:00.000Z' } }));
    await repository.put(base({ id: 'urn:g:acme2', assignee: C, target: { kind: 'workspace', workspaceId: 'https://create.now/data/workspace/acme2' } }));
    await repository.put(base({ id: 'urn:g:acme', assignee: C, target: { kind: 'workspace', workspaceId: 'https://create.now/data/workspace/acme' } }));
    now = NOW;
    return repository;
  };

  it('effective access lists only grants in force now', async () => {
    const entries = await effectiveAccessForActor(await fixture(), { actorWebId: C, membershipIds: [] });
    expect(entries.map(({ grant }) => grant.id).sort()).toEqual(['urn:g:acme', 'urn:g:acme2', 'urn:g:live']);
  });

  it('a workspace history names only its own projects, not a workspace whose IRI merely starts the same', async () => {
    const repository = await fixture();
    const other = await grantHistoryForProject(repository, 'https://create.now/data/workspace/acme2/project/x');
    expect(other.map(({ id }) => id)).toEqual(['urn:g:acme2']);
    // Positive control: the project's own grants, the containing workspace, and ended ones stay in the history.
    const history = await grantHistoryForProject(repository, PROJECT);
    expect(history.map(({ id }) => id).sort()).toEqual(['urn:g:acme', 'urn:g:expired', 'urn:g:later', 'urn:g:live']);
  });
});

describe('no role is global: a role in entity X gives nothing on entity Y (A4)', () => {
  const X = 'https://create.now/data/workspace/heal-the-bay/project/main';
  const Y = 'https://create.now/data/workspace/other-org/project/main';
  // A grant a host gives every member, narrowed to admins by a role condition.
  const adminsOnly = (projectId: string) => base({ id: `urn:g:admins:${projectId}`, assignee: C, delegation: undefined, target: { kind: 'project', projectId }, conditions: [{ kind: 'role', role: 'admin' }] });
  const adminOfX = { id: 'urn:membership:c-x', role: 'admin', scope: { kind: 'project' as const, projectId: X } };
  const asAdminOfX = (projectId: string): AccessRequest => ({
    context: { actorWebId: C, projectId, memberships: [adminOfX], capabilityActivations: [] },
    action: 'documents.read', target: { kind: 'project', projectId },
  });
  const decide = (target: string) => new AccessEvaluator(stored([adminsOnly(X), adminsOnly(Y)]), {}, () => NOW).evaluate(asAdminOfX(target));

  it('an admin of X is not an admin of Y', async () => {
    expect((await decide(Y)).allowed).toBe(false);
  });

  it('positive control: the admin of X keeps it on X, and inside X', async () => {
    expect((await decide(X)).allowed).toBe(true);
    const inside = await new AccessEvaluator(stored([adminsOnly(X)]), {}, () => NOW)
      .evaluate({ ...asAdminOfX(X), target: { kind: 'class', projectId: X, classIri: 'https://x/Record' } });
    expect(inside.allowed).toBe(true);
  });
});

describe('adversarial review of PR #10: nothing comes back up a chain, at any depth', () => {
  const MB = 'urn:membership:b-in-acme';
  const ALIAS = 'https://webid.example/b#me';
  const AGENT = 'https://agent.example/for-b';
  const held = (holder: string, held: string, kind: 'membership' | 'role') =>
    ({ holder, kind, held, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' });
  /** B holds membership MB; B and E hold the role. */
  const holdings: HoldingResolver = async ({ holder, assignee }) => [
    ...(holder === B && assignee === MB ? [held(B, MB, 'membership')] : []),
    ...([B, E].includes(holder) && assignee === ROLE ? [held(holder, ROLE, 'role')] : []),
  ];
  const asMember = (actor: string, ids: string[]): AccessRequest => ({
    context: { actorWebId: actor, projectId: PROJECT, memberships: ids.map((id) => ({ id, role: 'member', scope: { kind: 'project' as const, projectId: PROJECT } })), capabilityActivations: [] },
    action: 'documents.read', target: { kind: 'project', projectId: PROJECT },
  });
  const toC = derived('urn:g:c', rootB, B, C);
  const backToB = derived('urn:g:c-to-b', toC, C, B, { derivedFrom: { grantId: 'urn:g:c', depth: 2 } });

  it('P1: B→C→B gives B nothing after a plain revocation, and B mints nothing from it', async () => {
    const decision = await evaluator(stored([revokedB, toC, backToB])).evaluate(request(B));
    expect(decision.allowed).toBe(false);
    expect(decision.delegations).toEqual([expect.objectContaining({ grantId: 'urn:g:c-to-b', holds: false, reason: 'self-derived' })]);
    const minted = derived('urn:g:e', backToB, B, E, { provenance: { grantedBy: B, grantedAt: '2026-08-12T00:00:00.000Z' }, derivedFrom: { grantId: 'urn:g:c-to-b', depth: 3 } });
    expect((await evaluator(stored([revokedB, toC, backToB, minted])).evaluate(request(E))).allowed).toBe(false);
  });

  it('P1: put() refuses the round trip back to B', async () => {
    let now = GRANTED;
    const repository = new InMemoryPolicyRepository({ clock: () => now });
    await repository.put(rootB);
    now = '2026-08-02T00:00:00.000Z';
    await repository.put(toC);
    await expect(repository.put(backToB)).rejects.toMatchObject({ code: 'delegation-invalid' });
  });

  it('P1 positive control: B→C→E survives a plain revocation of B; only B is out', async () => {
    let now = GRANTED;
    const repository = new InMemoryPolicyRepository({ clock: () => now });
    await repository.put(rootB);
    now = '2026-08-02T00:00:00.000Z';
    await repository.put(toC);
    await repository.put(derived('urn:g:c-to-e', toC, C, E, { derivedFrom: { grantId: 'urn:g:c', depth: 2 } }));
    now = REVOKED;
    await repository.revokeAsEvent(rootB.id, { revokedBy: OWNER, revokedAt: REVOKED });
    const decisions = evaluator(repository);
    expect((await decisions.evaluate(request(B))).allowed).toBe(false);
    expect((await decisions.evaluate(request(C))).allowed).toBe(true);
    expect((await decisions.evaluate(request(E))).allowed).toBe(true);
  });

  const toOwnMembership = derived('urn:g:mb', rootB, B, MB, { assigneeKind: 'membership' });

  it("P2: put() refuses a copy to the delegator's own membership (by the holding records, not by name)", async () => {
    let now = GRANTED;
    const repository = new InMemoryPolicyRepository({ clock: () => now, holdings });
    await repository.put(rootB);
    now = '2026-08-02T00:00:00.000Z';
    await expect(repository.put(toOwnMembership)).rejects.toMatchObject({ code: 'delegation-invalid' });
  });

  it("P2: a stored copy to B's membership holds for nobody, under an alias or for an agent carrying it", async () => {
    const repository = stored([revokedB, toOwnMembership]);
    for (const actor of [B, ALIAS, AGENT]) {
      expect((await evaluator(repository, holdings).evaluate(asMember(actor, [MB]))).allowed).toBe(false);
    }
  });

  it("P2: an agent carrying B's membership gets nothing B routed through a role, after B's revocation", async () => {
    const toRole = derived('urn:g:role', rootB, B, ROLE, { assigneeKind: 'role' });
    const repository = stored([revokedB, toRole]);
    const decision = await evaluator(repository, holdings).evaluate(asMember(AGENT, [MB, ROLE]));
    expect(decision.allowed).toBe(false);
    expect(decision.delegations).toEqual([expect.objectContaining({ grantId: 'urn:g:role', reason: 'self-derived' })]);
    // Positive control: another member of the role, with their own membership, keeps it.
    expect((await evaluator(repository, holdings).evaluate(asMember(E, ['urn:membership:e', ROLE]))).allowed).toBe(true);
  });

  it('P3: subjectsForTarget drops a self-copy as the per-person view does, and keeps a role grant others hold', async () => {
    // Written as a 0.3.0 store could hold it: restored without the new write check.
    const restored = InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: [rootB, toOwnMembership, derived('urn:g:role', rootB, B, ROLE, { assigneeKind: 'role' })].map(serializeGrant) }, { clock: () => NOW, holdings });
    const listed = (await subjectsForTarget(restored, { kind: 'project', projectId: PROJECT }, { holdings })).map(({ grant }) => grant.id);
    expect(listed).not.toContain('urn:g:mb');
    expect(listed).toContain('urn:g:role');
  });
});

describe('re-check at 6280b4b: a co-member of a group above keeps a personal delegation', () => {
  const G2 = 'https://create.now/data/workspace/acme/group/g2';
  const groupRoot = base({ id: 'urn:g:group', assignee: G2, assigneeKind: 'group' });
  const revokedGroup = { ...groupRoot, revocation: { revokedBy: OWNER, revokedAt: REVOKED } };
  const toE = derived('urn:g:b-to-e', groupRoot, B, E);
  const inGroup: HoldingResolver = async ({ holder, assignee }) => [B, E].includes(holder) && assignee === G2
    ? [{ holder, kind: 'group', held: G2, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }]
    : [];
  const asE = (ids: string[]): AccessRequest => ({
    context: { actorWebId: E, projectId: PROJECT, memberships: ids.map((id) => ({ id, role: 'member', scope: { kind: 'project' as const, projectId: PROJECT } })), capabilityActivations: [] },
    action: 'documents.read', target: { kind: 'project', projectId: PROJECT },
  });

  it('E keeps what B gave E personally after the group grant is revoked, whether or not the host presents the group', async () => {
    const repository = stored([revokedGroup, toE]);
    expect((await evaluator(repository, inGroup).evaluate(asE([G2]))).allowed).toBe(true);
    expect((await evaluator(repository, inGroup).evaluate(asE([]))).allowed).toBe(true);
  });

  it('positive control: B, who derived it, gets nothing from a copy back to B, presenting the group or not', async () => {
    const toB = derived('urn:g:e-to-b', toE, E, B, { derivedFrom: { grantId: 'urn:g:b-to-e', depth: 2 } });
    const repository = stored([revokedGroup, toE, toB]);
    const asB = (ids: string[]) => ({ ...asE(ids), context: { ...asE(ids).context, actorWebId: B } });
    expect((await evaluator(repository, inGroup).evaluate(asB([G2]))).allowed).toBe(false);
    expect((await evaluator(repository, inGroup).evaluate(asB([]))).allowed).toBe(false);
  });
});

describe('2026-12-13 review regressions (A1-A4)', () => {
  const G_VOLS = 'https://create.now/data/workspace/acme/group/volunteers';
  const OTHER_M = 'urn:membership:carol-other';
  const SECRET_FOLDER = 'https://x/folder/secret';
  const SECRET_CLASS = 'https://x/SecretNote';
  const PUBLIC_CLASS = 'https://x/PublicEvent';

  it('A1: legitimate person->group delegate with >1 membership is allowed without a holding resolver', async () => {
    const toVols = derived('urn:g:vols', rootB, B, G_VOLS, { assigneeKind: 'group' });
    const req: AccessRequest = {
      context: {
        actorWebId: C,
        projectId: PROJECT,
        memberships: [
          { id: G_VOLS, role: 'member', scope: { kind: 'project', projectId: PROJECT } },
          { id: OTHER_M, role: 'member', scope: { kind: 'project', projectId: PROJECT } },
        ],
        capabilityActivations: [],
      },
      action: 'documents.read',
      target: { kind: 'instance', projectId: PROJECT, instanceIri: 'urn:inst:1' },
    };
    const decision = await evaluator(stored([rootB, toVols])).evaluate(req);
    expect(decision.allowed).toBe(true);
  });

  it('A2: legacy derived grant (no assigneeKind) to grantor membership is blocked for agents carrying it', async () => {
    const MB = 'urn:membership:b-legacy';
    const AGENT = 'https://agent.example/bot';
    const legacyToMb = derived('urn:g:legacy-mb', rootB, B, MB, { assigneeKind: undefined });
    const holdings: HoldingResolver = async ({ holder, assignee }) => holder === B && assignee === MB
      ? [{ holder: B, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }]
      : [];
    const req: AccessRequest = {
      context: {
        actorWebId: AGENT,
        projectId: PROJECT,
        memberships: [{ id: MB, role: 'member', scope: { kind: 'project', projectId: PROJECT } }],
        capabilityActivations: [],
      },
      action: 'documents.read',
      target: { kind: 'instance', projectId: PROJECT, instanceIri: 'urn:inst:1' },
    };
    const decision = await evaluator(stored([rootB, legacyToMb]), holdings).evaluate(req);
    expect(decision.allowed).toBe(false);
    expect(decision.delegations).toEqual([expect.objectContaining({ grantId: 'urn:g:legacy-mb', reason: 'self-derived' })]);
  });

  it('A2b: typed membership self-derived check also catches membership held at grantedAt even after expiry', async () => {
    const MB = 'urn:membership:b-expired';
    const toMb = derived('urn:g:mb-exp', rootB, B, MB, { assigneeKind: 'membership' });
    const holdings: HoldingResolver = async ({ holder, assignee }) => holder === B && assignee === MB
      ? [{ holder: B, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z', until: '2026-08-10T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }]
      : [];
    const req: AccessRequest = {
      context: {
        actorWebId: C,
        projectId: PROJECT,
        memberships: [{ id: MB, role: 'member', scope: { kind: 'project', projectId: PROJECT } }],
        capabilityActivations: [],
      },
      action: 'documents.read',
      target: { kind: 'instance', projectId: PROJECT, instanceIri: 'urn:inst:1' },
    };
    const decision = await evaluator(stored([rootB, toMb]), holdings).evaluate(req);
    expect(decision.allowed).toBe(false);
    expect(decision.delegations).toEqual([expect.objectContaining({ grantId: 'urn:g:mb-exp', reason: 'self-derived' })]);
  });

  it('A3: unknown role condition never fails open for viewer or unrecognized membership roles', async () => {
    const unknownRoleGrant = base({
      id: 'urn:g:unknown-role',
      assignee: C,
      delegation: undefined,
      conditions: [{ kind: 'role', role: 'manager' as never }],
    });
    for (const role of ['viewer', 'member', 'admin', 'owner', 'banned']) {
      const req: AccessRequest = {
        context: {
          actorWebId: C,
          projectId: PROJECT,
          memberships: [{ id: 'm1', role, scope: { kind: 'project', projectId: PROJECT } }],
          capabilityActivations: [],
        },
        action: 'documents.read',
        target: { kind: 'instance', projectId: PROJECT, instanceIri: 'urn:inst:1' },
      };
      expect((await evaluator(stored([unknownRoleGrant])).evaluate(req)).allowed).toBe(false);
    }
  });

  it('A4: boundary prohibit lets proven-disjoint classes pass via mayOverlap while strictly blocking overlapping or unknown classes', async () => {
    const permit = base({ id: 'urn:g:permit', assignee: C, delegation: undefined });
    const deny = base({
      id: 'urn:g:deny',
      effect: 'prohibit',
      assignee: C,
      delegation: undefined,
      conditions: [{ kind: 'resolver', resolver: 'boundary', config: { within: SECRET_FOLDER } }],
    });
    const resolvers = {
      boundary: createBoundaryResolver({
        contains: async (_root, instance) => instance === 'https://x/r/secret-1',
        mayOverlap: async (root, target) => root === SECRET_FOLDER && !(target.kind === 'class' && target.classIri === PUBLIC_CLASS),
      }),
    };
    const decide = (target: AccessRequest['target']) =>
      new AccessEvaluator(stored([permit, deny]), resolvers, () => NOW).evaluate(request(C, target));

    expect((await decide({ kind: 'class', projectId: PROJECT, classIri: PUBLIC_CLASS })).allowed).toBe(true);
    expect((await decide({ kind: 'class', projectId: PROJECT, classIri: SECRET_CLASS })).allowed).toBe(false);
    expect((await decide({ kind: 'project', projectId: PROJECT })).allowed).toBe(false);
  });
});

describe('2026-12-15 adversarial regressions: sound self-derived detection across grants & timestamps', () => {
  const AGENT = 'https://agent.example/bot';
  const MB = 'urn:membership:mb';
  const ROLE2 = 'https://create.now/data/workspace/acme/role/reviewers';

  const makeHoldingsVariants = (records: Holding[]): Array<[string, HoldingResolver]> => [
    ['forward resolver', async ({ holder, assignee }) => records.filter((r) => r.holder === holder && r.held === assignee)],
    [
      'forAssignee reverse resolver',
      Object.assign(
        async ({ holder, assignee }: { holder: string; assignee: string }) =>
          records.filter((r) => r.holder === holder && r.held === assignee),
        {
          forAssignee: async ({ assignee }: { assignee: string }) => records.filter((r) => r.held === assignee),
        },
      ),
    ],
  ];

  const asActor = (actor: string, membershipIds: string[]): AccessRequest => ({
    context: {
      actorWebId: actor,
      projectId: PROJECT,
      memberships: membershipIds.map((id) => ({ id, role: 'member', scope: { kind: 'project', projectId: PROJECT } })),
      capabilityActivations: [],
    },
    action: 'documents.read',
    target: { kind: 'project', projectId: PROJECT },
  });

  it('Probe 1: strictly single-holder transferred membership blocks self-derived regardless of grant order in evaluate & effectiveAccess', async () => {
    const A = 'https://webid.example/a';
    const M = 'urn:membership:transferred-single';
    const rootA = base({ id: 'urn:g:root-a', assignee: A });
    const gOther = derived('urn:g:other', rootA, A, ROLE, {
      assigneeKind: 'role',
      conditions: [{ kind: 'role', role: 'owner' }],
    });
    const gSelfToM = derived('urn:g:self-to-m', revokedB, B, M, { assigneeKind: 'membership' });
    const records: Holding[] = [
      { holder: B, kind: 'membership', held: M, interval: { from: '2026-07-01T00:00:00.000Z', until: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
      { holder: C, kind: 'membership', held: M, interval: { from: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: REVOKED },
    ];

    for (const [label, holdings] of makeHoldingsVariants(records)) {
      for (const order of [[rootA, revokedB, gOther, gSelfToM], [rootA, revokedB, gSelfToM, gOther]]) {
        const repo = InMemoryPolicyRepository.fromSnapshot(
          { policyVersion: 1, grants: order.map(serializeGrant) },
          { clock: () => NOW, holdings },
        );
        const decision = await evaluator(repo, holdings).evaluate(asActor(C, [ROLE, M]));
        expect({ label, order: order.map((g) => g.id), allowed: decision.allowed }).toEqual({
          label,
          order: order.map((g) => g.id),
          allowed: false,
        });
        expect(decision.delegations.find((d) => d.grantId === 'urn:g:self-to-m')).toMatchObject({
          holds: false,
          reason: 'self-derived',
        });
        const effective = await effectiveAccessForActor(repo, { actorWebId: C, membershipIds: [ROLE, M], holdings });
        expect(effective.map((e) => e.grant.id)).not.toContain('urn:g:self-to-m');
      }

      // Positive control: a legitimate delegation from B (never held by B) transferred to D is allowed for D, denied only for C -> M
      const gToMNotB = derived('urn:g:b-to-c-m', rootB, B, 'urn:membership:c-only', { assigneeKind: 'membership' });
      const legitRecords: Holding[] = [
        { holder: C, kind: 'membership', held: 'urn:membership:c-only', interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
      ];
      const legitHoldings = makeHoldingsVariants(legitRecords).find(([l]) => l === label)![1];
      const ok = await evaluator(stored([revokedB, gToMNotB]), legitHoldings).evaluate(asActor(C, ['urn:membership:c-only']));
      expect(ok.allowed).toBe(true);
    }
  });

  it('Probes 2a/2b/2c: selfAssigned, co-held, and malformed holdings for actor never bypass upstream self-derived checks', async () => {
    const toRole = derived('urn:g:to-role', revokedB, B, ROLE, { assigneeKind: 'role' });
    const bHoldsMb: Holding = {
      holder: B,
      kind: 'membership',
      held: MB,
      interval: { from: '2026-07-01T00:00:00.000Z' },
      selfAssigned: false,
      issuedBy: OWNER,
      issuedAt: '2026-07-01T00:00:00.000Z',
    };
    const bHoldsRole: Holding = {
      holder: B,
      kind: 'role',
      held: ROLE,
      interval: { from: '2026-07-01T00:00:00.000Z' },
      selfAssigned: false,
      issuedBy: OWNER,
      issuedAt: '2026-07-01T00:00:00.000Z',
    };

    const adversarialCases: Array<[string, Holding]> = [
      ['2a selfAssigned', { holder: AGENT, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: true, issuedBy: AGENT, issuedAt: '2026-07-01T00:00:00.000Z' }],
      ['2b co-held', { holder: AGENT, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }],
      ['2c malformed selfAssigned', { holder: AGENT, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: undefined as unknown as boolean, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' }],
    ];

    for (const [caseName, extra] of adversarialCases) {
      for (const [label, holdings] of makeHoldingsVariants([bHoldsMb, bHoldsRole, extra])) {
        const decision = await evaluator(stored([revokedB, toRole]), holdings).evaluate(asActor(AGENT, [MB, ROLE]));
        expect({ caseName, label, allowed: decision.allowed }).toEqual({ caseName, label, allowed: false });
        expect(decision.delegations[0]).toMatchObject({ holds: false, reason: 'self-derived' });
      }
    }

    // Positive control: a genuinely separate member E without B's membership passes.
    const cleanE: Holding[] = [
      bHoldsRole,
      { holder: E, kind: 'membership', held: 'urn:membership:me', interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
    ];
    for (const [, holdings] of makeHoldingsVariants(cleanE)) {
      const ok = await evaluator(stored([revokedB, toRole]), holdings).evaluate(asActor(E, ['urn:membership:me', ROLE]));
      expect(ok.allowed).toBe(true);
    }
  });

  it('Probe 3: two grants with disjoint upstream holders of shared/transferred membership deny both grants', async () => {
    const P1 = 'https://webid.example/p1';
    const P2 = 'https://webid.example/p2';
    const rootP1 = base({ id: 'urn:g:p1', assignee: P1, revocation: { revokedBy: OWNER, revokedAt: REVOKED } });
    const rootP2 = base({ id: 'urn:g:p2', assignee: P2, revocation: { revokedBy: OWNER, revokedAt: REVOKED } });
    const g1 = derived('urn:g:p1-role', rootP1, P1, ROLE, { assigneeKind: 'role' });
    const g2 = derived('urn:g:p2-role2', rootP2, P2, ROLE2, { assigneeKind: 'role' });
    const records: Holding[] = [
      { holder: P1, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
      { holder: P2, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z' }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
    ];
    for (const [, holdings] of makeHoldingsVariants(records)) {
      const decision = await evaluator(stored([rootP1, rootP2, g1, g2]), holdings).evaluate(asActor(AGENT, [MB, ROLE, ROLE2]));
      expect(decision.allowed).toBe(false);
      expect(decision.delegations.every((d) => !d.holds && d.reason === 'self-derived')).toBe(true);
    }
  });

  it('Probes 5a & 5b: load() / put() enforce historical membership holder checks across transfers without time-agnostic poisoning', async () => {
    const P1 = 'https://webid.example/p1';
    const P2 = 'https://webid.example/p2';
    const M = 'urn:membership:shared-transfer';
    const rootP1 = base({ id: 'urn:g:root-p1', assignee: P1 });
    const g1 = derived('urn:g:g1', rootP1, P1, M, { assigneeKind: 'membership', provenance: { grantedBy: P1, grantedAt: '2026-08-02T00:00:00.000Z' } });
    const g2 = derived('urn:g:g2', g1, P2, C, { assigneeKind: 'person', provenance: { grantedBy: P2, grantedAt: '2026-08-12T00:00:00.000Z' }, derivedFrom: { grantId: g1.id, depth: 2 } });
    const records: Holding[] = [
      { holder: P1, kind: 'membership', held: M, interval: { from: '2026-07-01T00:00:00.000Z', until: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
      { holder: P2, kind: 'membership', held: M, interval: { from: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: REVOKED },
    ];

    for (const [, holdings] of makeHoldingsVariants(records)) {
      // Probe 5a/5b: g1 -> g2 evaluates as self-derived
      const decision = await evaluator(stored([rootP1, g1, g2]), holdings).evaluate(request(C));
      expect(decision.allowed).toBe(false);
      expect(decision.delegations[0]).toMatchObject({ holds: false, reason: 'self-derived' });

      // Probe 5b: InMemoryPolicyRepository.put rejects g1 and also rejects g2 when g1 was restored from legacy data
      let clockTime = '2026-08-12T00:00:00.000Z';
      const repo = InMemoryPolicyRepository.fromSnapshot(
        { policyVersion: 1, grants: [rootP1, g1].map(serializeGrant) },
        { clock: () => clockTime, holdings },
      );
      await expect(repo.put(g2)).rejects.toMatchObject({ code: 'delegation-invalid' });
    }
  });

  it('Probe 6b & 6c: direct isUpstream short-circuits on empty upstreamPersons and catches expired legacy holdings at grantedAt', async () => {
    let calls = 0;
    const throwingHoldings: HoldingResolver = async () => {
      calls += 1;
      throw new Error('should not be called');
    };
    const checker = new DelegationChecker(stored([]), NOW, [], throwingHoldings);
    await expect(
      checker.isUpstream({ holds: true, selfAssigned: false, legacy: false, inherited: [], upstream: [], upstreamPersons: [], upstreamMemberships: [] }, C, [MB], ROLE, 'role'),
    ).resolves.toBe(false);
    expect(calls).toBe(0);

    // Probe 6c: legacy grant (no assigneeKind) to B's membership that expired before NOW
    const legacyExpired = derived('urn:g:legacy-exp', rootB, B, MB, { assigneeKind: undefined });
    const records: Holding[] = [
      { holder: B, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z', until: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
    ];
    for (const [, holdings] of makeHoldingsVariants(records)) {
      const decision = await evaluator(stored([rootB, legacyExpired]), holdings).evaluate(asActor(AGENT, [MB]));
      expect(decision.allowed).toBe(false);
      expect(decision.delegations[0]).toMatchObject({ holds: false, reason: 'self-derived' });
    }
  });

  it('Re-review P1 #1: malformed upstream selfAssigned fails closed as self-derived while grant-side holderCheck still rejects as not-holder', async () => {
    const malformedRecord: Holding = {
      holder: B,
      kind: 'membership',
      held: MB,
      interval: { from: '2026-07-01T00:00:00.000Z' },
      selfAssigned: undefined as unknown as boolean,
      issuedBy: OWNER,
      issuedAt: '2026-07-01T00:00:00.000Z',
    };
    const toRole = derived('urn:g:to-role-malformed', revokedB, B, ROLE, { assigneeKind: 'role' });
    const toOwnMb = derived('urn:g:to-own-mb-malformed', revokedB, B, MB, { assigneeKind: 'membership' });
    const rootMb = base({ id: 'urn:g:root-mb', assignee: MB, assigneeKind: 'membership' });
    const childFromRootMb = derived('urn:g:child-from-mb', rootMb, B, C, { assigneeKind: 'person' });

    for (const [, holdings] of makeHoldingsVariants([malformedRecord])) {
      // Upstream deny-side checks must still catch B holding MB even with undefined selfAssigned
      const roleDecision = await evaluator(stored([revokedB, toRole]), holdings).evaluate(asActor(AGENT, [MB, ROLE]));
      expect(roleDecision.allowed).toBe(false);
      expect(roleDecision.delegations[0]).toMatchObject({ holds: false, reason: 'self-derived' });

      const mbDecision = await evaluator(stored([revokedB, toOwnMb]), holdings).evaluate(asActor(AGENT, [MB]));
      expect(mbDecision.allowed).toBe(false);
      expect(mbDecision.delegations[0]).toMatchObject({ holds: false, reason: 'self-derived' });

      let nowTime = GRANTED;
      const memRepo = new InMemoryPolicyRepository({ clock: () => nowTime, holdings });
      await memRepo.put(base({ id: rootB.id }));
      nowTime = '2026-08-02T00:00:00.000Z';
      await expect(memRepo.put(toOwnMb)).rejects.toMatchObject({ code: 'delegation-invalid' });

      let linkedTime = GRANTED;
      const linkedRepo = new LinkedPolicyRepository(new InMemoryDataset(), {
        clock: () => linkedTime,
        holdings,
      });
      await linkedRepo.put(base({ id: rootB.id }));
      linkedTime = '2026-08-02T00:00:00.000Z';
      await expect(linkedRepo.put(toOwnMb)).rejects.toMatchObject({ code: 'delegation-invalid' });

      // Paired positive/grant-side control: holderCheck still rejects malformed selfAssigned as not-holder
      const grantSide = await evaluator(stored([rootMb, childFromRootMb]), holdings).evaluate(request(C));
      expect(grantSide.allowed).toBe(false);
      expect(grantSide.delegations[0]).toMatchObject({ holds: false, reason: 'not-holder' });
    }
  });

  it('Re-review P1 #2: non-array returns from forward or forAssignee resolvers fail closed as holding-resolver-failed', async () => {
    const toOwnMb = derived('urn:g:to-own-nonarray', revokedB, B, MB, { assigneeKind: 'membership' });
    const toC = derived('urn:g:to-c-legit', rootB, B, C, { assigneeKind: 'person' });
    const badValues: unknown[] = [null, undefined, { items: [] }, 'error'];

    for (const bad of badValues) {
      const forwardBad: HoldingResolver = async () => bad as unknown as Holding[];
      const reverseBad: HoldingResolver = Object.assign(
        async () => bad as unknown as Holding[],
        { forAssignee: async () => bad as unknown as Holding[] },
      );
      for (const holdings of [forwardBad, reverseBad]) {
        const decision = await evaluator(stored([revokedB, toOwnMb]), holdings).evaluate(asActor(AGENT, [MB]));
        expect(decision.allowed).toBe(false);
        expect(decision.delegations[0]).toMatchObject({ holds: false, reason: 'holding-resolver-failed' });
        expect(decision.unresolvedConditions).toEqual([{ grantId: toOwnMb.id, resolver: 'holdings' }]);

        let nowTime = GRANTED;
        const memRepo = new InMemoryPolicyRepository({ clock: () => nowTime, holdings });
        await memRepo.put(base({ id: rootB.id }));
        nowTime = '2026-08-02T00:00:00.000Z';
        await expect(memRepo.put(toOwnMb)).rejects.toMatchObject({ code: 'delegation-invalid' });
      }
    }

    // Positive control: genuine empty array still allows legitimate unrelated person delegation
    const emptyReverse: HoldingResolver = Object.assign(async () => [], { forAssignee: async () => [] });
    expect((await evaluator(stored([rootB, toC]), emptyReverse).evaluate(request(C))).allowed).toBe(true);
  });

  it('Re-review P2 #3: throwing holder getter inside forAssignee record never crashes evaluation', async () => {
    const badRecord = {} as Holding;
    Object.defineProperty(badRecord, 'holder', {
      enumerable: true,
      get() {
        throw new Error('corrupt getter');
      },
    });
    const rootMb = base({ id: 'urn:g:root-getter', assignee: MB, assigneeKind: 'membership' });
    const child = derived('urn:g:child-getter', rootMb, B, C, { assigneeKind: 'person' });
    const holdings: HoldingResolver = Object.assign(async () => [badRecord], {
      forAssignee: async () => [badRecord],
    });
    const decision = await evaluator(stored([rootMb, child]), holdings).evaluate(request(C));
    expect(decision.allowed).toBe(false);
    expect(decision.delegations[0]).toMatchObject({ holds: false, reason: 'not-holder' });
  });

  it('Re-review P2 #5: legacy (assigneeKind: undefined) self-derived chains & revoked legacy membership roots deny self-derived', async () => {
    // 5a: legacy self-copy to MB used as parent of g2 (C -> D after MB transfers B -> C)
    const M = 'urn:membership:legacy-transfer';
    const legacySelfMb = derived('urn:g:legacy-self-mb', rootB, B, M, {
      assigneeKind: undefined,
      provenance: { grantedBy: B, grantedAt: '2026-08-02T00:00:00.000Z' },
    });
    const g2 = derived('urn:g:from-legacy-self', legacySelfMb, C, D, {
      assigneeKind: 'person',
      provenance: { grantedBy: C, grantedAt: '2026-08-12T00:00:00.000Z' },
      derivedFrom: { grantId: legacySelfMb.id, depth: 2 },
    });
    const transferRecords: Holding[] = [
      { holder: B, kind: 'membership', held: M, interval: { from: '2026-07-01T00:00:00.000Z', until: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
      { holder: C, kind: 'membership', held: M, interval: { from: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: REVOKED },
    ];
    for (const [, holdings] of makeHoldingsVariants(transferRecords)) {
      const dec = await evaluator(stored([rootB, legacySelfMb, g2]), holdings).evaluate(request(D));
      expect(dec.allowed).toBe(false);
      expect(dec.delegations[0]).toMatchObject({ holds: false, reason: 'self-derived' });

      const restored = InMemoryPolicyRepository.fromSnapshot(
        { policyVersion: 1, grants: [rootB, legacySelfMb].map(serializeGrant) },
        { clock: () => '2026-08-12T00:00:00.000Z', holdings },
      );
      await expect(restored.put(g2)).rejects.toMatchObject({ code: 'delegation-invalid' });
      const subjIds = (await subjectsForTarget(restored, { kind: 'project', projectId: PROJECT }, { holdings })).map((s) => s.grant.id);
      expect(subjIds).not.toContain(legacySelfMb.id);
    }

    // 5b: revoked legacy root grant held via a membership denies AGENT presenting [MB, ROLE]
    const revokedLegacyRootMb = base({
      id: 'urn:g:legacy-root-mb',
      assignee: MB,
      assigneeKind: undefined,
      revocation: { revokedBy: OWNER, revokedAt: REVOKED },
    });
    const childRole = derived('urn:g:legacy-mb-role', revokedLegacyRootMb, B, ROLE, { assigneeKind: 'role' });
    const mbExpiredRecord: Holding[] = [
      { holder: B, kind: 'membership', held: MB, interval: { from: '2026-07-01T00:00:00.000Z', until: REVOKED }, selfAssigned: false, issuedBy: OWNER, issuedAt: '2026-07-01T00:00:00.000Z' },
    ];
    for (const [, holdings] of makeHoldingsVariants(mbExpiredRecord)) {
      const dec = await evaluator(stored([revokedLegacyRootMb, childRole]), holdings).evaluate(asActor(AGENT, [MB, ROLE]));
      expect(dec.allowed).toBe(false);
      expect(dec.delegations[0]).toMatchObject({ holds: false, reason: 'self-derived' });
    }
  });
});
