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
import type { AccessGrant, AccessRequest } from '../contracts/access.js';
import { effectiveAccessForActor, grantHistoryForProject } from '../queries/effectiveAccess.js';
import { createBoundaryResolver } from '../resolvers/boundary.js';
import { AccessEvaluator, type HoldingResolver } from './evaluator.js';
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
