/**
 * What a write may never change, and what a hard delete may never undo.
 *
 * - Who holds a grant and where it came from are fixed when it is created: `assignee`,
 *   `assigneeKind`, `provenance.grantedBy`, `provenance.grantedAt` and `derivedFrom`. A re-put that
 *   changes any of them is refused; a different holder means a new grant, which is checked as one.
 * - A hard delete only removes a grant that is neither revoked nor anybody's parent, and a new grant
 *   cannot take an id that other grants still name as their parent — so a voided chain can never be
 *   brought back by deleting and re-creating its parent.
 * - Dates written are ISO instants with `Z` or an offset.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import { AccessContractError, type AccessGrant, type AccessRequest, serializeGrant } from '../contracts/access.js';
import { grantToValues } from '../repository/grantMapping.js';
import { AccessGrantEntity } from '../shapes/AccessGrantEntity.js';
import { LinkedPolicyRepository } from '../repository/linkedPolicyRepository.js';
import { revokeGrantAsEvent } from '../templates/grantTemplates.js';
import { AccessEvaluator } from './evaluator.js';
import { DelegatedGrantsError, GrantWriteError, InMemoryPolicyRepository, type WritablePolicyRepository } from './policyRepository.js';

const PROJECT = 'https://create.now/data/workspace/acme/project/p';
const ALICE = 'https://webid.example/alice';
const BOB = 'https://webid.example/bob';
const MALLORY = 'https://webid.example/mallory';
const OWNER = 'https://webid.example/owner';

let now = '2026-08-01T00:00:00.000Z';
const clock = () => now;

/** Put a seed grant when it says it was granted (a write dates itself by the repository's clock). */
async function seeded(repository: WritablePolicyRepository, grant: AccessGrant): Promise<void> {
  const was = now;
  now = grant.provenance.grantedAt;
  try { await repository.put(grant); } finally { now = was; }
}

const parent = (overrides: Partial<AccessGrant> = {}): AccessGrant => ({
  id: 'urn:grant:integrity:parent', effect: 'permit', assignee: ALICE, assigneeKind: 'person',
  actions: ['documents.read'], target: { kind: 'project', projectId: PROJECT }, conditions: [],
  delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 3 } },
  provenance: { grantedBy: OWNER, grantedAt: '2026-07-01T00:00:00.000Z' },
  policyVersion: 1, ...overrides,
});
const child = (overrides: Partial<AccessGrant> = {}): AccessGrant => ({
  id: 'urn:grant:integrity:child', effect: 'permit', assignee: BOB, assigneeKind: 'person',
  actions: ['documents.read'], target: { kind: 'project', projectId: PROJECT }, conditions: [],
  provenance: { grantedBy: ALICE, grantedAt: '2026-08-01T00:00:00.000Z' },
  derivedFrom: { grantId: 'urn:grant:integrity:parent', depth: 1 },
  policyVersion: 1, ...overrides,
});
const readRequest = (actor: string): AccessRequest => ({
  context: { actorWebId: actor, memberships: [], capabilityActivations: [] },
  action: 'documents.read', target: { kind: 'project', projectId: PROJECT },
});
const allowed = async (repository: WritablePolicyRepository, actor: string) =>
  (await new AccessEvaluator(repository, {}, clock).evaluate(readRequest(actor))).allowed;
const failure = (write: () => unknown) => Promise.resolve().then(write).then(() => undefined, (caught: unknown) => caught);
const code = async (write: () => unknown) => ((await failure(write)) as GrantWriteError)?.code;

const repositories: Array<[string, () => WritablePolicyRepository]> = [
  ['in memory', () => new InMemoryPolicyRepository({ clock })],
  ['linked', () => new LinkedPolicyRepository(new InMemoryDataset(), { clock })],
];

for (const [name, make] of repositories) {
  describe(`${name}: who holds a grant and where it came from never change`, () => {
    it('a re-put cannot re-target a derived grant after its parent ended', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child());
      now = '2026-08-05T00:00:00.000Z';
      await revokeGrantAsEvent(repository, parent().id, { revokedBy: OWNER, revokedAt: now });
      now = '2026-08-10T00:00:00.000Z';

      expect(await code(() => repository.put(child({ assignee: MALLORY })))).toBe('immutable-changed');
      expect(await allowed(repository, MALLORY)).toBe(false);
      expect(await allowed(repository, BOB)).toBe(true);
    });

    it('each of assignee, assigneeKind, grantedBy, grantedAt and derivedFrom is fixed', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child());
      const attempts: Array<[string, AccessGrant, string]> = [
        ['assignee', child({ assignee: MALLORY }), 'immutable-changed'],
        ['assigneeKind', child({ assigneeKind: 'group' }), 'immutable-changed'],
        ['grantedBy', child({ provenance: { grantedBy: OWNER, grantedAt: '2026-08-01T00:00:00.000Z' } }), 'immutable-changed'],
        ['grantedAt', child({ provenance: { grantedBy: ALICE, grantedAt: '2026-07-15T00:00:00.000Z' } }), 'immutable-changed'],
        ['derivedFrom', child({ derivedFrom: undefined }), 'derivation-changed'],
      ];
      for (const [field, attempt, expected] of attempts) {
        expect({ field, code: await code(() => repository.put(attempt)) }).toEqual({ field, code: expected });
      }
      expect(await repository.grantById(child().id)).toEqual(child());
    });

    it('everything else may still change (narrowing a grant)', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child());
      const narrowed = child({ validity: { until: '2026-09-01T00:00:00.000Z' }, provenance: { grantedBy: ALICE, grantedAt: '2026-08-01T00:00:00.000Z', assigneeLabel: 'Bob', revisedBy: ALICE, revisedAt: now } });
      await repository.put(narrowed);
      expect(await repository.grantById(child().id)).toEqual(narrowed);
    });
  });

  describe(`${name}: a voided chain cannot be brought back`, () => {
    it('a revoked grant is not hard-deleted, so its includeDelegated stays', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child());
      now = '2026-08-05T00:00:00.000Z';
      await revokeGrantAsEvent(repository, parent().id, { revokedBy: OWNER, revokedAt: now, includeDelegated: true });

      expect(await code(() => repository.revoke(parent().id))).toBe('revoked');
      now = '2026-08-10T00:00:00.000Z';
      expect(await code(() => repository.put(parent({ provenance: { grantedBy: OWNER, grantedAt: now } })))).toBe('revoked');
      expect(await allowed(repository, BOB)).toBe(false);
    });

    it('a grant with descendants is not hard-deleted, even when they are all void', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child());
      await revokeGrantAsEvent(repository, child().id, { revokedBy: OWNER, revokedAt: now });

      const error = await failure(() => repository.revoke(parent().id));
      expect(error).toBeInstanceOf(DelegatedGrantsError);
      expect((error as DelegatedGrantsError).grantIds).toEqual([child().id]);
    });

    it('an unrevoked grant with no descendants deletes as before', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      expect(await repository.revoke(parent().id)).toBe(true);
    });
  });

  describe(`${name}: dates are instants`, () => {
    it('refuses dates without Z or an offset: such a grant is not a grant', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      expect(await failure(() => repository.put(parent({ validity: { until: '2026-09-01T00:00:00' } })))).toBeInstanceOf(AccessContractError);
      expect(await failure(() => repository.put(parent({ provenance: { grantedBy: OWNER, grantedAt: '2026-07-01T00:00:00' } })))).toBeInstanceOf(AccessContractError);
      expect(await repository.allGrants()).toEqual([]);
      await seeded(repository, parent({ validity: { until: '2026-09-01T00:00:00+02:00' } }));
    });

    it('compares dates as times, not strings: a child cannot outlive its parent through an offset', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent({ validity: { until: '2026-09-01T00:00:00Z' } }));
      // 1 September 00:00 at -12:00 is 12:00 UTC, after the parent's end.
      expect(await code(() => repository.put(child({ validity: { until: '2026-09-01T00:00:00-12:00' } })))).toBe('delegation-invalid');
    });
  });
}

describe('a new grant cannot take an id that other grants name as their parent', () => {
  // A grant whose parent is gone: deleted by an older version, or written by another tool.
  const orphan = child({ id: 'urn:grant:integrity:orphan', derivedFrom: { grantId: 'urn:grant:integrity:gone', depth: 1 } });
  const reuse = parent({ id: 'urn:grant:integrity:gone' });

  it('in memory', async () => {
    now = reuse.provenance.grantedAt;
    const repository = InMemoryPolicyRepository.fromSnapshot({ policyVersion: 1, grants: [serializeGrant(orphan)] }, { clock });
    expect(await code(() => repository.put(reuse))).toBe('id-in-use');
  });

  it('linked', async () => {
    now = reuse.provenance.grantedAt;
    const ds = new InMemoryDataset();
    await (AccessGrantEntity.create(grantToValues(orphan) as never).withId(orphan.id) as unknown as { exec(d: unknown): Promise<unknown> }).exec(ds);
    const repository = new LinkedPolicyRepository(ds, { clock });
    expect(await code(() => repository.put(reuse))).toBe('id-in-use');
  });
});
