/**
 * After it is created, a derived grant can only NARROW — whether or not its ancestors have ended.
 * Otherwise a grant whose parent ended could be re-put wider (more actions, no end date, delegable)
 * and hand on authority its parent can no longer give. Root grants (no `derivedFrom`) are the app's
 * to change. And every change to an existing grant is attributed: `provenance.revisedBy`/`revisedAt`.
 */
import { describe, expect, it } from '@jest/globals';
import { InMemoryDataset } from '@_linked/core/memory/InMemoryDataset';
import type { AccessGrant, AccessRequest, ActionName } from '../contracts/access.js';
import { LinkedPolicyRepository } from '../repository/linkedPolicyRepository.js';
import { applyTemplate, revokeGrantAsEvent } from '../templates/grantTemplates.js';
import { AccessEvaluator } from './evaluator.js';
import { type GrantWriteError, InMemoryPolicyRepository, type WritablePolicyRepository } from './policyRepository.js';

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
  id: 'urn:grant:narrow:parent', effect: 'permit', assignee: ALICE, assigneeKind: 'person',
  actions: ['documents.read', 'documents.review'], target: { kind: 'project', projectId: PROJECT }, conditions: [],
  delegation: { delegable: true, attenuation: { actions: ['documents.read', 'documents.review'], maxDepth: 3 } },
  provenance: { grantedBy: OWNER, grantedAt: '2026-07-01T00:00:00.000Z' }, policyVersion: 1, ...overrides,
});
const child = (overrides: Partial<AccessGrant> = {}): AccessGrant => ({
  id: 'urn:grant:narrow:child', effect: 'permit', assignee: BOB, assigneeKind: 'person',
  actions: ['documents.read', 'documents.review'], target: { kind: 'capability', projectId: PROJECT, capability: 'documents' },
  conditions: [{ kind: 'role', role: 'member' }],
  validity: { from: '2026-08-01T00:00:00.000Z', until: '2026-08-03T00:00:00.000Z' },
  delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 2 } },
  provenance: { grantedBy: ALICE, grantedAt: '2026-08-01T00:00:00.000Z' },
  derivedFrom: { grantId: 'urn:grant:narrow:parent', depth: 1 }, policyVersion: 1, ...overrides,
});
/** The same grant, changed by `by` at `at`. */
const revised = (grant: AccessGrant, by = ALICE, at = now): AccessGrant =>
  ({ ...grant, provenance: { ...grant.provenance, revisedBy: by, revisedAt: at } });

const request = (actor: string, action: ActionName): AccessRequest => ({
  context: { actorWebId: actor, memberships: [{ id: 'urn:m', role: 'member', scope: { kind: 'project', projectId: PROJECT } }], capabilityActivations: [] },
  action, target: { kind: 'capability', projectId: PROJECT, capability: 'documents' },
});
const allowed = async (repository: WritablePolicyRepository, actor: string, action: ActionName) =>
  (await new AccessEvaluator(repository, {}, clock).evaluate(request(actor, action))).allowed;
const code = async (write: () => unknown) =>
  ((await Promise.resolve().then(write).then(() => undefined, (caught: unknown) => caught)) as GrantWriteError)?.code;

const repositories: Array<[string, () => WritablePolicyRepository]> = [
  ['in memory', () => new InMemoryPolicyRepository({ clock })],
  ['linked', () => new LinkedPolicyRepository(new InMemoryDataset(), { clock })],
];

for (const [name, make] of repositories) {
  describe(`${name}: a derived grant only narrows`, () => {
    it('the reviewer\'s case: revoked parent, expired child re-put wider and delegable, then a grant to Mallory', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      const readOnly = { actions: ['documents.read' as const], delegation: { delegable: true, attenuation: { actions: ['documents.read' as const], maxDepth: 2 } } };
      await seeded(repository, parent());
      await seeded(repository, child(readOnly));
      now = '2026-08-02T00:00:00.000Z';
      await revokeGrantAsEvent(repository, parent().id, { revokedBy: OWNER, revokedAt: now });

      const wider = child({
        validity: undefined,
        actions: ['documents.read', 'documents.review'],
        delegation: { delegable: true, attenuation: { actions: ['documents.review'], maxDepth: 2 } },
      });
      expect(await code(() => repository.put(revised(wider, BOB)))).toBe('widening-refused');

      now = '2026-12-01T00:00:00.000Z';
      expect(await allowed(repository, BOB, 'documents.review')).toBe(false);
      const toMallory: AccessGrant = {
        ...child(), id: 'urn:grant:narrow:mallory', assignee: MALLORY, actions: ['documents.review'], validity: undefined,
        delegation: undefined, provenance: { grantedBy: BOB, grantedAt: now }, derivedFrom: { grantId: child().id, depth: 2 },
      };
      expect(await code(() => repository.put(toMallory))).toBe('delegation-invalid');
      expect(await allowed(repository, MALLORY, 'documents.review')).toBe(false);
    });

    it('refuses each way of widening', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child());
      now = '2026-08-01T01:00:00.000Z';
      const widenings: Array<[string, AccessGrant]> = [
        ['an action added', child({ actions: ['documents.read', 'documents.review', 'documents.map'] })],
        ['a broader target', child({ target: { kind: 'project', projectId: PROJECT } })],
        ['an earlier from', child({ validity: { from: '2026-07-15T00:00:00.000Z', until: '2026-08-03T00:00:00.000Z' } })],
        ['a later until', child({ validity: { from: '2026-08-01T00:00:00.000Z', until: '2026-08-04T00:00:00.000Z' } })],
        ['the until removed', child({ validity: { from: '2026-08-01T00:00:00.000Z' } })],
        ['a condition removed', child({ conditions: [] })],
        ['a higher maxDepth', child({ delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 3 } } })],
        ['an attenuation action added', child({ delegation: { delegable: true, attenuation: { actions: ['documents.read', 'documents.review'], maxDepth: 2 } } })],
      ];
      for (const [label, attempt] of widenings) {
        expect({ label, code: await code(() => repository.put(revised(attempt))) }).toEqual({ label, code: 'widening-refused' });
      }
      expect(await repository.grantById(child().id)).toEqual(child());
    });

    it('refuses turning delegation on', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child({ delegation: undefined }));
      now = '2026-08-01T01:00:00.000Z';
      expect(await code(() => repository.put(revised(child())))).toBe('widening-refused');
    });

    it('allows narrowing, even after the parent ended', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      await seeded(repository, child());
      now = '2026-08-01T01:00:00.000Z';
      await revokeGrantAsEvent(repository, parent().id, { revokedBy: OWNER, revokedAt: now });
      const narrower = revised(child({
        validity: { from: '2026-08-01T12:00:00.000Z', until: '2026-08-02T00:00:00.000Z' },
        conditions: [{ kind: 'role', role: 'member' }, { kind: 'role', role: 'admin' }],
        delegation: { delegable: false },
      }));
      await repository.put(narrower);
      expect(await repository.grantById(child().id)).toEqual(narrower);
    });

    it('a root grant is the app\'s to change, wider or narrower', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent({ actions: ['documents.read'], delegation: undefined }));
      await repository.put(revised(parent(), OWNER));
      expect((await repository.grantById(parent().id))?.actions).toEqual(['documents.read', 'documents.review']);
    });
  });

  describe(`${name}: every change is attributed`, () => {
    it('a change without revisedBy and revisedAt is refused; an identical re-put is not a change', async () => {
      now = '2026-08-01T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      const changed = parent({ validity: { until: '2026-12-01T00:00:00.000Z' } });
      expect(await code(() => repository.put(changed))).toBe('revision-unattributed');
      await repository.put(parent());
      await repository.put(revised(changed, OWNER));
      expect((await repository.grantById(parent().id))?.provenance).toEqual({ grantedBy: OWNER, grantedAt: '2026-07-01T00:00:00.000Z', revisedBy: OWNER, revisedAt: now });
    });

    it('each revisedAt is strictly later than the one before, and near the repository clock', async () => {
      now = '2026-08-05T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      const until = (day: string) => parent({ validity: { until: `2026-12-${day}T00:00:00.000Z` } });
      await repository.put(revised(until('01'), OWNER, '2026-08-05T00:00:00.000Z'));
      // The stamp of the first revision, sent again for another change; and one a minute before it.
      expect(await code(() => repository.put(revised(until('02'), OWNER, '2026-08-05T00:00:00.000Z')))).toBe('revision-unattributed');
      expect(await code(() => repository.put(revised(until('02'), OWNER, '2026-08-04T23:59:00.000Z')))).toBe('revision-unattributed');
      // Further back than the clock allows.
      expect(await code(() => repository.put(revised(until('02'), OWNER, '2026-08-04T00:00:00.000Z')))).toBe('backdated');
      // Dropping the stamp is a change too.
      expect(await code(() => repository.put(until('01')))).toBe('revision-unattributed');
      expect((await repository.grantById(parent().id))?.provenance.revisedAt).toBe('2026-08-05T00:00:00.000Z');
      expect(await code(() => repository.put(revised(until('02'), OWNER, '2026-08-05')))).toBe('invalid-instant');
    });
  });
}

for (const [name, make] of repositories) {
  describe(`${name}: dates of a write are not in the future`, () => {
    it('refuses a revisedAt beyond the repository clock (a 2999 date would lock the grant)', async () => {
      now = '2026-08-05T00:00:00.000Z';
      const repository = make();
      await seeded(repository, parent());
      const until = (day: string) => parent({ validity: { until: `2026-12-${day}T00:00:00.000Z` } });
      expect(await code(() => repository.put(revised(until('01'), OWNER, '2999-01-01T00:00:00.000Z')))).toBe('revision-in-future');
      // A little clock skew is fine.
      await repository.put(revised(until('02'), OWNER, '2026-08-05T00:04:00.000Z'));
      await repository.put(revised(until('03'), OWNER, '2026-08-05T00:04:30.000Z'));
    });

    it('refuses a new grant whose grantedAt is beyond the repository clock', async () => {
      now = '2026-08-05T00:00:00.000Z';
      const repository = make();
      expect(await code(() => repository.put(parent({ provenance: { grantedBy: OWNER, grantedAt: '2999-01-01T00:00:00.000Z' } })))).toBe('revision-in-future');
      await repository.put(parent({ provenance: { grantedBy: OWNER, grantedAt: '2026-08-05T00:04:00.000Z' } }));
    });
  });
}

describe('template re-application is attributed', () => {
  it('keeps who granted it and records who revised it', async () => {
    now = '2026-08-01T00:00:00.000Z';
    const repository = new InMemoryPolicyRepository({ clock });
    const scope = { kind: 'project' as const, projectId: PROJECT };
    await applyTemplate(repository, { template: 'viewer', assignee: BOB, assigneeKind: 'person', scope, grantedBy: ALICE, now: '2026-08-01T00:00:00.000Z', policyVersion: 1 });
    now = '2026-09-01T00:00:00.000Z';
    await applyTemplate(repository, { template: 'admin', assignee: BOB, assigneeKind: 'person', scope, grantedBy: MALLORY, now: '2026-09-01T00:00:00.000Z', policyVersion: 2 });
    const [stored] = repository.allGrants();
    expect(stored.provenance).toMatchObject({ grantedBy: ALICE, grantedAt: '2026-08-01T00:00:00.000Z', revisedBy: MALLORY, revisedAt: '2026-09-01T00:00:00.000Z' });
  });
});
