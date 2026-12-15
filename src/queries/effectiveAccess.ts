/**
 * plan-029 T9c task 4 — explainability queries.
 *
 * "What can this person reach?" and "Who can reach this?" — both computed
 * from the SAME grants the evaluator reads, so the views can never disagree
 * with enforcement. Each entry names its PATH (direct assignment vs which
 * membership carried it) and revoked grants are excluded from effective
 * access but remain available to history views via `allGrants`.
 */
import { clockInstant, DelegationChecker, type HoldingResolver, selectorContains, withinValidity } from '../evaluator/evaluator.js';
import type { AccessGrant, AccessSelector } from '../contracts/access.js';
import type { WritablePolicyRepository } from '../evaluator/policyRepository.js';

export interface EffectiveGrantEntry {
  grant: AccessGrant;
  /** How the actor holds it: directly, or through which membership. */
  path: { via: 'direct' } | { via: 'membership'; membershipId: string };
}

/**
 * Not revoked, inside its validity window, and the delegation chain holds at the repository's time
 * (its `now()`, else the wall clock) — the same checks the evaluator runs, so an expired or
 * not-yet-valid grant, or one below a revocation with `includeDelegated`, is not listed as effective.
 */
async function liveGrants(
  repository: Pick<WritablePolicyRepository, 'grantById' | 'now'>,
  grants: AccessGrant[],
  holdings?: HoldingResolver,
  actor?: { actorWebId: string; membershipIds: string[] },
): Promise<AccessGrant[]> {
  // Through the same check as every other clock: a repository whose `now()` is not an instant is a
  // configuration error (`PolicyClockError`), not a view computed against no time at all.
  const at = clockInstant(() => (repository.now ? repository.now() : new Date().toISOString()));
  const delegations = new DelegationChecker(repository, at, grants, holdings);
  const live: AccessGrant[] = [];
  for (const grant of grants) {
    if (!withinValidity(grant, at)) continue;
    const verdict = await delegations.check(grant);
    if (!verdict.holds) continue;
    // As in a decision: a grant never counts for anyone who held a link above it.
    if (actor && grant.derivedFrom && (await delegations.isUpstream(verdict, actor.actorWebId, actor.membershipIds, grant.assignee, grant.assigneeKind, grant.provenance.grantedAt)) !== false) continue;
    live.push(grant);
  }
  return live;
}

/** Everything the actor effectively holds (revoked grants excluded). */
export async function effectiveAccessForActor(
  repository: WritablePolicyRepository,
  input: { actorWebId: string; membershipIds: string[]; holdings?: HoldingResolver },
): Promise<EffectiveGrantEntry[]> {
  const grants = await liveGrants(repository, await repository.grantsForActor(input.actorWebId, input.membershipIds), input.holdings, input);
  const memberships = new Set(input.membershipIds);
  return grants
    .map((grant) => ({
      grant,
      path: grant.assignee === input.actorWebId
        ? { via: 'direct' as const }
        : { via: 'membership' as const, membershipId: memberships.has(grant.assignee) ? grant.assignee : grant.assignee },
    }));
}

export interface TargetSubjectEntry {
  grant: AccessGrant;
  /** Why this grant bears on the target: exact match or a containing scope. */
  reason: 'exact-target' | 'containing-scope';
}

/** Every subject whose grants reach the target (revoked excluded). */
export async function subjectsForTarget(
  repository: WritablePolicyRepository,
  target: AccessSelector,
  options: { holdings?: HoldingResolver } = {},
): Promise<TargetSubjectEntry[]> {
  const grants = await liveGrants(repository, await repository.allGrants(), options.holdings);
  const entries: TargetSubjectEntry[] = [];
  for (const grant of grants) {
    const exact = JSON.stringify(grant.target) === JSON.stringify(target);
    if (exact) entries.push({ grant, reason: 'exact-target' });
    else if (selectorContains(grant.target, target)) entries.push({ grant, reason: 'containing-scope' });
  }
  return entries;
}

/** History view: the full ledger for a scope, revoked entries included. */
export async function grantHistoryForProject(
  repository: WritablePolicyRepository,
  projectId: string,
): Promise<AccessGrant[]> {
  const grants = await repository.allGrants();
  return grants.filter((grant) =>
    ('projectId' in grant.target && grant.target.projectId === projectId) ||
    (grant.target.kind === 'workspace' && projectId.startsWith(`${grant.target.workspaceId}/`)),
  );
}
