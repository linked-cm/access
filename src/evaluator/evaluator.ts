/**
 * The portable authorization evaluator (plan-029 T8). Pure: repository port in,
 * decision record out — no CN dependency, no side effects, deterministic for a
 * given `evaluatedAt`. CN, the EG and app-native enforcement all call THIS.
 *
 * Semantics, in evaluation order:
 *  1. Collect the actor's grants (direct + membership-derived, via the port).
 *  2. Drop grants outside their validity window (against `evaluatedAt`, so a
 *     decision is reproducible — the boundary instant is part of the record).
 *  3. Keep grants whose TARGET contains the requested target (selector
 *     hierarchy below) and whose actions include the requested action.
 *  4. Evaluate conditions FAIL-CLOSED: role/scope inline; resolver conditions
 *     consult the registered resolver — an unregistered or failing resolver
 *     leaves the grant UNRESOLVED, which never permits and is recorded on the
 *     decision (the caller can see exactly what could not be checked).
 *  5. Enforce delegation at evaluation time, along the WHOLE chain up to the
 *     root (`delegationHolds`): a derived grant wider than any link's bounds
 *     (action, scope, validity, depth) contributes nothing, even if it was
 *     stored; so does one below a revocation with `includeDelegated`. A parent
 *     that merely ended (revoked, expired, its holder left the position) does
 *     not void what it gave: its record still bounds it.
 *  6. Explicit deny wins: any surviving `prohibit` defeats every permit.
 */
import {
  type AccessCondition, type AccessDecision, type AccessGrant, type AccessRequest,
  type AccessSelector, type AuthorizationEvaluationService, canonicalSelector,
} from '../contracts/access.js';
import type { PolicyRepository } from './policyRepository.js';

/** A condition resolver: true = satisfied, false = failed. Throw = unresolved. */
export type ConditionResolver = (
  config: Record<string, unknown>,
  request: AccessRequest,
) => Promise<boolean>;

/**
 * Does `container` contain `target`? Default hierarchy uses the CN IRI scheme
 * (`…/workspace/{ws}/project/{p}`): a workspace contains everything under its
 * IRI prefix; a project contains its capability/class/instance/property
 * selectors; a class contains its own property selectors. A CLASS does NOT
 * contain an INSTANCE — instance membership is data, not naming, and guessing
 * it here would permit by coincidence.
 */
export function selectorContains(container: AccessSelector, target: AccessSelector): boolean {
  if (canonicalSelector(container) === canonicalSelector(target)) return true;
  switch (container.kind) {
    case 'workspace': {
      const projectId = 'projectId' in target ? target.projectId : undefined;
      return Boolean(projectId && projectId.startsWith(`${container.workspaceId}/`));
    }
    case 'project':
      return 'projectId' in target && target.kind !== 'project' && target.projectId === container.projectId;
    case 'class':
      return target.kind === 'property' && target.projectId === container.projectId && target.classIri === container.classIri;
    default:
      return false;
  }
}

interface ConditionOutcome { satisfied: boolean; unresolved?: string }

export class AccessEvaluator implements AuthorizationEvaluationService {
  constructor(
    private readonly repository: PolicyRepository,
    private readonly resolvers: Record<string, ConditionResolver> = {},
    private readonly clock: () => string = () => new Date().toISOString(),
  ) {}

  async evaluate(request: AccessRequest): Promise<AccessDecision> {
    const evaluatedAt = this.clock();
    const policyVersion = await this.repository.policyVersion();
    const membershipIds = request.context.memberships.map(({ id }) => id);
    const candidates = await this.repository.grantsForActor(request.context.actorWebId, membershipIds);

    const matched: AccessGrant[] = [];
    const unresolvedConditions: AccessDecision['unresolvedConditions'] = [];

    for (const grant of candidates) {
      if (!withinValidity(grant, evaluatedAt)) continue;
      if (!grant.actions.includes(request.action)) continue;
      if (!selectorContains(grant.target, request.target)) continue;
      if (!(await delegationHolds(this.repository, grant, evaluatedAt))) continue;

      let satisfied = true;
      for (const condition of grant.conditions) {
        const outcome = await this.evaluateCondition(condition, request);
        if (outcome.unresolved) {
          unresolvedConditions.push({ grantId: grant.id, resolver: outcome.unresolved });
          satisfied = false;
          break;
        }
        if (!outcome.satisfied) { satisfied = false; break; }
      }
      if (satisfied) matched.push(grant);
    }

    const prohibited = matched.some((grant) => grant.effect === 'prohibit');
    const permitted = matched.some((grant) => grant.effect === 'permit');
    return {
      allowed: permitted && !prohibited,
      action: request.action,
      target: request.target,
      matchedGrantIds: matched.map(({ id }) => id),
      unresolvedConditions,
      policyVersion,
      decidedAt: evaluatedAt,
    };
  }

  private async evaluateCondition(condition: AccessCondition, request: AccessRequest): Promise<ConditionOutcome> {
    switch (condition.kind) {
      case 'role': {
        const roles = new Set(request.context.memberships.map(({ role }) => role));
        // Role hierarchy: owner ⊇ admin ⊇ member ⊇ viewer.
        const order = ['viewer', 'member', 'admin', 'owner'];
        const required = order.indexOf(condition.role);
        return { satisfied: [...roles].some((role) => order.indexOf(role) >= required) };
      }
      case 'scope':
        // Subject-data restriction composition: the grant applies only where its
        // scope condition CONTAINS the requested target — an org-wide permit
        // with scope(project X) narrows to X.
        return { satisfied: selectorContains(condition.selector, request.target) };
      case 'resolver': {
        const resolver = this.resolvers[condition.resolver];
        if (!resolver) return { satisfied: false, unresolved: condition.resolver };
        try {
          return { satisfied: await resolver(condition.config, request) };
        } catch {
          return { satisfied: false, unresolved: condition.resolver };
        }
      }
    }
  }
}

/**
 * Does a derived grant's delegation hold at `at`? Walks from the grant up to its root, fail-closed:
 *
 * - every link must sit inside its parent's RECORD — parent present, delegable with attenuation
 *   bounds, child depth ≤ `maxDepth`, child actions ⊆ attenuation actions, parent target contains
 *   child target, child `until` ≤ parent `until`, and not in force before the parent's `from`;
 * - no ancestor may carry a revocation with `includeDelegated`;
 * - the walk is bounded by the grant's stated depth (more links than it claims means the depth was
 *   understated) and by a visited set (a cycle has no root, so no authority).
 *
 * A parent that is revoked without `includeDelegated`, or whose window has ended, does NOT void the
 * child: the grant stands on its own. A grant that is not derived holds trivially.
 */
export async function delegationHolds(
  repository: Pick<PolicyRepository, 'grantById'>,
  grant: AccessGrant,
  at: string,
): Promise<boolean> {
  if (!grant.derivedFrom) return true;
  const seen = new Set([grant.id]);
  let child = grant;
  let links = 0;
  while (child.derivedFrom) {
    links += 1;
    if (links > grant.derivedFrom.depth) return false;
    const parentId = child.derivedFrom.grantId;
    if (seen.has(parentId)) return false;
    seen.add(parentId);
    const parent = await repository.grantById(parentId);
    if (!parent || !linkHolds(child, child.derivedFrom.depth, parent, at)) return false;
    if (parent.revocation?.includeDelegated) return false;
    child = parent;
  }
  return true;
}

/** One link of a delegation chain: the child must sit inside the parent's record. */
function linkHolds(child: AccessGrant, depth: number, parent: AccessGrant, at: string): boolean {
  if (!parent.delegation?.delegable || !parent.delegation.attenuation) return false;
  const bounds = parent.delegation.attenuation;
  if (depth > bounds.maxDepth) return false;
  if (!child.actions.every((action) => bounds.actions.includes(action))) return false;
  if (!selectorContains(parent.target, child.target)) return false;
  // The child's validity may not OUTLIVE the parent's…
  if (parent.validity?.until && (!child.validity?.until || child.validity.until > parent.validity.until)) return false;
  // …and nothing the parent gave is in force before the parent's own grant starts.
  if (parent.validity?.from && at < parent.validity.from) return false;
  return true;
}

function withinValidity(grant: AccessGrant, at: string): boolean {
  // A revoked grant is dead at ANY instant — even one inside its validity
  // window and even for evaluations dated before the revocation: history is
  // for audit, not for retroactive decisions.
  if (grant.revocation) return false;
  if (grant.validity?.from && at < grant.validity.from) return false;
  if (grant.validity?.until && at >= grant.validity.until) return false;
  return true;
}
