---
summary: "Design (not implemented): role-holding records ('person P holds role R from t1 to t2'), so the holder check works for person-held and role-held grants; evaluated by the package, fed by its own store or an app resolver, fail closed."
packages: ["@linked.cm/access"]
status: Ideation
---

# 003 · Role holding (holder check for delegation)

**Goal.** A derived grant counts only if `provenance.grantedBy` held its parent at `grantedAt`. Today `assignee` is a bare IRI (a WebID, a membership, a position), so the package cannot tell which kind it is or who holds it (report 002, backlog 002).

**Contract** (`src/contracts/access.ts`, all additive):
```ts
type AssigneeKind = 'agent' | 'role';                        // agent = a person's WebID; role = anything people hold: a position (org:Post), a membership, a team
interface AccessGrant { /* … */ assigneeKind?: AssigneeKind } // optional: see Migration
interface RoleHolding { id: string; holder: string /* WebID */; role: string /* IRI grants are assigned to */;
  validity?: AccessValidity /* when P holds R, [from, until) */; revocation?: AccessRevocation /* final; ends it at revokedAt */;
  provenance: { issuedBy: string; issuedAt: string; basis?: string }; policyVersion: number }
// + ActionName 'roles.assign' (additive)
```

**Storage.** These are new stored records, one shape next to `AccessGrantEntity`, using the same lossless pattern (queryable fields plus a JSON `payload`). `RoleHoldingEntity`: shape IRI `https://id.create.now/access/shape/access/RoleHoldingEntity` (the package identity `@_linked/access` is unchanged), `targetClass cnacl:RoleHolding`, properties `cnacl:holder` (object), `cnacl:role` (object), `cnacl:validFrom`/`validUntil`/`payload` (existing terms). It adds 3 terms in the unchanged `https://data.create.now/access#` namespace (`RoleHolding`, `holder`, `role`). Existing term and shape IRIs are untouched, and nothing is migrated in place.

**Who may issue or revoke a holding.** It reuses the grant machinery. The holding counts only if, at `issuedAt`, `issuedBy` held a grant with action `roles.assign` whose target contains the role. That grant is checked by the same chain rules, including this holder check for a role-held `roles.assign` grant, and the recursion is bounded by `MAX_DELEGATION_DEPTH` plus a visited set. Revocation is by the issuer, or by anyone who holds `roles.assign` on the role at the time. Repository writes follow the 002 rules: a revocation is final, `holder`/`role` are immutable, the issuer is checked against the repository clock, and a holding is one conditional write.
- **Open: role selector.** `{kind: 'instance', projectId, instanceIri: role}` (no contract change) or a new `role` selector kind (cleaner). **Open: root of trust.** Host-written root grants (as today) for the root `roles.assign` (e.g. the org creator's), or roots pinned per dataset?

**Evaluator.** A link child→parent also requires `holderAt(parent, grantedBy, grantedAt)`. `agent`: `grantedBy === parent.assignee`. `role`: a verified holding with `holder = grantedBy`, `role = parent.assignee`, valid at `grantedAt` (`from ≤ t < until`, and `t < revokedAt` if revoked); a holding that ended later does not matter (owner rule: what P gave while holding R stands). Missing, unverifiable, or a resolver error fails closed. `DelegationChecker` memoizes holdings per (holder, role), so the cost stays linear.

**put().** A new derived grant whose parent is role-held needs a verified holding for `grantedBy` at the repository's clock, not at the caller's `grantedAt`. An agent-held parent needs `grantedBy === assignee`. `putRoleHolding` / `revokeRoleHoldingAsEvent` are added to `WritablePolicyRepository`, and the port gains `roleHoldings(holder, role)`.

**Resolver seam (app-held memberships).** `type RoleHoldingResolver = (q: {holder: string; role: string}) => Promise<RoleHolding[]>`, passed to the evaluator and to the repositories (`options.roleHoldings`). Its records get the same window and revocation checks. A throw means unresolved, which fails closed and is recorded on the decision like a condition.
- **Open: issuer check for resolver records.** Treat the resolver as a host attestation (skip the `roles.assign` check: simple, and the trust sits with the app), or verify `issuedBy` like stored holdings. My proposal: attest, because Serve's org memberships are already authoritative there.

**Migration (no reliable kind for existing grants).** Leave `assigneeKind` optional. When it is absent, the check passes if **either** `grantedBy === assignee` **or** a verified holding exists. This is safe: a holding that names a WebID as the role needs `roles.assign` on that WebID, which nobody holds by accident. New writes (templates, management) set the kind. Nothing is rewritten. Derived grants of membership-held parents stay void until a holding or a resolver exists. Serve must ship a resolver with the upgrade.
- **Open: require `assigneeKind` on new grants** (a contract tightening: `put()` refuses grants without it). **Open: requester side.** Should `grantsForActor` also find role-held grants through the actor's current holdings, instead of the host passing `memberships`? That is natural, but it changes who resolves roles. Proposal: a later step, beside "manageable by the role's next holder" (not now).

**Consumer changes.** Minor release (fold into 0.3.0, which is held until this lands):
- the new shape and terms register with `storage`;
- `WritablePolicyRepository` gains 3 methods;
- evaluator, repository and management option `roleHoldings`;
- `roles.assign` action;
- derived grants below role-held parents need holdings or a resolver;
- the changeset gets a note for hosts.

**Tests:**
- agent parent: `grantedBy ≠ assignee` is void;
- role parent: holding valid at `grantedAt` counts; one starting after, ending before, or revoked before `grantedAt` is void;
- a holding revoked later keeps earlier children (owner rule);
- a holding issued without `roles.assign` is void, and so is one issued by someone whose own holding ended;
- `roles.assign` delegated through a role-held chain;
- a cycle across holdings and grants terminates;
- resolver records: same window checks, and a throw is unresolved and fails closed;
- legacy grant without kind: either path, and a WebID-as-role holding needs `roles.assign`;
- `put()`: no holding at the clock is refused, a revoked holding is final, `holder`/`role` are immutable;
- `LinkedPolicyRepository` on `InMemoryDataset` and Fuseki (integration), plus the cost bound with holdings;
- the shape/term IRI pin test (`cnacl.test.ts`) gets the 3 new terms.

**Size.**
- About 350 lines of source: contract, `RoleHoldingEntity`, terms, evaluator `holderAt` plus memo, write rules, both repositories, resolver option.
- About 450 lines of tests.
- 1–2 days including the Fuseki run and the report.
