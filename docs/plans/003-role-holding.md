---
summary: "Holder check for delegation: a grant says what its assignee is (assigneeKind), and a derived grant counts only if its grantedBy held the parent at grantedAt — a person directly, memberships/roles/posts/groups through holding records the app supplies via a resolver; fail closed."
packages: ["@linked.cm/access"]
status: Done
---

# 003 · Holder check (who may derive a grant)

**Rule.** A derived grant counts only if `provenance.grantedBy` HELD its parent at `provenance.grantedAt`, and `put()` also requires it by the repository's clock. Holding a parent proves only who held it: the parent must still be `delegable` with attenuation, and the whole chain must hold (plan 001, report 002).

**Holder kinds** (`AccessGrant.assigneeKind`, required on new grants; `put()` refuses one without it):
- `person`: the WebID itself (`grantedBy === assignee`), no resolver needed.
- `membership`: the member of that org:Membership.
- `role`: a member of a membership whose org:role is R (a per-organization role).
- `post`: whoever holds that org:Post.
- `group`: a member of that organization, team or unit.

Grants written before the field existed (no kind) count if `grantedBy === assignee`, or through any record that matches one of the four.

**Holdings come from the app.** Memberships and posts live in the app's graph (W3C ORG in Serve and Create Now). The package stores none and adds no vocabulary term or `@_linked/org` dependency. A host registers a `HoldingResolver` with the evaluator (`options.holdings`), with each repository (`PolicyRepositoryOptions.holdings`), and with the views. It answers normalized records:
```ts
interface Holding { holder: string; kind: 'membership' | 'post'; held: string; organization?: string; role?: string;
  interval: { from: string; until?: string }; issuedBy: string; issuedAt: string; selfAssigned: boolean;
  revocation?: { revokedBy: string; revokedAt: string } }
```
- **Records are trusted as the app's word.** The issuer is not verified; who may assign a role, post or membership is the app's concern (`grants.manage` on that instance, whitepaper 57).
- **The package checks the window and revocation:** in force at `t` means `from ≤ t < until` and `t < revokedAt`.
- **It keeps only records of the right kind** for the right holder.
- **Answers are memoized per call**, keyed by (delegator, assignee, kind), so the cost stays linear.

**Fail closed, and say why.** Each derived grant that matched a request gets an entry in `AccessDecision.delegations` (`{grantId, holds, reason?, selfAssigned}`).
- **No resolver** (`no-holding-resolver`) or **a resolver error** (`holding-resolver-failed`): unresolved, so the grant is also listed in `unresolvedConditions` as `{resolver: 'holdings'}`.
- **No covering record:** `not-holder`.
- **A broken chain:** `chain`.

**Self-assigned holdings count.** The flag is carried to the decision, so apps can apply stricter rules. The delegation right is the parent's `delegation.delegable` with attenuation: a holding cannot make a non-delegable parent delegable. The contract has no `delegate` action (Create Now's model §6 lists one), so the package does not check one. Adding one would be a new vocabulary item; it is reported, not added.

**Targeting roles and posts** uses the existing `instance` selector: `projectId` = the app's project, `instanceIri` = the per-organization role or post IRI. Never target a role node shared across organizations.

**Time.** All checks use the child's `grantedAt`, so a holding that ended later does not matter (owner rule: what was given while holding stands). `put()` uses the repository's clock as well, so a backdated `grantedAt` cannot mint.

**Consumer changes:**
- new grants need `assigneeKind`, and `ApplyTemplateInput` requires it;
- hosts register a holding resolver wherever delegated grants come from memberships, roles, posts or groups (otherwise those fail closed);
- the decision gains `delegations`;
- `InMemoryPolicyRepository.put` returns a promise (await it).

**Tests.** `src/evaluator/holderCheck.test.ts` (37):
- for each kind: in force, ended before `grantedAt`, ended after (still valid), started after, revoked before, missing;
- person without a resolver;
- wrong-kind records, and another person's records;
- no resolver, and a resolver error;
- memoization;
- self-assigned with a non-delegable parent (refused) and a delegable one (allowed, flagged);
- grants without a kind;
- `put()`: kind missing, holder not in force by the clock, no resolver, and the Linked repository.

**Later (backlog 002):**
- package-stored holdings, if ever (as `@_linked/org` Membership + `memberDuring` + PROV-O);
- VC-backed holdings, verified against the issuer and status list (Create Now §9);
- the requester side (deriving the actor's memberships from holdings);
- management by the next holder;
- a Logos mapping.
