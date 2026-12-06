---
"@linked.cm/access": minor
---

Delegation, revocation and write fixes. **Read before upgrading: delegation and write rules change.**

**Delegation (evaluation).**
- **A derived grant stands on its own.** Until now a derived grant stopped evaluating when its direct
  parent was revoked or expired. A manager losing a position stripped what they had granted to people
  whose own position had not changed, while revoking a grant two levels up left the grandchild in force.
  Now a parent that ends no longer voids what it gave **before** it ended.
- **An ended grant mints nothing.** A derived grant counts only if its `provenance.grantedAt` falls while
  its parent was in force: not before the parent's `from`, and before its `until` and its revocation.
- **The whole chain binds.** Every link up to the root is checked against the parent's record:
  - the parent is a `permit` (a prohibit is nobody's parent);
  - delegable, within the attenuation actions;
  - target containment, `until`;
  - every ancestor's **conditions** also apply to the request (a delegate can only narrow them).
- **Depth.** `derivedFrom.depth` must be exactly the parent's depth + 1 (root 0). A grant below may sit
  no deeper than the **smallest** `maxDepth` above it (a delegate cannot raise it), and never deeper than
  `MAX_DELEGATION_DEPTH` (256). A broken link anywhere voids everything below it.
- **Only a holder may derive.** A derived grant counts only if `provenance.grantedBy` held the parent at
  `grantedAt`. **`assigneeKind` is new and required on new grants** (`put()` refuses one without it with
  `GrantWriteError('assignee-kind-missing')`; `ApplyTemplateInput` requires it). It is `person` (the WebID
  itself), `membership`, `role`, `post` or `group` (held through the app's records). Grants without a kind
  count if `grantedBy` is the assignee, or through any holding record.
- **Holding resolver.** Memberships and posts come from the app. Register a `HoldingResolver` (`Holding`
  records: holder, membership or post, organization, role, interval, issuer, `selfAssigned`, revocation):
  - on the evaluator (`new AccessEvaluator(repo, resolvers, clock, { holdings })`);
  - on the repositories (`{ holdings }`);
  - on the views.

  The package checks the records' dates and revocation and trusts them as the app's word. **Without a
  resolver, delegation from membership-, role-, post- or group-held grants fails closed.** The decision
  gains `delegations` (`holds`, `reason`, `selfAssigned`) and lists unresolved holder checks in
  `unresolvedConditions` as `holdings`.
- **`includeDelegated` voids the whole chain.** `revokeGrantAsEvent(repo, id, { revokedBy, revokedAt, includeDelegated: true })`
  (also on the management API's `revokeGrant` input) voids every grant derived from it at any depth. Use
  it for compromise or misuse. A plain revocation can be widened to it later; the original who/when are kept.
- One evaluation (and one explainability view call) reads each grant at most once.

**Writes (both repositories).**
- `put()` throws `GrantWriteError` and writes nothing when any of these holds:
  - the grant is revoked: a revocation is final (`code: 'revoked'`);
  - its `derivedFrom` would change (`'derivation-changed'`);
  - it is a new derived grant whose parent is not in force by the **repository's clock**, or whose chain
    does not hold (`'delegation-invalid'`).

  Pass `{ clock }` to the repository constructors to set that clock.
- **New required method `revokeAsEvent(grantId, revocation)`** on `WritablePolicyRepository`.
  `revokeGrantAsEvent` calls it. It records the revocation in one conditional write, so a concurrent put
  cannot undo it. Third-party repositories must implement it.
- **`revoke(grantId)` (hard delete)** answers whether it deleted (`boolean`). It throws
  `DelegatedGrantsError` instead of deleting a grant that live derived grants (not revoked, not expired)
  depend on.
- `applyTemplate` after a revocation writes the next generation (`<id>:r2`, `<id>:r3`, …) instead of
  overwriting the revoked grant.
- `InMemoryPolicyRepository.fromSnapshot` restores grants as stored, without the write checks.
  `InMemoryPolicyRepository.put` returns a promise: await it.

**`LinkedPolicyRepository`.**
- `put()` no longer deletes and re-creates the grant. That stripped the `cnacl:derivedFromGrant` edge
  of every derived grant, and left a window with the grant missing or, under concurrency, doubled.
- On a store with transactions (`supports: ['transactions']`, e.g. `InMemoryDataset`), the read, the
  write and the version bump are one transaction.
- On a SPARQL store, a new grant is one `DELETE … INSERT … WHERE` upsert. An existing grant is one
  `DELETE … INSERT … WHERE` whose WHERE pins the payload that was read; the repository reads back and
  retries. **SPARQL test fixtures that only handle `INSERT DATA` / `DELETE … WHERE` need to support
  `DELETE … INSERT … WHERE` with a `FILTER`.**
- `revoke()` reads only the grant's ancestors and descendants, not the whole ledger.
- Edges already lost under 0.2.0 come back when each derived grant is put again.

**New exports:**
- `DelegationChecker`, `delegationVerdict`, `delegationHolds`, `holderCheck`, `MAX_DELEGATION_DEPTH`;
- `AssigneeKind`, `ASSIGNEE_KINDS`, `Holding`, `HoldingResolver`, `DelegationOutcome`, `DelegationFailure`;
- `GrantWriteError`, `grantWriteRefusal`, `revocationAfter`;
- `liveDelegatedGrantIds`, `isLiveDelegation`, `DelegatedGrantsError`;
- `AccessRevocation`, `PolicyRepositoryOptions`.

Stored data needs no migration: namespace, term and shape IRIs are unchanged, and grants written by
0.2.x read as before. Stored grants that break the new rules (for example a depth that is not the
parent's + 1) now evaluate as void.
