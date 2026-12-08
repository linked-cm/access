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

  A record counts only if its `kind` is the parent's `assigneeKind` and its `held` is the parent's
  assignee. Its dates must be ISO instants with `Z` or an offset; anything else, or no interval, does not
  hold. The package checks the records' dates and revocation and trusts them as the app's word.
  **Without a resolver, delegation from membership-, role-, post- or group-held grants fails closed.**
  The decision gains `delegations` (`holds`, `reason`, `selfAssigned`, and `legacy` for parents without a
  kind) and lists unresolved holder checks in `unresolvedConditions` as `holdings`. **Decision records are
  server-side:** do not return them to clients unfiltered.
- **Derived grants are permit-only.** A delegate can pass access on, never block someone. `put()` refuses
  a grant with `derivedFrom` whose effect is not `permit`, new or revised (`'derived-prohibit'`). A derived
  `prohibit` already in a store is ignored at evaluation: it denies nothing and permits nothing, and the
  decision lists it in `delegations` with `reason: 'derived-prohibit'`. **If you stored derived prohibits,
  they stop denying on upgrade: re-issue each as a root prohibit.** Root prohibits are unchanged.
- **`maxDepth` is an integer >= 1.** `assertAccessGrant` (so every write and every read) refuses a
  delegable grant whose `attenuation.maxDepth` is a string, `NaN`, `Infinity`, a fraction or below 1; such
  a value used to lift the depth cap for everything below. The evaluator also treats one as a broken chain.
- **Stricter grant shape.** `assertAccessGrant` also requires `conditions` to be an array (use `[]`; a
  grant without it used to be accepted and then crash evaluation), `delegation.delegable` to be a boolean
  and `assignee` to be a string. Nothing is normalised: a malformed grant is refused, on write and on read.
- **Holding records are taken strictly.** A record whose `selfAssigned` is not a boolean is malformed and
  does not count (it used to count as not self-assigned). **Resolvers must set `selfAssigned` on every record.**
- **Hosts must set `provenance.grantedBy` from the authenticated actor**, never from client input: the
  package cannot tell a WebID from another IRI.
- **`includeDelegated` voids the whole chain.** `revokeGrantAsEvent(repo, id, { revokedBy, revokedAt, includeDelegated: true })`
  (also on the management API's `revokeGrant` input) voids every grant derived from it at any depth. Use
  it for compromise or misuse. A plain revocation can be widened to it later; the original who/when are kept.
- One evaluation (and one explainability view call) reads each grant at most once.

**Writes (both repositories).**
- `put()` throws `GrantWriteError` and writes nothing when any of these holds:
  - the grant is revoked: a revocation is final (`code: 'revoked'`);
  - its `derivedFrom` would change (`'derivation-changed'`), or its `assignee`, `assigneeKind`,
    `provenance.grantedBy` or `provenance.grantedAt` would (`'immutable-changed'`; a kind may be added to
    a grant that had none). A different holder means a new grant. Template re-application keeps the
    original `grantedBy`/`grantedAt`;
  - it is derived and the change would widen it (`'widening-refused'`): an action added, a broader target,
    an earlier `from`, a later or removed `until`, a condition removed, delegation turned on, a higher
    `maxDepth` or more attenuation actions. A derived grant only narrows after it is created, whether or
    not its ancestors have ended; root grants are the app's to change;
  - it changes an existing grant without **`provenance.revisedBy` and `provenance.revisedAt`** (new, optional
    on the contract; the host sets them from the authenticated actor), or `revisedAt` is not **strictly
    later** than the stored one, or than `grantedAt` on the first revision (`'revision-unattributed'`). A
    stamp is used once: it cannot be sent again for another change, and it cannot be dropped. Template
    re-application sets them, so apply a template again with a later `now`;
  - **a new grant's `grantedAt`, a revision's `revisedAt` or a revocation's `revokedAt` is more than 5
    minutes (`CLOCK_SKEW_MS`) from the repository's clock**: later is `'revision-in-future'`, earlier is
    `'backdated'`. The caller's value is stored as given, never rewritten; it only has to be near the
    clock. Backdating used to let a grant claim it was given while an older holding was in force.
    `applyTemplate` passes its `now` as `grantedAt`, so a stale `now` is refused. **Importing historical
    grants through `put()` no longer works**: restore them with `InMemoryPolicyRepository.fromSnapshot`, or
    write them to the store directly;
  - it is derived and not a `permit` (`'derived-prohibit'`);
  - it is new and its id is named as a parent by other grants (`'id-in-use'`);
  - a date **this write sets or changes** is not an ISO instant with `Z` or an offset
    (`'invalid-instant'`). A date that is already stored and unchanged is compared, not validated again;
  - it is a new derived grant whose parent is not in force by the **repository's clock**, or whose chain
    does not hold (`'delegation-invalid'`).

  Pass `{ clock }` to the repository constructors to set that clock.
- **New required method `revokeAsEvent(grantId, revocation)`** on `WritablePolicyRepository`.
  `revokeGrantAsEvent` calls it. It records the revocation in one conditional write, so a concurrent put
  cannot undo it. Third-party repositories must implement it. It refuses (`GrantWriteError`, nothing
  recorded, the same in both repositories) a `revokedAt` that is not an ISO instant with `Z` or an offset
  (`'invalid-instant'`) or that is not within 5 minutes of the repository's clock (`'backdated'`,
  `'revision-in-future'`): a backdated `revokedAt` used to void grants derived before the revocation was
  really made. Exported as `revocationRefusal` for third-party repositories.
- **`revoke(grantId)` (hard delete)** answers whether it deleted (`boolean`). It deletes only a grant that
  is neither revoked (`GrantWriteError('revoked')`) nor anybody's parent (`DelegatedGrantsError`, listing
  every descendant, live or void), so deleting and re-creating a parent cannot revive a chain.
- `applyTemplate` after a revocation writes the next generation (`<id>:r2`, `<id>:r3`, …) instead of
  overwriting the revoked grant.
- `InMemoryPolicyRepository.fromSnapshot` restores grants as stored, without the write checks.
  `InMemoryPolicyRepository.put` returns a promise: await it.
- **`InMemoryPolicyRepository` shares no object with its callers.** A grant is copied when it is put, and
  every read (`grantById`, `allGrants`, `grantsForActor`, the answer of `revokeAsEvent`) is a copy. Code
  that changed a returned grant in place to change the store must `put()` it instead. A put that waits
  for the holding resolver now decides on what is stored when it writes, so it never overwrites a put or
  a revocation that landed meanwhile.
- `cacheExpiry` compares instants as times (it compared strings, which is wrong across offsets), and
  answers `now` (expire at once) when a date cannot be read.

**`LinkedPolicyRepository`.**
- `put()` no longer deletes and re-creates the grant. That stripped the `cnacl:derivedFromGrant` edge
  of every derived grant, and left a window with the grant missing or, under concurrency, doubled.
- On a store with transactions (`supports: ['transactions']`, e.g. `InMemoryDataset`), the read, the
  write and the version bump are one transaction.
- On a SPARQL store, a new grant is one `DELETE … INSERT … WHERE` upsert. An existing grant is one
  `DELETE … INSERT … WHERE` whose WHERE pins the payload that was read; the repository reads back and
  retries. **SPARQL test fixtures that only handle `INSERT DATA` / `DELETE … WHERE` need to support
  `DELETE … INSERT … WHERE` with a `FILTER`.**
- `revoke()` reads only the grant's descendants, not the whole ledger.
- Both repositories expose `now()` (their clock); the explainability views use it.
- Edges already lost under 0.2.0 come back when each derived grant is put again.

**New exports:**
- `DelegationChecker`, `delegationVerdict`, `delegationHolds`, `holderCheck`, `MAX_DELEGATION_DEPTH`;
- `AssigneeKind`, `ASSIGNEE_KINDS`, `Holding`, `HoldingResolver`, `DelegationOutcome`, `DelegationFailure`;
- `GrantWriteError`, `grantWriteRefusal`, `revocationAfter`, `revocationRefusal`, `CLOCK_SKEW_MS`;
- `descendantGrantIds`, `instantTime`, `DelegatedGrantsError`;
- `AccessRevocation`, `PolicyRepositoryOptions`.

**Policy version on SPARQL stores.** There, the grant write and the policy-version bump are two requests,
so two concurrent writers can both write version N+1. A host that caches decisions by `policyVersion`
should not rely on the version alone after a revocation on a SPARQL store, and should invalidate its cache
on revoke. This was already true before this release; it is not a regression. On a transactional store
the write and the bump are one transaction.

**Upgrading stored data.** Namespace, term and shape IRIs are unchanged, and well-formed grants written
by 0.2.x read as before. Stored grants that break the new rules (for example a depth that is not the
parent's + 1) now evaluate as void. Check for these before upgrading:
- **Dates without a zone.** 0.2.x accepted `grantedAt` and validity dates such as `2026-08-01T00:00:00`.
  They still read and evaluate, and such a grant can still be revised (narrowed, given an `assigneeKind`,
  re-applied from a template) as long as the write leaves those dates as they are. A date the write sets
  or changes must carry `Z` or an offset; `grantedAt` itself can never change, so it keeps its old spelling.
- **Malformed grants no longer read.** A grant without `conditions`, with a non-integer `maxDepth`, a
  non-boolean `delegable` or a non-string `assignee` is refused by `deserializeGrant`, so
  `LinkedPolicyRepository` fails to read it (fail closed) and `fromSnapshot` refuses the snapshot. Repair
  such payloads in the store before upgrading.
- **Derived prohibits** stop denying (see above).
