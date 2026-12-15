# @linked.cm/access

## 0.5.1

### Patch Changes

- [#14](https://github.com/linked-cm/access/pull/14) [`88b81d7`](https://github.com/linked-cm/access/commit/88b81d750c6e1a62be0e637a7e22110aa3310c7f) Thanks [@carlenmy](https://github.com/carlenmy)! - Replace the unsafe single-holder `membershipHolder` cache in `DelegationChecker` with an optional reverse `HoldingResolver.forAssignee` lookup, fixing cross-grant and timestamp-transfer `self-derived` bypasses while keeping holding lookups linear (`O(L + M)`) across long chains and many memberships, groups, or unheld IDs. Without `forAssignee`, forward-only resolvers run `O(L²)` on deep membership chains and `O(M × L)` on presented memberships, so hosts should wire `forAssignee` to retain linear cost. Fail closed on non-array holding resolver returns and guard legacy (`assigneeKind: undefined`) `self-derived` chains.

## 0.5.0

### Minor Changes

- [#12](https://github.com/linked-cm/access/pull/12) [`58397eb`](https://github.com/linked-cm/access/commit/58397eb1f8959a02301197aee8a81af4eedb2436) Thanks [@carlenmy](https://github.com/carlenmy)! - Security review fixes and optional boundary overlap oracle:
  
  - **Upstream self-derivation:** Prevent unrelated memberships from triggering false upstream blocks when no `HoldingResolver` is configured, while closing the legacy `assigneeKind: undefined` membership self-derived bypass and checking `membershipHeldBy` at both `at` and `grantedAt`.
  - **Optional `ContainmentOracle.mayOverlap`:** Keep boundary-limited `prohibit` grants strict fail-closed by default on non-instance requests, while allowing hosts to provide `mayOverlap(boundaryIri, target, via?)` returning `false` for proven-disjoint targets.
  - **Role condition & cache key:** Fail closed on unrecognized role names (fixing `-1 >= -1` rank comparison) and include non-empty canonicalized memberships in `decisionCacheKey`.

## 0.4.0

### Minor Changes

- [#10](https://github.com/linked-cm/access/pull/10) [`abc0dca`](https://github.com/linked-cm/access/commit/abc0dca34599ef83fcf1386af0dd94c3999e1070) Thanks [@carlenmy](https://github.com/carlenmy)! - Close the holes from the 2026-12-12 reviews. Stricter: see "Upgrading to 0.4.0" in the README.
  
  - A plain revocation removes the holder's access, whatever they derived. A derived grant counts for nobody who already held a link above it, at any depth: a self-copy, a round trip (B→C→B) and a copy to a membership an upstream person holds are void. `put()` refuses them, and nobody derives from what came back to them. The actor is resolved through its WebID, its presented memberships and the holding records, never by comparing names. What a holder gave to others still stands (B→C→E survives).
  - A boundary-limited `prohibit` denies class-, project- and workspace-wide requests (unresolved there). Resolvers receive the grant's effect as an optional third argument; calling the boundary resolver directly on a wide target without it now throws (unresolved).
  - A `role` condition counts only a membership whose `scope` contains the requested target. A membership without a scope no longer counts.
  - The management views apply validity windows and the same chain rule as decisions (`subjectsForTarget` and `effectiveAccessForActor` agree), and a workspace's history no longer matches a workspace whose IRI merely starts the same.

## 0.3.0

### Minor Changes

- [#8](https://github.com/linked-cm/access/pull/8) [`0fd1f6e`](https://github.com/linked-cm/access/commit/0fd1f6ea3f3b798bcc098c947d03a88c0f92531e) Thanks [@carlenmy](https://github.com/carlenmy)! - Delegation, revocation and write fixes. **Read before upgrading: delegation and write rules change.**
  
  **0.3.0 assumes a clean store: reseed.** Grants written by 0.2.x are not migrated and are not promised to
  read or evaluate. There is no tolerance for stored grants that break the contract: reading one throws
  `AccessContractError`, and one such record makes `allGrants()`, the views and `applyTemplate` throw. What a
  host must do is listed under "Upgrading" at the end.
  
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
    decision lists it in `delegations` with `reason: 'derived-prohibit'`. Root prohibits are unchanged.
  - **A prohibit that cannot be checked denies.** A root `prohibit` whose resolver condition cannot be
    evaluated (no resolver registered, or it throws) used to stop denying. It now denies, and the decision
    lists it in `unresolvedConditions` (it is not in `matchedGrantIds`). A `permit` with an unresolved
    condition still grants nothing. **A resolver must answer strictly `true` or `false`**: any other answer
    (`undefined`, `null`, `0`, `"no"`, `{}`, `1`) is unresolved, where it used to count as a no or a yes. A
    grant with a condition that is known to fail is out, in whatever order its conditions stand, and is then
    not listed as unresolved: every prohibit in `unresolvedConditions` denied the request.
  - **`maxDepth` is an integer >= 1.** `assertAccessGrant` (so every write and every read) refuses a
    delegable grant whose `attenuation.maxDepth` is a string, `NaN`, `Infinity`, a fraction or below 1; such
    a value used to lift the depth cap for everything below. The evaluator also treats one as a broken chain.
  - **Stricter grant shape.** `assertAccessGrant` also requires `conditions` to be an array (use `[]`; a
    grant without it used to be accepted and then crash evaluation), `delegation.delegable` to be a boolean,
    `id` and `assignee` to be non-empty strings, and `derivedFrom` (when present) to carry a `grantId` and an
    integer `depth` >= 1. **Every date on a grant must be an ISO instant with `Z` or an offset**
    (`grantedAt`, `revisedAt`, validity bounds, `revokedAt`): a date without a zone is refused by the
    contract on write and on read (`AccessContractError`), so no decision depends on a host's time zone.
    Validity bounds are compared as instants, not strings: `from 10:00+05:00, until 09:00Z` is a valid
    window, and one that is empty in time is refused. A malformed grant is refused, on write and on read.
  - **What is checked is what is stored.** Both repositories check and store the grant's plain-JSON copy
    (new export `storedForm`), never the caller's object: a `toJSON` cannot show one grant to the checks and
    store another, a `Date` is stored as its ISO string, and a value that does not serialize is refused.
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
      on the contract; the host sets them from the authenticated actor), or drops them, or `revisedAt` is
      earlier than the stored one or than `grantedAt` (`'revision-unattributed'`). A grant can be revised in
      the instant it was created. Template re-application sets them;
    - **a new grant's `grantedAt`, a revision's `revisedAt` or a new revocation's `revokedAt` is more than 5
      minutes (`CLOCK_SKEW_MS`) from the repository's clock**: later is `'revision-in-future'`, earlier is
      `'backdated'`. The caller's value is stored as given, never rewritten; it only has to be near the
      clock. Backdating used to let a grant claim it was given while an older holding was in force.
      `applyTemplate` passes its `now` as `grantedAt`, so a stale `now` is refused. **Historical grants
      cannot be imported through `put()`**: seed with records dated now, or under an injected clock (README,
      "Seeding and tests");
    - it is derived and not a `permit` (`'derived-prohibit'`);
    - it is new and its id is named as a parent by other grants (`'id-in-use'`);
    - it is a new derived grant whose parent is not in force by the **repository's clock**, or whose chain
      does not hold (`'delegation-invalid'`).
  
    Pass `{ clock }` to the repository constructors to set that clock. It must return an ISO instant string
    with `Z` or an offset; anything else (a `Date`, a number, a string without a zone) makes every write throw
    **`PolicyClockError`**, a configuration error and not a refusal of the grant. The evaluator's clock and
    the views go through the same check, so an evaluation never compares against a time that is not one.
  - **New required method `revokeAsEvent(grantId, revocation)`** on `WritablePolicyRepository`.
    `revokeGrantAsEvent` calls it. It records the revocation in one conditional write, so a concurrent put
    cannot undo it. Third-party repositories must implement it. On a grant that is not revoked yet it refuses
    (`GrantWriteError`, nothing recorded, the same in both repositories) a `revokedAt` that is not an ISO
    instant with `Z` or an offset (`'invalid-instant'`, the only place that code is used: a grant with such a
    date is an `AccessContractError`) or not within 5 minutes of the repository's clock
    (`'backdated'`, `'revision-in-future'`): a backdated `revokedAt` used to void grants derived before the
    revocation was really made. On a grant that is already revoked the stored who and when stay, whenever
    the call is made: the same revocation again is a no-op, `includeDelegated` widens it, and it never
    narrows back. Exported as `assertRevocation` and `revocationRefusal` for third-party repositories.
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
  - `GrantWriteError`, `grantWriteRefusal`, `revocationAfter`, `revocationRefusal`, `assertRevocation`;
  - `CLOCK_SKEW_MS`, `PolicyClockError`, `clockInstant`, `storedForm`;
  - `descendantGrantIds`, `instantTime`, `DelegatedGrantsError`;
  - `AccessRevocation`, `PolicyRepositoryOptions`.
  
  **Policy version on SPARQL stores.** There, the grant write and the policy-version bump are two requests,
  so two concurrent writers can both write version N+1. A host that caches decisions by `policyVersion`
  should not rely on the version alone after a revocation on a SPARQL store, and should invalidate its cache
  on revoke. This was already true before this release; it is not a regression. On a transactional store
  the write and the bump are one transaction.
  
  **Upgrading.** Namespace, term and shape IRIs are unchanged, but 0.3.0 does not promise to read
  0.2.x data: **start from a clean store and reseed.** A host must:
  - write derived grants as `permit` only; prohibits are root grants;
  - give every delegable grant an integer `maxDepth` >= 1 and a boolean `delegable`;
  - give every grant a `conditions` array (`[]` when there are none), a string `id` and `assignee`, and an
    `assigneeKind`;
  - answer holding records whose `selfAssigned` is a boolean;
  - write every date as an ISO instant with `Z` or an offset (0.2.x accepted dates without a zone; they are
    refused on write and on read now);
  - return strictly `true` or `false` from condition resolvers, and an ISO instant string from every clock;
  - date grants, revisions and revocations at the repository's clock (within 5 minutes), and set
    `grantedBy`, `revisedBy` and `revokedBy` from the authenticated actor;
  - `await` every `put()`;
  - seed with records dated now, or under an injected `{ clock }` (README, "Seeding and tests").

## 0.2.0

### Minor Changes

- [#6](https://github.com/linked-cm/access/pull/6) [`2bdba10`](https://github.com/linked-cm/access/commit/2bdba102335555216a5f29586dda87a866581990) Thanks [@carlenmy](https://github.com/carlenmy)! - Runs on `@_linked/core` 3 and `@_linked/server-utils` 2.
  
  - The `cnacl` ontology registers through `src/ontologies/index.ts` (`registerOntologies`), declared in package.json `"linkedOntologies"`; its Turtle data (`data/cnacl.ttl`) states the suggested prefix `cnacl` and the namespace `https://data.create.now/access#`. The namespace, every term IRI and the `@_linked/access` package identity (so every shape IRI) are unchanged; stored grants read the same.
  - **The root entry now imports the ontology index**, so `@linked.cm/access` loads `@_linked/core` and registers the package's ontology. It still registers no shapes and does not load server-utils; the storage layer stays behind `@linked.cm/access/storage`.
  - **The `cnacl` prefix is no longer registered on load** (core 3: packages register no prefixes; the ontology only suggests `cnacl` through its vann data). Code that expands `'cnacl:X'` strings needs `cnacl` in its app's prefix map (`linked prefixes` adds it to `linked.app.json`) or must use full IRIs; otherwise core 3 throws `UnknownPrefixError`.
  - The shapes module (`shapes/AccessGrantEntity`) imports the ontology index too, so the storage entry and deep imports such as `repository/linkedPolicyRepository` register `cnacl` as they did before.
  - `@linked.cm/access/ontologies/cnacl`: terms are `{id}` objects; `loadData`, `ns` and `_self` are removed (use the terms, the `cnacl` object, or `createNameSpace('https://data.create.now/access#')` from `@_linked/core/utils/NameSpace`). `data/cnacl.json` is replaced by `data/cnacl.ttl`.

## 0.1.2

### Patch Changes

- [`83ad6a7`](https://github.com/linked-cm/access/commit/83ad6a7679b277ede8751c393531137fc7716c03) Thanks [@carlenmy](https://github.com/carlenmy)! - Licensed under MIT (copyright Semantu); the LICENSE file now ships in the package.
