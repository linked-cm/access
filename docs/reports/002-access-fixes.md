---
summary: "@linked.cm/access 0.2.0 → 0.3.0: delegated grants stand on their own but an ended grant mints nothing, the whole chain binds (effect, bounds, conditions, exact depth, smallest maxDepth), includeDelegated voids the chain, a revocation is final, and LinkedPolicyRepository writes are one conditional update that keeps links."
packages: ["@linked.cm/access"]
---

# 002 · Delegation, revocation and write fixes

## PR

### Summary

Fixes three bugs that an independent review of the core 3 change found, then the findings of an
independent security review of the first fix. Release: **minor (0.3.0)**. The authorization rules
for delegated grants change, the write rules tighten, and `WritablePolicyRepository` gains a
required method.

**Delegation (owner's rule).** A derived grant stands on its own: when its parent ends (revoked,
expired, the holder left the position), the grants it gave **before** that keep working. An ended
grant never mints new ones. The parent's record still binds every grant below it, along the whole
chain:
- effect: only a `permit` can be a parent;
- attenuation actions, target containment and `until`;
- conditions: every ancestor's conditions apply to the child's request;
- depth: exactly the parent's + 1, and no deeper than the smallest `maxDepth` above.

A revocation with `includeDelegated: true` voids everything below it, for compromise or misuse.

**A revocation is final.** `put()` refuses to overwrite a revoked grant or change `derivedFrom`, and
refuses a new derived grant whose parent is not in force by the repository's clock. A revocation is
recorded in one conditional write that a concurrent put cannot undo. A hard delete refuses to orphan
live derived grants.

**Writes keep links and are atomic.** `LinkedPolicyRepository.put()` used to delete the grant and
create it again. That stripped the `derivedFromGrant` edge of every grant derived from it, and left a
window with the grant missing or, under concurrency, doubled. Every write is now one update that only
lands if the grant is still what was read: a transaction where the store has them, otherwise one
`DELETE … INSERT … WHERE` pinned to the payload that was read.

Namespace, term IRIs, shape IRIs and package identity are unchanged. No stored data is migrated.

### Changes

- **`src/evaluator/evaluator.ts`**:
  - `delegationVerdict` (pure) and `DelegationChecker` (per call: each grant read once, each link's
    verdict memoized) replace the one-level parent check.
  - A link holds only if:
    - the parent is a delegable `permit`, not revoked with `includeDelegated`;
    - the child's actions, target and `until` sit inside the parent's;
    - the child is not in force before the parent's `from`;
    - the child's `provenance.grantedAt` is not before the parent's `from` and is before its `until`
      and its `revokedAt`;
    - `depth` is the parent's + 1;
    - `depth` is ≤ the smallest `maxDepth` above, and ≤ `MAX_DELEGATION_DEPTH` (256).
  - The depth is checked before walking further up, so every walk ends and a cycle never holds.
  - `evaluate()` also checks every ancestor's conditions against the request. An unresolved one is
    recorded under the child's id.
- **`src/evaluator/policyRepository.ts`**:
  - `GrantWriteError` (`revoked`, `derivation-changed`, `delegation-invalid`, `conflict`) and
    `grantWriteRefusal`, the shared write rules.
  - `revocationAfter`, `isLiveDelegation`; `liveDelegatedGrantIds` takes `now` (expired grants are not
    live).
  - `PolicyRepositoryOptions { clock }`.
  - `WritablePolicyRepository` gains `revokeAsEvent(grantId, revocation)`, and `revoke()` answers a
    boolean.
  - `InMemoryPolicyRepository` applies the write rules in `put()`. `fromSnapshot` restores without them.
- **`src/repository/linkedPolicyRepository.ts`**:
  - `writeGrant()` reads, decides and writes only if unchanged, retrying a lost write up to 8 times,
    then `GrantWriteError('conflict')`.
  - Transactional store: the read, write and version bump are one transaction.
  - SPARQL store: an existing grant is one `update().where(id = … && payload = <read>)`, then a
    read-back. A new grant is one upsert.
  - `revokeAsEvent()` writes only the payload.
  - `revoke()` reads only ancestors and descendants (through `derivedFromGrant`), and on a
    transactional store checks and deletes in one transaction.
- **`src/templates/grantTemplates.ts`**: `revokeGrantAsEvent` calls `repository.revokeAsEvent`.
  Re-applying a template after a revocation writes the next generation id (`<id>:r2`, …).
- **`src/queries/effectiveAccess.ts`**: the views use one `DelegationChecker` per call.
- **`src/contracts/access.ts`**: `AccessRevocation` (`includeDelegated?`, validated as a boolean), and
  doc comments for `derivedFrom` and `revocation`.
- **`src/management.ts`, `src/shapes/*`**: the `revokeGrant` input takes `includeDelegated?`.
- **Tests:**
  - `src/evaluator/delegationChain.test.ts` (34);
  - `src/repository/linkedPolicyRepository.put.test.ts` (17, including a SPARQL store that returns
    rows);
  - `src/repository/fuseki.integration.test.ts` (4, skipped unless `ACCESS_TEST_FUSEKI_URL` is set);
  - new cases in `src/contracts/access.test.ts` and `src/templates/grantTemplates.test.ts`;
  - `src/evaluator/evaluator.test.ts` seeds its stored grants with `fromSnapshot`.
- `package.json`: a `typecheck` script. Changeset (`minor`) with consumer notes, plan 001, backlog 002.

**Consumer-visible changes.**
- Derived grants whose parent ended keep working if they were granted before it ended. Grants granted
  after the end, below a prohibit, with an inconsistent depth, or deeper than an ancestor's `maxDepth`
  are now void, as are grants that fail an ancestor's condition.
- `put()` can throw `GrantWriteError`.
- `revoke()` returns a boolean and can throw `DelegatedGrantsError`.
- Third-party `WritablePolicyRepository` implementations must add `revokeAsEvent`.
- SPARQL fixtures must handle `DELETE … INSERT … WHERE` with a `FILTER`.
- Template grants re-issued after a revocation get `:rN` ids.

### Verification

Each fix was test-first. New tests were written against the code before the fix, with only type stubs
added so they compile; 21 of 113 failed. Excerpts:

```
an ended grant mints nothing › a grant derived after its parent was revoked …   -  "late": false, +  "late": true,
a parent's conditions … › an unresolvable condition on the parent denies …      Expected: false  Received: true
a parent's conditions … › only a permit can be a parent …                       -  "b": false, +  "b": true,
depth › the smallest maxDepth above a grant binds it …                         -  "c": false, +  "c": true, (d too)
depth › a chain deeper than 256 links is void                                   -  "l257": false, +  "l257": true,
cost › one evaluation over a 200-link chain reads each grant at most once      Expected: <= 200  Received: 19900
cost › one subjectsForTarget call over a 200-link chain …                       Expected: <= 200  Received: 19900
a revocation is final › put() over a revoked grant is refused …                 Expected: "revoked"  Received: undefined
a revocation is final › a put that races a revocation never undoes it           Expected: "revoked"  Received: undefined
… writes on a SPARQL store › an existing grant is replaced by one update, conditional …   Expected pattern: /FILTER\(/
grant templates › re-applying after a revocation creates a new grant …          (same id reused)
hard delete … › expired grants below are not live (in memory, linked)
… revoke (hard delete) › answers whether it deleted / a grant derived while the delete runs is not orphaned
```

The first fix's tests (put keeps links, plain vs cascading revocation, hard-delete refusal) still pass.

**Real store.** A throwaway Fuseki 6.2.0 (its own container and port, in-memory dataset), with
`ACCESS_TEST_FUSEKI_URL=http://127.0.0.1:3391/scratch`:

```
✓ ten concurrent puts leave one payload, one registry version and the derived grant's edge
✓ a revocation racing puts is never undone
✓ a plain revocation of B keeps C and D; includeDelegated voids them; A is unaffected
✓ a hard delete of B is refused while C and D are live
Tests: 4 passed, 4 total        (run 5 times, all passed; skipped without the variable)
```

**Landing gate** (timed, in the branch):

```
$ npm run typecheck        [exit 0, 3.1s]
$ npm test                 Test Suites: 1 skipped, 10 passed, 10 of 11 total
                           Tests:       4 skipped, 111 passed, 115 total     [exit 0, 6.1s]
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 3.3s]
$ npm pack --dry-run       total files: 78, package size: 64.9 kB             [exit 0, 0.5s]
```

### Deviations and open items

- **Not done: "grantedBy must be the parent's holder".** The package cannot tell a WebID from a
  membership IRI, and it has no membership→person resolution. The evaluator sees only the requester's
  memberships. The options are in the backlog, for an owner decision. Until then, who wrote a derived
  grant is up to the host's `put()` caller. Timing, effect, bounds, conditions and depth are enforced.
- **SPARQL paths that stay two requests:** put plus the version bump, and the hard-delete check plus
  the delete. The DSL writes one shape per request and cannot test liveness (it lives in the payload)
  in a delete. Both are one transaction on a transactional store. Backlog, with options.
- **A brand-new grant id on SPARQL** is written without a condition (there is no "insert if absent"
  write). Backlog.
- **No in-process SPARQL engine in the unit suite.** The SPARQL write path is covered by a store that
  returns rows and records updates, and by the Fuseki integration test.
- **Release is minor**, for the reasons above.

### Follow-ups

In `docs/backlog/002-access-fixes-follow-ups.md`:
- holder check (open);
- management by position;
- the two-request SPARQL paths;
- unconditional new-id writes;
- edges stripped under 0.2.0;
- unattributed widening;
- views and validity windows.

## Details

- **Why the old put stripped links.** Core 3 compiles a typed delete by id to
  `DELETE { <g> ?p ?o . ?s ?p2 <g> . … } WHERE { … }`, which deletes every link to the grant as well.
- **The conditional update.** `AccessGrantEntity.update(values).where(item => item.equals({id}).and(item.payload.equals(raw)))`
  compiles to one `DELETE { ?a0 … } INSERT { ?a0 … } WHERE { ?a0 a cnacl:AccessGrant ; cnacl:payload ?a0_payload . FILTER(?a0 = <g> && ?a0_payload = "…") OPTIONAL { … } }`.
  When the payload changed in between, it matches nothing; the read-back sees someone else's payload
  and retries with the fresh state. A revocation that landed meanwhile then makes the put fail with
  `revoked`.
- **Transactions.** `InMemoryDataset` declares `'transactions'`. Queries run through
  `inTransaction(query, txId)`. A commit is refused when the store was written since the transaction
  began; the repository then retries from a fresh read. Without transactions (`SparqlDataset`) the
  conditional-update path is used.
- **Why evaluation needs both the timing check and the write check.** The evaluation check compares
  the child's stored `grantedAt` with the parent's end, so data written by any tool is judged.
  `put()` checks the parent against the repository's clock, so a caller cannot backdate `grantedAt`
  to mint from an ended parent.
- **Cost.** `DelegationChecker` is seeded with the candidate grants, reads each missing ancestor once,
  and memoizes each grant's chain state (depth, smallest `maxDepth` above, inherited conditions).
  200 chained grants held by one actor: 0 extra reads, against 19,900 before.
- **`fromSnapshot`** restores without write checks: a snapshot holds grants that were valid when
  written, including grants whose parents have ended since.
