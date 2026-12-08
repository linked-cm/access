---
summary: "@linked.cm/access 0.2.0 → 0.3.0: delegated grants stand on their own but an ended grant mints nothing and only the parent's holder (by assigneeKind, via the app's holding resolver) may derive, the whole chain binds (effect, bounds, conditions, exact depth, smallest maxDepth), includeDelegated voids the chain, a revocation is final, and LinkedPolicyRepository writes are one conditional update that keeps links."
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

- **The holder check is done (see the addendum below).** The first pass of this PR could not check it,
  and it went to the owner.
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
- holdings stored by the package, holdings backed by credentials, a `delegate` action, the requester
  side, a mapping for a future cryptographic store;
- management by position;
- the two-request SPARQL paths;
- unconditional new-id writes;
- edges stripped under 0.2.0;
- unattributed widening;
- views and validity windows.

### Addendum: the holder check

A derived grant now counts only if `provenance.grantedBy` **held its parent** at `grantedAt`. `put()`
also requires it by the repository's clock. This follows the owner's decisions on plan 003
(`docs/plans/003-role-holding.md`).

- **`assigneeKind`** (`person` | `membership` | `role` | `post` | `group`) is new on `AccessGrant`.
  `put()` refuses a new grant without it, and `ApplyTemplateInput` requires it.
  - `person`: the delegator must be the assignee, and no resolver is needed.
  - `membership`, `role`, `post`, `group`: the delegator must hold the membership, a membership in the
    role, the post, or a membership in the group, as the app's records show.
  - Grants written before the field existed count if `grantedBy` is the assignee, or through any matching
    record.
- **Holdings come from the app.** A host registers a `HoldingResolver` on the evaluator (4th constructor
  argument, `{ holdings }`), on the repositories (`{ holdings }`) and on the views. It returns `Holding`
  records: holder, membership or post, organization, role, interval, issuer, `selfAssigned`, revocation.
  - Records are trusted as the app's word; their issuer is not verified. Who may assign a role, post or
    membership is the app's concern (`grants.manage` on that instance).
  - The package checks each record's window and revocation against the child's `grantedAt`.
  - Answers are memoized per evaluation.
  - No vocabulary term, stored record or `@_linked/org` dependency is added.
- **Fail closed, and say why.** `AccessDecision.delegations` lists each derived grant that matched, with
  `holds`, `reason` (`chain` | `not-holder` | `no-holding-resolver` | `holding-resolver-failed`) and
  `selfAssigned`. A missing or failing resolver also appears in `unresolvedConditions` as `holdings`.
- **Self-assigned holdings count, and are flagged.** The delegation right is the parent's `delegable` with
  attenuation, which a holding cannot replace. The contract has no `delegate` action (some access
  models list one), so the package checks none. Adding one is a vocabulary decision, so it is in the backlog, not
  added here.
- **Roles and posts are targeted** with the `instance` selector: the app's `projectId`, and the
  per-organization role or post IRI. Never target a shared cross-organization role node. This is documented
  in the contract and the README.
- **Docs.** The contract's comments and a new README "Delegation" section state the rule:
  - derived grants stand on their own;
  - `includeDelegated` cascades;
  - an ended parent mints nothing;
  - the holder is checked by kind through the resolver;
  - the validity bound is checked at creation and does not void a grant later.

**Tests.**
- `src/evaluator/holderCheck.test.ts`, 37 tests:
  - for each of membership, role, post and group: a holding in force / ended before `grantedAt` / ended
    after it (still valid) / started after it / revoked before it / missing;
  - person without a resolver;
  - wrong-kind records, and another person's records;
  - no resolver, and a resolver error;
  - one resolver call per evaluation;
  - self-assigned with a non-delegable parent (refused) and with a delegable one (allowed, flagged);
  - grants without a kind;
  - `put()`: kind missing, holder not in force by the clock, no resolver, and the Linked repository.
- Before the fix, 36 of 36 failed. After it, 37 pass.
- Fixtures in the existing suites gained `assigneeKind`, and two fixtures were corrected so the delegator
  is the parent's holder. The "B left the position" test now uses a membership-held parent with a
  holding that ended after C was given, and shows C fails closed without the resolver.

**Gate:**

```
$ npm run typecheck        [exit 0, 1.3s]
$ npm test                 Tests: 4 skipped, 148 passed, 152 total   [exit 0, 2.9s]
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 2.8s]
$ npm pack --dry-run       total files: 78, package size: 73.1 kB    [exit 0, 0.3s]
Fuseki 6.2.0 (throwaway container, own port): 4 passed, two runs
```

### Addendum: re-review findings

An independent re-review confirmed the earlier findings fixed, and found the following. Each fix is
test-first, reusing the reviewer's probes. The new and changed tests were run against the previous
head, and 29 of the 61 in the two suites failed: the new cases, plus existing holder cases whose
records moved to the stricter kind matching. The offset-comparison test came from the reviewer's probe,
which showed the old behaviour, and was added with the fix.

- **High: a re-put of an existing derived grant skipped every delegation check.** For example, after the
  parent was revoked, re-putting the child with a new `assignee` handed it to someone else. Now a grant's
  `assignee`, `assigneeKind`, `provenance.grantedBy`, `provenance.grantedAt` and `derivedFrom` are fixed
  once it exists. `put()` refuses a change with `GrantWriteError('immutable-changed')` (or
  `'derivation-changed'`), and a different holder means a new grant, which goes through every check.
  - A kind may be added to a grant that had none.
  - Template re-application keeps the original `grantedBy`/`grantedAt`.
  - The "cannot backdate `grantedAt`" claim above is corrected in Details to what is actually guaranteed.
- **Medium: deleting a parent and re-creating its id revived a voided chain.**
  - `revoke()` (hard delete) now removes only a grant that is neither revoked
    (`GrantWriteError('revoked')`) nor anybody's parent (`DelegatedGrantsError` with every descendant,
    live or void).
  - `put()` refuses a new grant whose id other grants name as their parent (`'id-in-use'`).
  - On a transactional store each check and write is one transaction. On SPARQL the check is a read
    before the write, and descendants are found through `derivedFromGrant` edges (backlog).
- **Low:**
  - Holding dates fail closed: an unparseable or offset-less `from`, `until` or `revokedAt`, or no
    interval, does not hold, and evaluation never throws on a malformed record.
  - Grants written with dates that lack `Z` or an offset are refused (`'invalid-instant'`), and grant
    dates compare as times, not strings, so a child cannot outlive its parent through an offset.
  - Kind consistency: for a typed parent a record must be of the same kind and name exactly the
    assignee. A parent without a kind accepts only `grantedBy === assignee` or a record naming exactly
    the assignee, and the decision marks it `legacy`.
  - README and changeset: hosts must set `grantedBy` from the authenticated actor, and decision records
    are server-side.
  - The views use the repository's `now()`.
  - Internal references were removed from the docs, and the test fixtures use fictional names.

**Tests:**
- `src/evaluator/writeIntegrity.test.ts` (18, both repositories): re-targeting after the parent ended;
  each fixed field; narrowing still allowed; revoked grants are not deleted or re-created; void
  descendants block a delete; id reuse; offset-less dates; offset comparison.
- `src/evaluator/holderCheck.test.ts`: kind/IRI matching, `legacy`, six malformed-date cases, the views'
  clock.
- Two existing hard-delete tests were rewritten to the stricter delete rule.

**Gate:**

```
$ npm run typecheck        [exit 0, 1.4s]
$ npm test                 Tests: 4 skipped, 172 passed, 176 total   [exit 0, 3.8s]
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 2.4s]
$ npm pack --dry-run       total files: 78, package size: 76.3 kB    [exit 0, 0.3s]
Fuseki 6.2.0 (throwaway container, own port): 4 passed, two runs
```

### Addendum: narrowing only, and attributed changes

A re-check confirmed six of the seven re-review items fixed, and that adding a kind to a grant without
one is safe. It found two more:

- **Medium: a derived grant could be widened after its parent ended, and then hand on authority.** Only
  the identity fields were frozen. Now a derived grant may only narrow after it is created, whether or
  not its ancestors have ended. `put()` refuses with `widening-refused` any of:
  - an action added, or a broader target (not contained in the old one);
  - an earlier `from`, or a later or removed `until`;
  - a condition removed;
  - delegation turned on, a higher `maxDepth`, or more attenuation actions.

  The result is also re-checked against the parent's record (`boundedByParent`). Root grants are the
  app's to change. The reviewer's scenario is a test: with the parent revoked, the expired child re-put
  wider and delegable is refused; Bob has no review access, and a grant from Bob to Mallory is refused.
- **Low: template re-application misattributed the change.** The contract gains optional
  `provenance.revisedBy`/`revisedAt` (an ISO instant with an offset). `put()` over an existing grant
  that changes anything requires both; the host sets them from the authenticated actor. A `revisedAt`
  earlier than the stored one (or than `grantedAt`) is refused, and `grantedBy`/`grantedAt` stay frozen.
  Template re-application sets them.
- **Release note (no code change):** on SPARQL stores the put and the version bump are two requests, so
  concurrent writers can both write N+1. Hosts that cache decisions by `policyVersion` should invalidate
  on revoke rather than rely on the version alone. This was already true on main; it is in the changeset.

**Tests:**
- `src/evaluator/narrowOnly.test.ts` (15, both repositories): the reviewer's scenario; each kind of
  widening; delegation turned on; narrowing after the parent ended; root grants; attribution required;
  `revisedAt` never going back; template re-application.
- Before the fix, 11 of 15 failed. The 4 that already passed are guards: narrowing allowed, and root
  grants may change.
- Fixtures that change existing grants now carry `revisedBy`/`revisedAt`.

**Gate:**

```
$ npm run typecheck        [exit 0, 1.5s]
$ npm test                 Tests: 4 skipped, 187 passed, 191 total   [exit 0, 3.9s]
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 2.3s]
$ npm pack --dry-run       total files: 78, package size: 79.8 kB    [exit 0, 0.3s]
Fuseki 6.2.0 (throwaway container, own port): 4 passed, two runs
```

### Addendum: final review

The final review found the change ship-ready and raised two lows. Both are closed.

- **Future dates.** One revision dated 2999 would have locked a grant against every later revision.
  `put()` now refuses a `revisedAt`, or a new grant's `grantedAt`, more than 5 minutes
  (`CLOCK_SKEW_MS`) past the repository's clock, with `revision-in-future`. The 4 new tests (both
  repositories) in `src/evaluator/narrowOnly.test.ts` failed before the fix and pass after.
- **Docs.** The README and the contract comment now say that a derived grant that was already delegable
  when its parent ended keeps its own delegation right, within its own record, and can still grant
  onward.

**Gate:**

```
$ npm run typecheck        [exit 0, 1.2s]
$ npm test                 Tests: 4 skipped, 191 passed, 195 total   [exit 0, 2.4s]   (187 + 4)
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 2.1s]
$ npm pack --dry-run       total files: 78, package size: 80.7 kB    [exit 0, 0.3s]
Fuseki 6.2.0 (throwaway container, own port): 4 passed
```

### Addendum: adversarial review

An independent adversarial review ran executable probes against the branch and found the holes below.
Each is fixed, with a regression test that has the refused case (and that the store is unchanged) and
its control; both repositories answer with the same code. The new tests are in
`src/evaluator/writeBounds.test.ts` (101 tests, 77 of which failed against the code before the fixes)
and `src/contracts/access.test.ts`.

- **`maxDepth` could be anything.** Only `< 1` was checked, so `"x"`, `{}`, `NaN` and `Infinity` passed
  and lifted the depth cap for everything below; `NaN` was stored as `null` and made the grant unreadable
  in `LinkedPolicyRepository`. `assertAccessGrant` now requires an integer >= 1 (on every write and
  read), and the evaluator treats any other cap as a broken chain.
- **Grant shape.** `conditions` must be an array, `delegation.delegable` a boolean, `assignee` a string.
  A grant put without `conditions` used to be accepted and then crash evaluation. It is **refused, not
  normalised**: the contract type already requires the field, and `assertAccessGrant` is an assertion
  that never changes what it is given.
- **Derived grants are permit-only** (owner's decision: a delegate can pass access on, never block
  someone). `put()` refuses a derived grant that is not a `permit`, new or revised, with
  `derived-prohibit`. A derived prohibit already stored is an invalid link: it denies nothing, permits
  nothing, and the decision lists it in `delegations` with `reason: 'derived-prohibit'` (a grant derived
  from it reports `chain`). Before, such a grant denied when its chain held and silently stopped denying
  when no holding resolver was configured. Root prohibits are unchanged.
- **The in-memory repository shared objects.** A caller could change a grant it had read or put and so
  change the store without any check, including deleting `revocation` from the object `revokeAsEvent`
  answered. It now copies on put, on every read and on revoke; a snapshot is restored from strings.
- **In-memory put race.** `put()` read the stored grant, awaited the holding resolver, then wrote: a put
  and a cascading revocation that landed meanwhile were overwritten. It now awaits first, then checks
  against what is stored at that moment and writes in one synchronous step.
- **`grantedAt` could be backdated.** A new grant's `grantedAt` was only bounded on the future side, so a
  delegator could date a grant into an older, properly issued holding and hide that the current one is
  self-assigned. `put()` now refuses a new grant's `grantedAt` outside the repository's clock ±
  `CLOCK_SKEW_MS` (`backdated`, or `revision-in-future` as before). The value is **not rewritten**: the
  docs said `grantedAt` is the caller's claim, and it still is, but it must be near the clock. Templates
  pass their `now` through, so a stale `now` is refused the same way.
- **`revokedAt` was taken on trust.** A backdated `revokedAt` turned a plain revocation into a cascade
  (everything derived after that date became void), and an invalid one left a grant that no longer
  serialised. Both repositories now refuse it before anything is read or written: `invalid-instant`,
  `backdated` or `revision-in-future`. The same bound applies to a revocation set through `put()`.
- **A revision stamp could be reused.** `revisedAt` only had to be no earlier than the stored one, so a
  second, different change could carry the first one's who and when. It must now be strictly later than
  the stored one (or than `grantedAt`), within the clock ± skew, and a stamp cannot be dropped.
- **Zone-less dates from 0.2.x locked a grant.** Every date was validated on every write, so a grant
  whose stored `grantedAt` had no zone could never be written again. Only dates the write sets or changes
  are validated now; unchanged ones are compared.
- **Small.** A holding record whose `selfAssigned` is not a boolean is malformed and does not count.
  `cacheExpiry` compares times, not strings, and answers `now` when a date cannot be read.

**Investigated, not changed.** "A revision stamped 5 minutes ahead, then an honest revision at the clock's
now is refused" is real but bounded: the second revision is not strictly later than the stored stamp
until the clock passes it, at most `CLOCK_SKEW_MS` later, and it takes write access to cause. Removing it
means a smaller allowance for `revisedAt` or giving up strict order inside the window, which is the
owner's choice. It is tested as documented behaviour and listed in the backlog.

**Behaviour to know about.**
- Refusal codes added: `backdated`, `derived-prohibit`. `DelegationFailure` gains `derived-prohibit`.
- Two revisions of one grant with the same `revisedAt`: the second is refused (`revision-unattributed`).
- Historical grants cannot be imported through `put()` any more (their `grantedAt` is not near the clock).
- Fixtures changed, not the rules: test repositories take a clock that the fixtures move to when each
  record says it was written.

**Left for the backlog** (`docs/backlog/002-access-fixes-follow-ups.md`): `applyTemplate` half applied
when a later put is refused; `grantHistoryForProject` prefix match; views called without `holdings`;
key order and instant spelling counted as changes; the stamp-ahead window; importing historical grants;
malformed payloads already stored; and two SPARQL questions the review could not prove either way.

**The reviewer's probes after the fixes.** The probes seed their grants two months before their fixed
clock, which `put()` now refuses, so most of them (controls included) stop at their first seed and say
nothing either way; the ported tests above replace them with a clock that moves. Of those that still
run: the id and assignee injection probes pass, as do the boundary, legacy-upgrade and zone-less
upgrade probes. The half-applied-template probe passes only because it re-applies at the same instant,
which is now refused before anything is written; that defect stays in the backlog.

**Gate:**

```
$ npm run typecheck        [exit 0, 1.4s]
$ npm test                 Tests: 4 skipped, 296 passed, 300 total   [exit 0, 3.5s]   (191 + 105)
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 2.4s]
$ npm pack --dry-run       total files: 78, package size: 86.4 kB    [exit 0, 0.3s]
Fuseki: not run in this round (its fixtures were updated to the new rules; the suite skips without a store)
```

### Addendum: second adversarial round

A second round confirmed the nine fixes above and found the items below. The owner's direction for this
round: this is still development and no stored data is worth protecting, so defects are fixed in the
code, nothing is added to tolerate old or malformed stored data, and 0.3.0 assumes a clean store.

- **A prohibit that could not be checked stopped denying.** A root `prohibit` with a resolver condition
  whose resolver was missing or threw was dropped like an unresolved permit, so the request was allowed.
  It now denies, and the decision lists it in `unresolvedConditions`. A condition known to fail still
  takes the prohibit out, wherever it stands in the list.
- **Revision order was too strict.** "Strictly later" refused a revision in the same millisecond as the
  creation (197 of 200 tries on the system clock). `revisedAt` must now be no earlier than the stored one
  and than `grantedAt`, and within the clock ± skew on every change, so an old stamp still cannot be sent
  again. An unstamped change is still `revision-unattributed`. The fixture accommodations for the strict
  rule are gone (later template `now`s, clock steps after seeding, the tolerated loser in the concurrent
  put test).
- **Revocation replay and widening were refused.** `revokedAt` was bounded by the clock on every call, so
  sending a stored revocation again a day later, or widening it with `includeDelegated`, failed. The
  bound now applies only to a revocation that will be stored (the grant is not revoked yet). On a revoked
  grant the stored who and when stay; it never narrows back. A revoked grant is also checked first in
  `put()`, so a put over one always answers `revoked`.
- **The two repositories judged different objects.** `LinkedPolicyRepository.put` checked the caller's
  object and stored its JSON, so a `toJSON` could show the checks a narrowing and store a widening.
  Both repositories now check and store the same plain-JSON copy (`storedForm`); `Date` values and
  values that do not serialize get the same outcome in both. `id` must be a non-empty string, and
  `derivedFrom` must carry a `grantId` and an integer `depth` >= 1, in the contract.
- **Validity bounds were compared as strings.** They are compared as instants.
- **A broken clock looked like a grant refusal.** A repository clock that answers anything but an ISO
  instant string with a zone now throws `PolicyClockError` at each use. A `Date` is not normalised: it is
  a configuration error too, and the message says to return `toISOString()`.
- **Docs.** The changeset no longer says 0.2.x grants keep working; it states the clean-store assumption
  and lists what a host must do. The README has "Upgrading to 0.3.0" and "Seeding and tests".
- **Test naming.** The evaluator's non-integer depth cap test is named a defensive unit test: no shipped
  repository can hold such a grant.

**Removed.** The zone-less date allowance added in the first round (only dates a write sets or changes
were validated) and its tests: every date is validated on every write again. Depths of 0, negative or
fractional in stored fixtures: the contract refuses them now.

**Kept, with a recommendation.** The `legacy` path for grants without `assigneeKind` was left alone as
instructed. With a clean store it is dead compatibility and should go (backlog).

**Backlog added:** no tolerant reads or repair tool (and what one malformed record does), a dedicated
import method, template id squatting, the SPARQL races on a real store, an unparseable stored
`grantedAt`, and the `legacy` path.

**The second round's probes after the fixes** (21 run, 21 pass; they print rather than assert): the
unresolved prohibit denies in both repositories; create-then-revise on the system clock is refused 0 of
200 times; replay and widening of a stored revocation work a day later and narrowing back does nothing;
every non-JSON input gets the same outcome in both repositories; a widening `toJSON` is
`widening-refused` in both; every broken clock is a `PolicyClockError`.

**Gate:**

```
$ npm run typecheck        [exit 0, 1.4s]
$ npm test                 Tests: 4 skipped, 362 passed, 366 total   [exit 0, 3.5s]
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 2.2s]
$ npm pack --dry-run       total files: 78, package size: 89.3 kB    [exit 0, 0.3s]
Fuseki: not run in this round
```

### Addendum: third adversarial round

The re-check held the six claims of the second round and found four small items.

- **Resolver answers that are not booleans.** `undefined`, `null`, `0` and `''` lifted a prohibit, and
  `"no"`, `"false"`, `{}` and `1` satisfied a permit. Only `true` and `false` are answers now; anything
  else is unresolved, so a prohibit denies and a permit grants nothing.
- **The evaluator's clock was not validated.** Against `undefined`, `"garbage"` or a number, a time-boxed
  prohibit dropped out and the permit won. The evaluator and the views read their clock through the same
  check as the repositories (`PolicyClockError`; an error the clock throws propagates). The check moved
  to the evaluator module and is still exported from the repository module.
- **`unresolvedConditions` depended on the order of conditions.** A grant taken out by a condition that
  is known to fail is no longer listed, wherever the unresolved condition stands. Every prohibit listed
  there denied the request; the contract comment says so.
- **Dates without a zone were still read.** `assertAccessGrant` uses the strict instant parser for
  `grantedAt`, `revisedAt`, validity bounds and `revokedAt`, so a snapshot or a stored payload with a
  zone-less date is refused, and no decision can depend on the host's time zone.

**What happened to `invalid-instant`.** A grant with a date that is not an instant is now an
`AccessContractError` everywhere (put, read, snapshot), so `put()` no longer answers `invalid-instant`.
The code remains for one case: `revokeAsEvent` given a `revokedAt` that is not an instant (a revocation
is not a grant, and its date is only judged when it will be stored).

Tests: 29 more in `src/evaluator/writeBounds.test.ts`, on both repositories. Of the round's 42 probes,
34 pass; the 8 that fail are the ones written to assert the old behaviour (the non-boolean, listing and
evaluator-clock findings, and three that expect `invalid-instant` from `put()`).

**Gate:**

```
$ npm run typecheck        [exit 0, 1.4s]
$ npm test                 Tests: 4 skipped, 391 passed, 395 total   [exit 0, 2.8s]
$ npm run build            ✔ Build successful with warnings (the known @jest/globals warning)  [exit 0, 2.2s]
$ npm pack --dry-run       total files: 78, package size: 90.5 kB    [exit 0, 0.3s]
Fuseki: not run in this round
```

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
- **Why evaluation needs both the timing check and the write check, and what they guarantee.** The
  evaluation check compares the child's stored `grantedAt` with the parent's end and the delegator's
  holding, so data written by any tool is judged. `put()` checks a NEW derived grant's parent and holder by
  the repository's clock. Together: through `put()`, no grant can be derived from a parent that has
  already ended, or by someone who does not hold it at that moment, and `grantedAt`, `grantedBy`,
  `assignee`, `assigneeKind` and `derivedFrom` cannot change afterwards. `grantedAt` is the caller's value,
  stored as given, but `put()` refuses a new grant whose `grantedAt` is more than `CLOCK_SKEW_MS` from the
  repository's clock, either way (see the adversarial review addendum): the write check and the
  evaluation check then look at the same moment.
- **Cost.** `DelegationChecker` is seeded with the candidate grants, reads each missing ancestor once,
  and memoizes each grant's chain state (depth, smallest `maxDepth` above, inherited conditions).
  200 chained grants held by one actor: 0 extra reads, against 19,900 before.
- **`fromSnapshot`** restores without write checks: a snapshot holds grants that were valid when
  written, including grants whose parents have ended since.
