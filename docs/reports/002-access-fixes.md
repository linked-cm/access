---
summary: "@linked.cm/access 0.2.0 → 0.3.0: delegated grants stand on their own unless the parent is revoked with includeDelegated (then the whole chain is void), hard delete refuses to orphan, and LinkedPolicyRepository.put() is one upsert that keeps links to the grant."
packages: ["@linked.cm/access"]
---

# 002 · Delegation and put() fixes

## PR

### Summary

Fixes three bugs that an independent review of the core 3 change found. Release: **minor (0.3.0)**,
because the default authorization behaviour for delegated grants changes and the public types grow.

1. **Delegation and revocation.** The evaluator checked only a derived grant's direct parent, and
   voided the child whenever that parent was revoked or had expired. So if a manager B lost their
   position (and their grant), the grants B had given to C were stripped, though C's own position had
   not changed. Revoking a grant two levels up left the grandchild in force. The owner set the rule:
   - **Default: a derived grant stands on its own.** A parent that ends (revoked, expired, its holder
     left the position) no longer voids what it gave. Its record still bounds every derived grant.
   - **Opt-in cascade.** A revocation with `includeDelegated: true` voids every grant below it at any
     depth, for compromise or misuse.
   - **Hard delete never orphans.** `revoke()` refuses to delete a record that live derived grants depend on.
2. **`put()` stripped derivation links.** `LinkedPolicyRepository.put()` deleted the grant and created
   it again. A typed delete also removes every link that points at the node, so re-putting a parent
   (an edit, a template re-apply, or `revokeGrantAsEvent`, which is a put) removed the
   `cnacl:derivedFromGrant` edge from every grant derived from it.
3. **`put()` was not atomic.** The delete and the create were two requests. A failure between them
   left the grant missing, a reader between them saw no grant, and concurrent puts on a SPARQL store
   left several payloads on one grant. The policy registry bump had the same two-step shape.

Namespace, term IRIs, shape IRIs and package identity are unchanged. No stored data is migrated:
grants written by 0.2.x read as before.

### Changes

- `src/evaluator/evaluator.ts`: new exported `delegationHolds(repository, grant, at)` replaces the
  private one-level `attenuationHolds`. It walks from the grant to its root and checks every link
  against the parent's record:
  - parent present, delegable, with attenuation bounds;
  - depth ≤ `maxDepth`, actions ⊆ attenuation actions;
  - parent target contains the child target;
  - child `until` ≤ parent `until`, and not in force before the parent's `from`.

  It fails if any ancestor's revocation has `includeDelegated`. The walk is bounded by the grant's
  stated depth and a visited set: a cycle, a self-reference or an understated depth voids the grant.
  A parent's own revocation without the flag, or the end of its window, no longer voids the child.
- `src/contracts/access.ts`: new `AccessRevocation` type, `{ revokedBy, revokedAt, includeDelegated?: boolean }`.
  It is validated as a boolean when present, and the doc comment states the rule.
- `src/templates/grantTemplates.ts`: `revokeGrantAsEvent` takes an `AccessRevocation` and records
  `includeDelegated` only when it is true. Revoking an already revoked grant with the flag widens the
  revocation and keeps its original who/when. Any other repeat changes nothing (as before).
- `src/evaluator/policyRepository.ts`: new `DelegatedGrantsError` (carries `grantId` and the dependent
  `grantIds`) and `liveDelegatedGrantIds(grantId, grants)`. A live grant is one below the deleted
  grant, at any depth, that is not revoked and not below an `includeDelegated` revocation. It is
  cycle-safe and finds children from payloads. `InMemoryPolicyRepository.revoke` throws instead of
  deleting a grant that live grants depend on.
- `src/repository/linkedPolicyRepository.ts`:
  - `put()` is one `AccessGrantEntity.upsert(values).for(id)`. It names every optional property, so
    `undefined` clears a value the new grant no longer has.
  - `bumpVersion()` is one upsert.
  - `revoke()` makes the same refusal check as the in-memory repository.
- `src/queries/effectiveAccess.ts`: `effectiveAccessForActor` and `subjectsForTarget` also drop grants
  whose delegation chain does not hold, so the views agree with enforcement.
- `src/management.ts`, `src/shapes/AccessGrantEntity.ts`, `src/shapes/AccessManagementProvider.ts`:
  the `revokeGrant` input takes an optional `includeDelegated`, so hosts can pass it on.
- Tests (new): `src/evaluator/delegationChain.test.ts` (21), `src/repository/linkedPolicyRepository.put.test.ts`
  (9). Two contract tests are added to `src/contracts/access.test.ts`.
- `package.json`: a `typecheck` script (`tsc` over the build config and the test config).
- `docs/plans/001-access-fixes.md`, `docs/backlog/002-access-fixes-follow-ups.md`, a changeset
  (`minor`) written as a consumer note.

**Consumer-visible changes.**
- A derived grant whose parent was revoked without `includeDelegated`, or has expired, now keeps
  evaluating, bounded by the parent's record. (A child may not outlive its parent's `until`, so an
  expiring parent still ends its children, by their own window.)
- A derived grant now also fails when a link above its direct parent is broken, and when its stated
  depth is lower than its chain is long. A derived grant with `depth: 0` is now void: the contract
  says depth is the parent's depth + 1.
- `revoke()` can throw `DelegatedGrantsError`.
- The explainability views drop grants with a broken chain.
- New exports: `delegationHolds`, `liveDelegatedGrantIds`, `DelegatedGrantsError`, `AccessRevocation`.

**Why minor.** The default delegation behaviour changes and the public types grow. Under 0.x a caret
range does not cross a minor, so consumers on `^0.2.0` take the new default only when they choose to.

### Verification

Each fix was test-first: the tests were written, run and seen failing on the old code, then the fix
went in. Failing runs, excerpted:

```
put() tests, before the fix                        Tests: 7 failed, 2 passed, 9 total
  ✕ re-putting a parent keeps the derivedFromGrant edge of the grants derived from it
      - Array [ "urn:grant:put:child" ]   + Array []
  ✕ revoking the parent as an event (a put) keeps the edge
  ✕ a store failure during put leaves the previous grant, whole       Expected length: 1  Received length: 0
  ✕ the store never holds the grant missing or doubled while put runs  Expected length: 1  Received length: 0
  ✕ concurrent puts of one grant leave exactly one consistent grant, with no gap on the way
  ✕ writes the grant in one update that never touches links pointing at it   Expected length: 1  Received length: 2
  ✕ bumps the policy version in one update                                   Expected length: 1  Received length: 2
  (guards that already held: the grant's own round trip, clearing a dropped field)

delegation tests, before the fix (types added, no behaviour)   Tests: 16 failed, 5 passed, 21 total
  ✕ B revoked without includeDelegated: C and D keep access    -  "c": true,  +  "c": false,
  ✕ on B: C and D are void, A is unaffected                    -  "d": false, +  "d": true,
  ✕ a link that breaks its parent's bounds voids every level below it   -  "d": false, +  "d": true,
  ✕ in memory: deleting B while C and D depend on it is refused and changes nothing
      Expected constructor: DelegatedGrantsError   Received value: undefined
  ✕ a cycle has no root: it permits nobody and the walk terminates
  (guards that already held: intact chain, B left the position, B expired, plain deletes)

contract test with the includeDelegated check removed
  ✕ rejects an includeDelegated that is not a boolean
```

After the fixes: put tests 9/9, delegation tests 21/21, contract tests pass.

**Live store.** A throwaway Fuseki 6.2.0 (its own container and port, in-memory dataset) ran 10
concurrent `put()`s of one grant that has a derived grant pointing at it:

```
0.2.0:  payloads 9 / 10, derived grant's edge 0, registry version values 2 / 1   (two runs)
fixed:  payloads 1,      derived grant's edge 1, registry version values 1       (two runs)
```

**Landing gate** (timed, in the branch):

```
$ npm run typecheck        [exit 0, 1.9s]
$ npm test                 Test Suites: 10 passed, 10 total
                           Tests:       89 passed, 89 total        [exit 0, 2.5s]
$ npm run build            ✔ Build successful with warnings        [exit 0, 7.1s]
                           (the known @jest/globals warning, backlog 001)
$ npm pack --dry-run       total files: 78, package size: 52.7 kB  [exit 0, 0.6s]
```

### Deviations

- **Bug 1 follows the owner's rule, not the review's premise.** The review asked for revocation to
  cascade transitively by default. The owner ruled that a derived grant stands on its own, with the
  cascade opt-in (`includeDelegated`). The first test set, written for the review's version, was
  dropped before any code was written for it.
- **Release is minor, not the 0.2.1 patch first planned**, for the reasons above.
- **Hard delete refuses rather than converting to an event.** `revoke(grantId)` has no actor or time
  to record, and "removes the grant or fails" keeps its meaning.
- **Every link is checked, not only the direct parent.** This is needed for the cascade walk, and it
  closes a gap: a grant below a broken link used to evaluate.
- **"Not in force before the parent's `from`."** The old parent-validity check covered both ends of
  the parent's window. The rule drops the end. The start stays, as a bound from the parent's record:
  without it, a grant would be in force before the grant it came from.
- **The views apply the chain check.** This was not asked for. Without it, the admin views would list
  grants below an `includeDelegated` revocation as effective.

### Follow-ups

In [`docs/backlog/002-access-fixes-follow-ups.md`](../backlog/002-access-fixes-follow-ups.md):

- Grants someone gave should stay manageable by whoever holds the position next. Grants carry no
  position link, so this is a design item.
- The policy version can lose a bump under concurrent writers. An atomic increment needs a numeric
  stored version.
- The hard-delete check and the delete are two steps.
- `maxDepth` binds one link, not the subtree.
- A widened revocation is not attributed.
- The views still ignore validity windows.

## Details

- **Why the delete stripped links.** Core 3 compiles `DeleteBuilder.from(AccessGrantEntity, {id})` to
  `DELETE { <g> ?p ?o . ?s ?p2 <g> . … } WHERE { <g> a cnacl:AccessGrant . { <g> ?p ?o } UNION { ?s ?p2 <g> } }`.
  The delete removes the node and every link to it. `InMemoryDataset.deleteNode` does the same
  unless the query says `keepIncoming`.
- **Why upsert is atomic.** `Shape.upsert(values).for(id)` lowers to a single
  `DELETE { <g> <p> ?old_p … } INSERT { <g> a cnacl:AccessGrant . <g> <p> "v" … } WHERE { OPTIONAL { … UNION … } }`,
  and `SparqlDataset.updateQuery` sends it as one request. `derivedFromGrant` is not a `contains`
  property, so no owned-link check query runs before it. A SPARQL update request is applied as one
  unit, so a failed upsert changes nothing, and a concurrent one replaces every named property.
- **Clearing optional values.** `undefined` for a named property still appears in the upsert's
  DELETE and adds no INSERT, so the old value goes. `grantToValues` is unchanged. The repository adds
  the `undefined` defaults, so the exported mapping returns what it returned before.
- **Edges lost under 0.2.0.** Payloads were never affected, and the evaluator, the views and the
  hard-delete check all read `derivedFrom` from payloads. The `derivedFromGrant` edge comes back for
  a derived grant the next time it is put.
- **InMemoryDataset cannot show the duplicate.** Its `create` on an existing id replaces fields, so
  the doubled payload appears only on a SPARQL store. The unit suite shows it structurally: a
  recording `SparqlDataset` receives two updates from 0.2.0 and one now. The live Fuseki run shows
  the effect.
- **Test stores.** The put tests use core 3's `InMemoryDataset`, wrapped to fail grant writes on
  demand and to read the grant after every write, so each intermediate state is checked (0.2.0
  passed through a state with no grant). The delegation tests run the hard-delete cases on both
  repositories.
