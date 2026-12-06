---
summary: "Access fixes: a derived grant stands on its own unless its parent is revoked with includeDelegated (then the whole chain below is void), hard delete refuses to orphan delegated grants, put() keeps links and writes a grant in one atomic upsert."
packages: ["@linked.cm/access"]
status: Done
---

# 001 · Access fixes

Three bugs found by an independent review of the core 3 change (report 001). Namespace, term IRIs,
shape IRIs and package identity are unchanged, and no stored data is migrated.

The review framed bug 1 as "revocation only cascades one level". The owner decided the rule
differently ("revoker chooses", below), so bug 1 became: today's one-level stripping is itself
wrong by default, and a cascade must be an explicit choice that reaches the whole chain.

## Root causes (confirmed in code)

1. **Delegation and revocation.** `AccessEvaluator.attenuationHolds` (`src/evaluator/evaluator.ts`)
   checks only the direct parent of a derived grant, and voids the child whenever the parent is
   revoked or outside its own validity. So for A→B→C: revoking B (for example because B left the
   position the grant came with) strips C, whose holder changed nothing; revoking A strips B but
   leaves C, so a compromise cannot be cut off below one level. Nothing at revoke time touches
   children (`revokeGrantAsEvent` in `src/templates/grantTemplates.ts`, `revoke()` in both
   repositories); a hard `revoke()` deletes the parent's record, the only thing that bounds its
   children.
2. **put() strips derivation links.** `LinkedPolicyRepository.put` deleted the grant with
   `DeleteBuilder.from(AccessGrantEntity, {id})` and created it again. A typed delete by id removes
   the node's triples **and every link to it** (`?s ?p <grant>`), so re-putting A (an edit, a
   template re-apply, or `revokeGrantAsEvent`, which is a put) removed `cnacl:derivedFromGrant <A>`
   from every grant derived from A. Any other link an app keeps to a grant node went the same way.
3. **put() is not atomic.** The same delete→create is two requests: a failure between them leaves
   the grant missing, a reader between them sees no grant, and concurrent puts on a SPARQL store
   can both delete before either inserts and leave several payloads on one grant. `bumpVersion` had
   the same shape on the policy registry (a failure between leaves no registry node; the next read
   says 0 and the counter walks backwards).

## Decisions

- **D1 · A derived grant stands on its own (owner rule 1).** The evaluator no longer voids a child
  because its parent is revoked or its parent's window has ended. The parent's *record* still
  bounds the child at every evaluation: parent present, delegable with attenuation, child depth ≤
  `maxDepth`, child actions ⊆ attenuation actions, parent target contains child target, child
  `until` ≤ parent `until`, and the child is not in force before the parent's `from`. Because a
  child's `until` may not pass its parent's, a child still ends no later than an expiring parent:
  by its own window, not by the parent's state.
- **D2 · Opt-in cascade (owner rule 2).** `revocation` gains `includeDelegated?: boolean`, recorded
  in the payload. `revokeGrantAsEvent(repo, id, { revokedBy, revokedAt, includeDelegated: true })`
  is the call. A grant is void if ANY ancestor carries a revocation with `includeDelegated`. Revoking
  an already revoked grant with `includeDelegated` adds the scope and keeps the original who/when.
  The management API's `revokeGrant` input takes the same optional flag so hosts can pass it on.
- **D3 · Every link of the chain is checked.** The walk goes from the grant to its root: every link
  must satisfy D1's bounds, and a broken link anywhere voids everything below it (today a broken
  link two levels up was ignored). The walk is bounded by the grant's stated depth (more links than
  it claims means the depth was understated: void) and a visited set (a cycle has no root: void).
- **D4 · Hard delete never orphans (owner rule 3).** `revoke()` on a grant that still has live
  derived grants (any child, found from payloads, without a revocation) throws
  `DelegatedGrantsError` (new, carries the child ids) and changes nothing. Chosen over turning it
  into a revoke-as-event: `revoke(grantId)` has no actor or time to record, and "removes the grant
  or fails" keeps its meaning. A grant without live children deletes as before.
- **D5 · Views agree with enforcement on delegation.** `effectiveAccessForActor` and
  `subjectsForTarget` drop grants whose delegation chain does not hold (same function as the
  evaluator, exported as `delegationHolds`).
- **D6 · put() is one upsert.** `AccessGrantEntity.upsert(values).for(id)` compiles to a single
  SPARQL `DELETE … INSERT … WHERE` on the grant's own properties, and never touches links that
  point at it. Every optional property is named (`undefined` clears it), so put() stays a full
  replace of the grant's fields.
- **D7 · The registry bump is one upsert too.** No window without a registry node. Two writers that
  read the same version can still both write N+1: an atomic increment needs the version stored as
  a number (today a string literal), a stored-format decision for the backlog.
- **D8 · Release: minor (0.3.0).** The default delegation behaviour changes and the public types
  grow (`revocation.includeDelegated`, `DelegatedGrantsError`, `delegationHolds`, the management
  input flag). Under 0.x a caret range does not cross a minor, so consumers on `^0.2.0` opt in
  instead of receiving a changed authorization default silently.
- **D9 · `npm run typecheck`** is added (`tsc` over the build and test configs) for the landing gate.

## Contracts

- `AccessGrant.revocation`: `{ revokedBy, revokedAt, includeDelegated?: boolean }`; validated as a
  boolean when present. Payloads written by 0.2.x read unchanged.
- `delegationHolds(repository: Pick<PolicyRepository, 'grantById'>, grant, at): Promise<boolean>`.
- `WritablePolicyRepository.revoke(grantId)`: removes the grant, or throws `DelegatedGrantsError`
  when live derived grants depend on it.
- `revokeGrantAsEvent` keeps its signature and return value.

## Pitfalls

- Upsert rejects expression values and an `id` in the data.
- InMemoryDataset `create` on an existing id replaces fields, so it cannot show the SPARQL
  duplicate: shown with a recording SPARQL dataset (one update vs two) and a live Fuseki run outside
  the unit suite.
- Children are found from payloads (`derivedFrom.grantId`), not the `derivedFromGrant` edge, since
  0.2.0 puts may already have stripped edges in stored data.

## Phases

Each fix is test-first: tests written and quoted failing, then the fix, then passing, then the
whole suite.

### Phase 1 · put() keeps links and writes atomically (bugs 2, 3) — done

- `src/repository/linkedPolicyRepository.put.test.ts`: links kept on re-put and on revoke-as-event;
  round trip; cleared fields; failure leaves the previous grant; no missing/doubled state during
  put; concurrent puts; one SPARQL update per grant write and per version bump.
- Validation: 7 of 9 failed before (2 are guards that already held), 9/9 after; suite 66/66; live
  Fuseki 6.2.0, 10 concurrent puts: 0.2.0 left 9–10 payloads, a lost child edge and once two
  registry versions; fixed left 1/1/1.

### Phase 2 · Delegation (bug 1, owner rule) — done

- `src/evaluator/delegationChain.test.ts`: A→B→C→D with B ended each way (plain revoke, expiry,
  position lost, hard-delete attempt); cascade on B and on A; escalation from plain to cascade;
  bounds still enforced after B ends; broken link mid-chain; understated depth; cycles; views.
  `src/contracts/access.test.ts`: `includeDelegated` round trip and validation.
- Validation: 16 of 21 failed before (5 guards held: intact chain, position lost, expiry, plain
  delete), 21/21 after; the contract validation test failed with its check removed; suite 89/89.

### Phase 3 · Wrap-up

- Changeset (minor, consumer note), backlog follow-ups, report 002, PR body.
- Validation: landing gate timed — `npm run typecheck`, `npm test`, `npm run build`,
  `npm pack --dry-run`.

Phase 2 depends on nothing in Phase 1; Phase 3 last.

## Review

Self-review after Phase 2 found no medium-or-higher gap left in scope. The low and design items
(version counter race, hard-delete check/delete as two steps, `maxDepth` per link, unattributed
widening, views ignoring validity windows, management by position) are in
`docs/backlog/002-access-fixes-follow-ups.md`. Report: `docs/reports/002-access-fixes.md`.

## Iteration 1 — security review findings

An independent security review of the first fix found:
- high: minting from an ended parent; parent conditions and effect not inherited; depth not exact and
  `maxDepth` raisable;
- medium: a revocation could be undone, and the cost was quadratic;
- low: hard delete in two steps; expired children counted as live; put and the version bump separate;
  tests too weak.

All were fixed test-first, except where the store API cannot express them. Those are recorded in
report 002 and backlog 002:
- the parent-holder check needs an owner decision (there is no membership→person resolution);
- on SPARQL, put plus the version bump, and the hard-delete check plus the delete, are still two
  requests.

Decisions:
- **I1 · One chain checker.** `delegationVerdict` (pure) and `DelegationChecker` (per-call memo) carry
  the whole rule: effect, attenuation, target, `until`/`from`, granted-while-in-force, exact depth,
  smallest `maxDepth`, `MAX_DELEGATION_DEPTH`, inherited conditions.
- **I2 · Write rules in one place.** `grantWriteRefusal` is used by both repositories, with the
  repository's clock: a revocation is final, `derivedFrom` is immutable, and a new derived grant needs
  a parent in force and a chain that holds.
- **I3 · Conditional writes.** A transaction where the store declares `'transactions'`. Otherwise a
  compare-and-set update on the payload, then a read-back and retry. No new stored property or record
  type.
- **I4 · Template re-issue.** `<id>:rN` generations, so a revoked grant is never overwritten and
  re-application stays deterministic.
- **I5 · `revoke()` returns a boolean** and reads only ancestors and descendants.
