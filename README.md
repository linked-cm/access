# @linked.cm/access

Access contracts for LINKED apps: ODRL-based grants, selectors and conditions, a portable authorization
evaluator, and a Linked Query policy repository.

```ts
// Contracts, evaluator, resolvers, templates — no shape registration (core loads only to register cnacl).
import { AccessEvaluator, assertActionName } from '@linked.cm/access';

// Server side: the grant shapes and the Linked Query policy repository.
import '@linked.cm/access/storage';
```

- The root entry registers the `cnacl` ontology (`src/ontologies/index.ts`, the standard package layout), so it
  loads `@_linked/core`; it still registers no shapes and never loads server-utils, so capability manifests and
  frontend bundles can import the contracts without the storage layer.
- `storage` registers the shapes (`shapes/index`, which also registers the `cnacl` ontology) and exports the Linked Query policy repository.
- Grants are stored as `cnacl:AccessGrant` (`https://data.create.now/access#`; its Turtle data suggests the prefix
  `cnacl`, and `linked prefixes` in an app adds it). The shapes keep their
  `@_linked/access` package identity (`https://id.create.now/access/`), so data written by Create Now and Serve
  is read unchanged.

## Delegation

A grant may be **delegable**: whoever holds it may derive grants from it (`derivedFrom`), within its
`attenuation` (actions, `maxDepth`). The evaluator checks every derived grant against its parent's record
along the whole chain, at every evaluation and when it is written:

- **Bounded at creation.** A derived grant's actions, target and depth stay within every ancestor's bounds
  (the smallest `maxDepth` above binds; `maxDepth` is an integer >= 1). Its `until` is no later than the parent's: that bound is checked
  against the parent's record. The grant is not voided later because the parent ended.
- **Only a holder may derive.** `provenance.grantedBy` must have held the parent at `provenance.grantedAt`.
  What that means depends on the parent's `assigneeKind`:
  - `person`: the WebID itself;
  - `membership`, `role`, `post`, `group`: through the app's membership and post records, which a host
    supplies with a holding resolver (`new AccessEvaluator(repo, resolvers, clock, { holdings })`, and
    `{ holdings }` on the repositories).

  The package checks those records' dates and revocation; it trusts them as the app's word. No resolver,
  a failing one, or no covering record fails closed, and the decision says why (`delegations`,
  `unresolvedConditions`).
- **A derived grant is a permit.** A delegate can pass access on, never block someone: `put()` refuses a
  derived `prohibit` (`derived-prohibit`). One found in stored data is ignored: it denies nothing, and the
  decision lists it in `delegations` with that reason. Only a root grant can prohibit.
- **A derived grant stands on its own.** When its parent is revoked, expires, or its holder leaves the
  position, the grants it gave before that keep working. One that was already delegable then keeps its own
  delegation right, within its own record, and can still grant onward. An ended grant mints nothing: a grant derived
  after the parent ended never holds, and `put()` refuses one by the repository's clock.
- **Nothing comes back up a chain (owner to confirm).** Revoking a holder's grant removes the holder's access.
  A derived grant counts for nobody who already held a link above it: an ancestor's assignee, or the
  `grantedBy` of any link, at any depth. So a copy B gives themselves, a grant back round a chain (B→C→B), and a
  grant to a membership one of them holds (by the holding records) are void, and nobody derives from a grant
  they derived or got back. The decision resolves the actor through the identities it already uses: the
  actor's WebID, a presented membership that held a link above (a membership has one holder; a group or role
  above is shared, so presenting one never makes the actor upstream, and a co-member keeps a personal delegation), and, for a grant reached through one of those ids, whether
  an upstream person holds a presented membership (an agent carrying B's membership acts as B; this needs the
  holding resolver, and fails closed without one). `put()` refuses such grants (`delegation-invalid`); stored
  ones hold nothing (`self-derived` in `delegations`). What a holder gave to others stands: B→C→E keeps C and
  E after B's plain revocation. Hosts must give each person one WebID: aliases are not resolved by name.
- **`includeDelegated` cascades.** `revokeGrantAsEvent(repo, id, { revokedBy, revokedAt, includeDelegated: true })`
  voids every grant below, at any depth. Use it for compromise or misuse.
- **Fixed once written.** A grant's `assignee`, `assigneeKind`, `provenance.grantedBy`,
  `provenance.grantedAt` and `derivedFrom` never change: a re-put that changes them is refused, and a
  different holder is a new grant. A derived grant may then only narrow (`widening-refused` otherwise),
  whether or not its ancestors have ended; root grants are the app's to change. Every change to an existing
  grant carries `provenance.revisedBy` and `revisedAt`, set by the host from the authenticated actor; a
  `revisedAt` is never earlier than the one before. A revoked grant is final. A hard delete removes only a grant that is
  neither revoked nor anybody's parent, and a new grant cannot take an id other grants name as their parent.
  Dates are ISO instants with `Z` or an offset.
- **Dated by the repository's clock.** A new grant's `grantedAt`, a revision's `revisedAt` and a first
  revocation's `revokedAt` are the caller's values, stored as given, but each must be within 5 minutes
  (`CLOCK_SKEW_MS`) of the repository's clock: `backdated` or `revision-in-future` otherwise. So a grant cannot
  claim it was given earlier than it was, and a revocation cannot reach back before it was made. A revocation
  that is already stored keeps its who and when: sending it again is a no-op, and `includeDelegated` widens it.
- **What is checked is what is stored.** Both repositories check and store the grant's plain-JSON copy, never
  the caller's object. `InMemoryPolicyRepository` also answers copies: changing a grant you put or read changes
  nothing in the store.
- **Deny fails closed.** A `prohibit` whose resolver condition cannot be checked denies, and the decision lists
  it in `unresolvedConditions`; a `permit` in that state grants nothing. "Cannot be checked" means no resolver,
  one that throws, or one that answers anything but `true` or `false` (`undefined`, `"no"`, `1`, …). A grant
  with a condition that is known to fail is simply out, and is not listed.
- **Resolvers are told the grant's effect.** A resolver receives `(config, request, { effect })`. The boundary
  resolver uses it for a class-, project- or workspace-wide request, where some records may sit inside the
  boundary and some outside: a boundary-limited `permit` is not satisfied (it never widens into a blanket
  one), and a boundary-limited `prohibit` is unresolved, so it denies fail-closed unless the host's
  `ContainmentOracle` implements `mayOverlap(boundaryIri, target, via?)` and returns `false` to prove the
  target is disjoint from the boundary.

## Upgrading to 0.4.0

0.4.0 is stricter. Check these before taking it:

- **Self-derived and round-trip grants stop working.** Stored grants that route access back to someone above
  them in their chain (above) hold nothing, and `put()` refuses new ones.
- **A derived grant to a membership needs the holding resolver**, to tell whether someone above holds that
  membership; without one it fails closed (`no-holding-resolver`). So does a derived grant an actor reaches
  through a presented membership or role id.
- **`role` conditions need scoped memberships.** A membership without `scope`, or whose scope does not contain
  the requested target, no longer satisfies a `role` condition.
- **Boundary prohibits deny wide requests by default.** A boundary-limited `prohibit` stays strict fail-closed
  on any class, property, capability, project or workspace request it covers, also where no record inside the
  boundary is involved. Scope such a prohibit to the boundary's own class, or implement the optional
  `ContainmentOracle.mayOverlap(boundaryIri, target, via?)` hook returning `false` when a non-instance target
  is proven disjoint so unrelated reads proceed.
- **Calling the boundary resolver directly** on a non-instance target without the third argument
  (`{ effect }`) now throws (unresolved) instead of returning `false`. Pass `{ effect: 'permit' }` for the
  old answer.

## Upgrading to 0.3.0

0.3.0 assumes a **clean store**: reseed. Grants written by 0.2.x are not migrated and are not promised to
read; one stored grant that breaks the contract makes reads of it throw `AccessContractError`. A host must:

- write derived grants as `permit` only (prohibits are root grants);
- give every delegable grant an integer `maxDepth` >= 1, a boolean `delegable`, and every grant a `conditions`
  array (`[]` when there are none), a string `id` and `assignee`, and an `assigneeKind`;
- answer holding records whose `selfAssigned` is a boolean;
- write every date as an ISO instant with `Z` or an offset: a grant with any other date is refused by the
  contract, on write and on read, so no decision depends on a host's time zone;
- return strictly `true` or `false` from condition resolvers;
- date grants, revisions and revocations at the repository's clock (within 5 minutes), and set
  `grantedBy`, `revisedBy` and `revokedBy` from the authenticated actor;
- `await` every `put()`.

## Seeding and tests

Both repositories take `{ clock }`, and the evaluator takes one as its third argument: a function that returns
the current time as an ISO instant string with `Z` or an offset (the default is `() => new Date().toISOString()`).
Anything else it returns, a `Date` included, throws `PolicyClockError` from every write, every evaluation and
every view: a configuration error, not a refusal or a denial. An error the clock itself throws propagates.

Because a write must be dated near that clock, a seed or a test that needs records dated in the past either
dates them now, or injects a clock and moves it to when each record says it was written:

```ts
let now = '2026-08-01T00:00:00.000Z';
const repository = new InMemoryPolicyRepository({ clock: () => now });
await repository.put(grantGrantedOnThe1st);
now = '2026-08-18T00:00:00.000Z';
await repository.revokeAsEvent(grantGrantedOnThe1st.id, { revokedBy, revokedAt: now });
now = new Date().toISOString();
```

Never hand the injected clock to code that serves requests.

**Hosts must set `provenance.grantedBy` from the authenticated actor**, never from client input: the
package cannot tell a WebID from another IRI. **Decision records are server-side**: they name grants, holders
and the reasons access failed (`delegations`, `unresolvedConditions`), so do not return them to clients
unfiltered.

**No role is global.** A `role` condition counts only a membership in `context.memberships` whose `scope`
contains the requested target: an admin of one organization or project is nothing in another. Give each
membership the scope of the entity it is in.

Roles and posts are targeted with the `instance` selector: `projectId` is the app's project and `instanceIri` is
the per-organization role or post IRI. Never target a role node shared across organizations.

## Status

Extracted with its history from `Semantu/create-now` (`packages/access`) on 2026-09-30. Staged in linked-cm
(npm scope `@linked.cm`) pending René's review; it moves to linked-fw as `@_linked/access` once approved.

## Develop

```sh
npm install
npm run build
npm test
```
