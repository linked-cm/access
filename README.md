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
  (the smallest `maxDepth` above binds). Its `until` is no later than the parent's: that bound is checked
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
- **A derived grant stands on its own.** When its parent is revoked, expires, or its holder leaves the
  position, the grants it gave before that keep working. One that was already delegable then keeps its own
  delegation right, within its own record, and can still grant onward. An ended grant mints nothing: a grant derived
  after the parent ended never holds, and `put()` refuses one by the repository's clock.
- **`includeDelegated` cascades.** `revokeGrantAsEvent(repo, id, { revokedBy, revokedAt, includeDelegated: true })`
  voids every grant below, at any depth. Use it for compromise or misuse.
- **Fixed once written.** A grant's `assignee`, `assigneeKind`, `provenance.grantedBy`,
  `provenance.grantedAt` and `derivedFrom` never change: a re-put that changes them is refused, and a
  different holder is a new grant. A derived grant may then only narrow (`widening-refused` otherwise),
  whether or not its ancestors have ended; root grants are the app's to change. Every change to an existing
  grant carries `provenance.revisedBy` and `revisedAt`, set by the host from the authenticated actor. A revoked grant is final. A hard delete removes only a grant that is
  neither revoked nor anybody's parent, and a new grant cannot take an id other grants name as their parent.
  Dates are ISO instants with `Z` or an offset.

**Hosts must set `provenance.grantedBy` from the authenticated actor**, never from client input: the
package cannot tell a WebID from another IRI. **Decision records are server-side**: they name grants, holders
and the reasons access failed (`delegations`, `unresolvedConditions`), so do not return them to clients
unfiltered.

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
