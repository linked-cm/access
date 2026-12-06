---
summary: Follow-ups left by the delegation and write fixes (report 002) — who may derive from a membership-held grant, management by position, and the SPARQL paths that are still two requests.
packages: ["@linked.cm/access"]
---

# 002 · Access fixes follow-ups

Found during [report 002](../reports/002-access-fixes.md). None blocks the release.

- [ ] **Only the parent's holder may derive from it (open: owner decision).** A derived grant should
  count only if `provenance.grantedBy` is the parent's holder. The package cannot check that today. It
  cannot tell a WebID from a membership IRI, since both are plain IRIs in `assignee`. It has no
  membership→person resolution: the evaluator sees only the requester's memberships, which the host
  resolves (`PermissionContext.memberships`). Options:
  1. A host-supplied holder resolver (like condition resolvers): `isHolder(assignee, webId, at)`.
     The evaluator and `put()` use it; when it is unregistered or fails, derived grants of
     membership-held parents fail closed.
  2. Put the assignee's kind in the contract (for example `assigneeKind: 'agent' | 'membership'`),
     check `grantedBy === assignee` for agents, and use option 1 for memberships.
  3. Allow delegation only from grants assigned to a WebID (`delegable` requires an agent assignee).
     That is simple, but it excludes the position case the owner cares about.

  First question: is the delegator's membership something the host can attest at write time
  (`put()` runs server side), or must evaluation re-check it?
- [ ] **Grants someone gave stay manageable by whoever holds the position next.** When B leaves a
  position, the grants B gave before then stay valid, but nobody inherits the right to manage them.
  Grants carry no position link: `provenance.grantedBy` is a WebID and `provenance.basis` a free
  string. Management by position needs grants (or their provenance) tied to a position. This is a
  design item and it changes the contract; it is related to the item above.
- [ ] **SPARQL: put and the version bump are two requests.** On a transactional store they are one
  transaction. On SPARQL they are two updates, because the DSL writes one shape per request. So a
  failure between them leaves the grant written and the version unmoved, and two writers that read
  the same version both write N+1. Fixing it needs one multi-shape update (a raw SPARQL update or a
  core feature), or a version stored as a number with an atomic increment (a stored-format change).
- [ ] **SPARQL: hard delete checks and deletes in two requests.** Liveness lives in the payload JSON
  (revocation) and in `validUntil`, which one DSL delete cannot test. A grant derived between the
  check and the delete is orphaned. It then evaluates as void, so it fails closed. On a transactional
  store the check and the delete are one transaction.
- [ ] **SPARQL: a brand-new grant id is written unconditionally.** An existing grant is
  compare-and-set on its payload. A new id is an upsert followed by a read-back. Two writers creating
  the same new id while a third revokes it in between could lose that revocation. Template ids make
  this unlikely (`:rN` generations). Closing it needs an "insert if absent" write.
- [ ] **Edges stripped under 0.2.0.** `revoke()` finds descendants through `derivedFromGrant` edges. A
  derived grant whose edge was stripped by a 0.2.0 put (and not put since) is not seen, so its parent
  can be deleted. The grant then fails closed (void). Re-putting each derived grant restores its edge.
  A one-time repair job could do it for a whole store.
- [ ] **A widened revocation is not attributed.** Widening a plain revocation to `includeDelegated`
  keeps the original who/when, because a grant holds one revocation. A revocation history would need a
  contract change.
- [ ] **The explainability views still ignore validity windows** and use the wall clock.
  `effectiveAccessForActor` and `subjectsForTarget` drop revoked grants and broken chains, but still
  list a grant outside its window. They also do not evaluate conditions, since they have no request.
