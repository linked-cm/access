---
summary: Follow-ups left by the delegation, holder-check and write fixes (report 002) — package-stored or credential-backed holdings, a delegate action, the requester side, management by position, and the SPARQL paths that are still two requests.
packages: ["@linked.cm/access"]
---

# 002 · Access fixes follow-ups

Found during [report 002](../reports/002-access-fixes.md). None blocks the release.

- [ ] **Holdings stored by the package (only if a consumer has no org model).** Today memberships and
  posts come from the app through the holding resolver (plan 003). If the package ever stores them, use
  `@_linked/org` `Membership` with `org:memberDuring` and PROV-O for issuer and invalidation, not new
  `cnacl` terms. That adds the `@_linked/org` dependency, and the issuer check (`grants.manage` on the
  instance) would then be the package's.
- [ ] **Holdings backed by verifiable credentials.** A holding proven by a credential, verified against its
  issuer and status list, with the evidence and its expiry on the decision. It would be
  one more resolver source; records from apps stay trusted as the app's word.
- [ ] **A `delegate` action.** Some access models list `delegate` as an action; this contract instead
  makes delegation a property of the parent (`delegation.delegable` + attenuation), which the holder check
  relies on. Adding `delegate` to the closed vocabulary (for example, required on the delegator's own grant)
  is an owner decision.
- [ ] **Requester side.** The evaluator still takes the actor's memberships from the host
  (`PermissionContext.memberships`). Deriving them from holdings would give one source for both sides; it
  changes who resolves roles.
- [ ] **A mapping for a future cryptographic store.** Role IRIs as `urn:` non-actors, and keeping
  membership graphs separate from where they are written.
- [ ] **Grants someone gave stay manageable by whoever holds the position next.** When B leaves a
  position, the grants B gave before then stay valid, but nobody inherits the right to manage them.
  Grants now say what their assignee is (`assigneeKind`), and a post's holders come from the app's
  records (plan 003), which is the base for this. What is missing is the management side: letting the
  post's current holder manage what earlier holders gave.
- [ ] **SPARQL: put and the version bump are two requests.** On a transactional store they are one
  transaction. On SPARQL they are two updates, because the DSL writes one shape per request. So a
  failure between them leaves the grant written and the version unmoved, and two writers that read
  the same version both write N+1. Fixing it needs one multi-shape update (a raw SPARQL update or a
  core feature), or a version stored as a number with an atomic increment (a stored-format change).
- [ ] **SPARQL: hard delete, and reuse of an id, check before they write.** `revoke()` reads the grant
  (revoked?) and its descendants, then deletes, and `put()` of a new id reads whether other grants name
  it as their parent, then writes. A DSL delete or upsert cannot carry those conditions. A grant derived
  between the check and the delete is orphaned (it then evaluates as void, so it fails closed). On a
  transactional store each is one transaction. Both read descendants through the `derivedFromGrant` edge,
  which 0.2.0 puts could strip (see the next item).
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
