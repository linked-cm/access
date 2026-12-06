---
"@linked.cm/access": minor
---

Delegation, hard delete and `put()` fixes. **Read before upgrading: the default for delegated grants changes.**

- **Delegated grants stand on their own.** Until now a derived grant stopped evaluating when its direct
  parent was revoked or expired: a manager losing a position stripped what they had granted to people
  whose own position had not changed, while revoking a grant two levels up left the grandchild in force.
  Now a parent that ends no longer voids what it gave. Its record still bounds every derived grant
  (delegable, depth, actions, target, `until`, not in force before the parent's `from`), checked along
  the whole chain up to the root, so a broken link anywhere voids everything below it, and a cycle
  never grants anything.
- **`includeDelegated` voids the whole chain.** `revokeGrantAsEvent(repo, id, { revokedBy, revokedAt, includeDelegated: true })`
  (and `includeDelegated` on the management API's `revokeGrant` input) voids every grant derived from it,
  at any depth: use it for compromise or misuse. It is recorded on the grant's `revocation`. Revoking an
  already revoked grant with it widens the revocation and keeps the original who/when.
- **Hard delete refuses to orphan.** `revoke(grantId)` on either repository throws `DelegatedGrantsError`
  (with the dependent grant ids) instead of deleting a grant that live derived grants depend on. Revoke
  it as an event instead. A grant with nothing live below it deletes as before.
- **New exports:** `delegationHolds` (the chain check the evaluator runs; the explainability views now
  use it too), `liveDelegatedGrantIds`, `DelegatedGrantsError`, the `AccessRevocation` type.
- **`LinkedPolicyRepository.put()` keeps links.** It deleted and re-created the grant, and the delete
  removed every link pointing at it, so re-putting or revoking a parent stripped the
  `cnacl:derivedFromGrant` edge of its derived grants. It is now one upsert, which leaves those links
  alone. Edges already lost are not restored; they are written again the next time each derived grant
  is put. Payloads were never affected, and evaluation reads them.
- **`put()` is atomic.** One update instead of a delete and a create: a failed or concurrent put no
  longer leaves a grant missing or with several payloads. The policy version bump is one upsert too.

Stored data needs no migration: namespace, term and shape IRIs are unchanged, and grants written by
0.2.x read as before.
