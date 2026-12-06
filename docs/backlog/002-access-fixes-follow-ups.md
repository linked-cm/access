---
summary: Follow-ups left by the delegation and put() fixes (report 002) — management by position, the version counter race, hard-delete and depth semantics.
packages: ["@linked.cm/access"]
---

# 002 · Access fixes follow-ups

Found during [report 002](../reports/002-access-fixes.md). None blocks the release.

- [ ] **Grants someone gave stay manageable by whoever holds the position next.** When B leaves a
  position, the grants B gave stay valid (by design), but nobody inherits the right to manage them.
  Grants carry no position link: `provenance.grantedBy` is a WebID and `provenance.basis` a free
  string. Management by position needs grants (or their provenance) tied to a position, for example a
  membership or role IRI the management API can check. Design item; changes the contract.
  First question: is the position the membership IRI the grant was given under, or a separate role node?
- [ ] **Policy version can lose a bump under concurrent writers.** `bumpVersion` reads N and upserts
  N+1, so two writers that read the same N both write N+1, and a client that cached under N+1 after
  the first write misses the second. An atomic increment needs the version stored as a number
  (today a string literal), so it is a stored-format change. Options: an integer literal with an
  expression update plus a one-time rewrite of the registry node, or a version derived from a
  monotonic timestamp. Home: this repo.
- [ ] **Hard delete check and delete are two steps.** `LinkedPolicyRepository.revoke` checks for live
  derived grants, then deletes; a grant derived in between would be orphaned (it then evaluates as
  void, failing closed). It also reads every grant to find descendants. If deletes become frequent,
  query the `derivedFromGrant` edge (reliable for grants put since this release) and do both in one
  update.
- [ ] **`maxDepth` binds one link, not the subtree.** Each link compares the child's depth with its
  own parent's `maxDepth`; an ancestor's `maxDepth` does not bound grandchildren, and a delegate may
  give its own children a larger `maxDepth` than it received. Whether an ancestor's `maxDepth`
  should cap the whole subtree is an owner decision (it changes what existing grants allow).
- [ ] **A widened revocation is not attributed.** Revoking a plainly revoked grant again with
  `includeDelegated` keeps the original who/when and adds the scope; who widened it is not recorded,
  because a grant holds one revocation. A revocation history would need a contract change.
- [ ] **The explainability views still ignore validity windows.** `effectiveAccessForActor` and
  `subjectsForTarget` drop revoked grants and broken delegation chains, but still list grants
  outside their validity window, which the evaluator ignores. They also use the wall clock, not an
  injected one.
