---
"@linked.cm/access": minor
---

Security review fixes and optional boundary overlap oracle:

- **Upstream self-derivation:** Prevent unrelated memberships from triggering false upstream blocks when no `HoldingResolver` is configured, while closing the legacy `assigneeKind: undefined` membership self-derived bypass and checking `membershipHeldBy` at both `at` and `grantedAt`.
- **Optional `ContainmentOracle.mayOverlap`:** Keep boundary-limited `prohibit` grants strict fail-closed by default on non-instance requests, while allowing hosts to provide `mayOverlap(boundaryIri, target, via?)` returning `false` for proven-disjoint targets.
- **Role condition & cache key:** Fail closed on unrecognized role names (fixing `-1 >= -1` rank comparison) and include non-empty canonicalized memberships in `decisionCacheKey`.
