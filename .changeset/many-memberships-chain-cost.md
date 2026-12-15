---
"@linked.cm/access": patch
---

Replace the unsafe single-holder `membershipHolder` cache in `DelegationChecker` with an optional reverse `HoldingResolver.forAssignee` lookup, fixing cross-grant and timestamp-transfer `self-derived` bypasses while keeping holding lookups linear (`O(L + M)`) across long chains and many memberships, groups, or unheld IDs. Without `forAssignee`, forward-only resolvers run `O(L²)` on deep membership chains and `O(M × L)` on presented memberships, so hosts should wire `forAssignee` to retain linear cost. Fail closed on non-array holding resolver returns and guard legacy (`assigneeKind: undefined`) `self-derived` chains.
