---
"@linked.cm/access": patch
---

Replace the unsafe single-holder `membershipHolder` cache in `DelegationChecker` with an optional reverse `HoldingResolver.forAssignee` lookup, fixing cross-grant and timestamp-transfer `self-derived` bypasses while keeping holding lookups linear across long chains and many memberships, groups, or unheld IDs. Enforce boolean `selfAssigned` validation in `membershipHeldBy` and honor `grantedAt` for legacy `self-derived` checks.
