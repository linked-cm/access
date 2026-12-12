---
"@linked.cm/access": patch
---

Close two holes from the 2026-12-12 review.

- A plain revocation now removes the holder's access even when they derived a grant for themselves. A derived grant never counts for the person who derived it (whatever it is assigned to), nobody derives from a grant they derived, and `put()` refuses a derived grant to its own `grantedBy`. Stored ones hold nothing and show as `self-derived` in `delegations`. Grants a holder gave to others still stand.
- A boundary-limited `prohibit` now denies class-, project- and workspace-wide requests (the condition is unresolved there), instead of letting them through. Resolvers receive the grant's effect as an optional third argument; a boundary-limited `permit` is unchanged.
- The management views list only grants in force now (validity windows apply), drop what the actor derived, as decisions do, and a workspace's history no longer matches a workspace whose IRI merely starts the same.
- No role is global: a `role` condition is satisfied only by a membership whose `scope` contains the requested target. A role held in another organization or project no longer satisfies it.
