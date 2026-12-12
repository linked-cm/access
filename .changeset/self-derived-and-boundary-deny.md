---
"@linked.cm/access": minor
---

Close the holes from the 2026-12-12 reviews. Stricter: see "Upgrading to 0.4.0" in the README.

- A plain revocation removes the holder's access, whatever they derived. A derived grant counts for nobody who already held a link above it, at any depth: a self-copy, a round trip (B→C→B) and a copy to a membership an upstream person holds are void. `put()` refuses them, and nobody derives from what came back to them. The actor is resolved through its WebID, its presented memberships and the holding records, never by comparing names. What a holder gave to others still stands (B→C→E survives).
- A boundary-limited `prohibit` denies class-, project- and workspace-wide requests (unresolved there). Resolvers receive the grant's effect as an optional third argument; calling the boundary resolver directly on a wide target without it now throws (unresolved).
- A `role` condition counts only a membership whose `scope` contains the requested target. A membership without a scope no longer counts.
- The management views apply validity windows and the same chain rule as decisions (`subjectsForTarget` and `effectiveAccessForActor` agree), and a workspace's history no longer matches a workspace whose IRI merely starts the same.
