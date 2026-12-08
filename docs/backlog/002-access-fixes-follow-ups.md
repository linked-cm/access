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
- [ ] **`applyTemplate` can be half applied.** It writes the template grant, then each refinement. When a
  later put is refused (a bad refinement, a stale `now`), the earlier ones have landed. Validate every
  grant first, then write; on a transactional store, one transaction.
- [ ] **`grantHistoryForProject` matches a workspace by prefix without a separator.** A project under
  `…/workspace/acme-evil/…` lists the grants of workspace `…/workspace/acme`. `selectorContains` appends
  `/`; the history view should use the same test. It is a view, not enforcement.
- [ ] **Views called without `holdings` list nothing where the evaluator allows.** `effectiveAccessForActor`
  and `subjectsForTarget` take the holding resolver per call. Without it, a grant derived from a role-,
  post-, membership- or group-held parent is left out (fail closed), while an evaluator that has the
  resolver permits. The views could take the resolver from the repository's options.
- [ ] **Key order and instant spelling count as changes.** `derivedFrom` is compared as written, so the
  same value with its keys in another order is `derivation-changed`, and the same instant spelled
  differently (`…:00Z` for `…:00.000Z`) is `immutable-changed`. Both fail closed. Compare `derivedFrom` by
  field and immutable instants by time.
- [ ] **A revision stamp ahead of the clock holds earlier-dated revisions back, for at most the skew.** A
  `revisedAt` up to 5 minutes ahead of the repository's clock is accepted (hosts' clocks differ). Until
  the clock reaches it, a revision stamped "now" is earlier than the stored one and is refused
  (`revision-unattributed`). It ends by itself after at most `CLOCK_SKEW_MS`, and only someone who can
  already write the grant can cause it. The same happens when a host's clock steps back. Closing it
  means a smaller allowance for `revisedAt`, or a per-grant revision counter (a contract change).
- [ ] **Backdating inside the skew window.** `put()` checks the delegator's holding at the repository's
  clock, and evaluation reads it at the grant's `grantedAt`, which may be up to 5 minutes earlier. A
  holding that changed inside that window (a proper one ended, a self-assigned one began) can still be
  dated to the earlier side. Checking the holding at both instants on write, or flagging by the later
  one, would close it.
- [ ] **A dedicated import method for historical grants.** `put()` refuses a new grant whose `grantedAt`
  is not near the clock, and a grant cannot be created already revised or already revoked with past
  dates. A seed replays history under an injected clock (create, then revise, then revoke, moving the
  clock each time). An explicit, separately authorized import that writes a record as it was would
  replace that.
- [ ] **SPARQL (not proven either way): a read-back that does not match re-decides on another writer's
  state.** After a conditional update, the repository reads the payload back and, when it differs, runs
  the decision again on what it finds. Whether that can accept a write decided against a state that is
  gone again by the time it lands needs a test on a real store with three writers.
- [ ] **SPARQL (not proven either way): stale triples on a real store.** Whether the conditional
  `DELETE … INSERT … WHERE` can leave values of an optional or multi-valued property behind (old
  `validFrom`/`validUntil`, actions) when the grant changes shape between the read and the write needs a
  run against Fuseki.
- [ ] **No tolerant reads, no repair tool (out by the owner's direction: 0.3.0 assumes a clean store).**
  Recorded so the behaviour is known: one stored grant that breaks the contract makes
  `LinkedPolicyRepository.allGrants()` throw `AccessContractError`, and with it the views
  (`subjectsForTarget`, `grantHistoryForProject`), `previewTemplateApplication` and `applyTemplate`;
  evaluation for the same assignee throws as well, and the grant cannot be revoked or deleted through
  the repository. `fromSnapshot` refuses the whole snapshot. If real data ever exists, a tool that lists
  and repairs such records comes first.
- [ ] **Template ids can be squatted.** Template grant ids are deterministic
  (`urn:cn:access:grant:template:<scope>:<assignee>`), and a delegate who can call `put()` with an id of
  their choice can take one first: a derived grant under the id a later `applyTemplate` for that scope
  and assignee will use. The application is then a "replace" of a grant it did not create, which `put()` refuses
  (its `derivedFrom` would change), so the template cannot be applied until someone deals with the squatter. Hosts
  should not let delegates choose ids; the package could reserve the template id space for root grants.
- [ ] **SPARQL race behaviour is unverified on a real store.** The concurrency tests in the unit suite
  run on the transactional in-memory dataset. The conditional-update path (read, `DELETE … INSERT …
  WHERE`, read back, retry) was last run against Fuseki before the adversarial rounds; the Fuseki suite
  needs a run with the current rules.
- [ ] **A stored `grantedAt` that is not a date at all.** The contract only requires `grantedAt` to be
  present on read. A record whose `grantedAt` does not parse can never be revised (`revisedAt` cannot be
  compared with it) and never passes the "granted while the parent was in force" check. Requiring an
  instant in `assertAccessGrant` would turn it into a read error like every other malformed field.
- [ ] **The `legacy` path (grants without `assigneeKind`) is compatibility for 0.2.x data.** With a clean
  store nothing writes such a grant: `put()` refuses a new one. The looser holder check, the `legacy`
  flag on decisions and "a kind may be added later" could all go, and `assigneeKind` become required in
  the contract.
