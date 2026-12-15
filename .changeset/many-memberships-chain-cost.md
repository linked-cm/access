---
"@linked.cm/access": patch
---

Check whether the acting principal holds a presented membership before scanning upstream chain holders in `DelegationChecker.isUpstream`, keeping holding lookups linear when an actor holds many unrelated memberships.
