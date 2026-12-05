---
"@linked.cm/access": minor
---

Runs on `@_linked/core` 3 and `@_linked/server-utils` 2.

- The `cnacl` ontology registers through `src/ontologies/index.ts` (`registerOntologies`), declared in package.json `"linkedOntologies"`; its Turtle data (`data/cnacl.ttl`) states the suggested prefix `cnacl` and the namespace `https://data.create.now/access#`. The namespace, every term IRI and the `@_linked/access` package identity (so every shape IRI) are unchanged; stored grants read the same.
- **The root entry now imports the ontology index**, so `@linked.cm/access` loads `@_linked/core` and registers the package's ontology. It still registers no shapes and does not load server-utils; the storage layer stays behind `@linked.cm/access/storage`.
- **The `cnacl` prefix is no longer registered on load** (core 3: packages register no prefixes; the ontology only suggests `cnacl` through its vann data). Code that expands `'cnacl:X'` strings needs `cnacl` in its app's prefix map (`linked prefixes` adds it to `linked.app.json`) or must use full IRIs; otherwise core 3 throws `UnknownPrefixError`.
- The shapes module (`shapes/AccessGrantEntity`) imports the ontology index too, so the storage entry and deep imports such as `repository/linkedPolicyRepository` register `cnacl` as they did before.
- `@linked.cm/access/ontologies/cnacl`: terms are `{id}` objects; `loadData`, `ns` and `_self` are removed (use the terms, the `cnacl` object, or `createNameSpace('https://data.create.now/access#')` from `@_linked/core/utils/NameSpace`). `data/cnacl.json` is replaced by `data/cnacl.ttl`.
