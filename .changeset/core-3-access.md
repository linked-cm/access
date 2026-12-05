---
"@linked.cm/access": minor
---

Runs on `@_linked/core` 3 and `@_linked/server-utils` 2.

- The `cnacl` ontology registers through `src/ontologies/index.ts` (`registerOntologies`), declared in package.json `"linkedOntologies"`; its Turtle data (`data/cnacl.ttl`) states the suggested prefix `cnacl` and the namespace `https://data.create.now/access#`. The namespace, every term IRI and the `@_linked/access` package identity (so every shape IRI) are unchanged; stored grants read the same.
- **The root entry now imports the ontology index**, so `@linked.cm/access` loads `@_linked/core` and registers the package's ontology. It still registers no shapes and does not load server-utils; the storage layer stays behind `@linked.cm/access/storage`.
- `@linked.cm/access/ontologies/cnacl`: terms are `{id}` objects; `loadData`, `ns` and `_self` are removed (use the terms, the `cnacl` object, or `createNameSpace('https://data.create.now/access#')` from `@_linked/core/utils/NameSpace`). `data/cnacl.json` is replaced by `data/cnacl.ttl`.
