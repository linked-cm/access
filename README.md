# @linked.cm/access

Access contracts for LINKED apps: ODRL-based grants, selectors and conditions, a portable authorization
evaluator, and a Linked Query policy repository.

```ts
// Contracts, evaluator, resolvers, templates — no shape registration (core loads only to register cnacl).
import { AccessEvaluator, assertActionName } from '@linked.cm/access';

// Server side: the grant shapes and the Linked Query policy repository.
import '@linked.cm/access/storage';
```

- The root entry registers the `cnacl` ontology (`src/ontologies/index.ts`, the standard package layout), so it
  loads `@_linked/core`; it still registers no shapes and never loads server-utils, so capability manifests and
  frontend bundles can import the contracts without the storage layer.
- `storage` registers the shapes (`shapes/index`, which also registers the `cnacl` ontology) and exports the Linked Query policy repository.
- Grants are stored as `cnacl:AccessGrant` (`https://data.create.now/access#`; its Turtle data suggests the prefix
  `cnacl`, and `linked prefixes` in an app adds it). The shapes keep their
  `@_linked/access` package identity (`https://id.create.now/access/`), so data written by Create Now and Serve
  is read unchanged.

## Status

Extracted with its history from `Semantu/create-now` (`packages/access`) on 2026-09-30. Staged in linked-cm
(npm scope `@linked.cm`) pending René's review; it moves to linked-fw as `@_linked/access` once approved.

## Develop

```sh
npm install
npm run build
npm test
```
