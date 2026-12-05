/**
 * The STORAGE entry — shape registration and the Linked Query repository.
 * Kept out of the root barrel so pure-contract consumers (capability
 * manifests, frontend bundles) never drag shape registration or server-utils
 * in transitively (the root barrel loads core only to register the cnacl
 * ontology); server-side consumers import `@linked.cm/access/storage` (or the
 * deep subpaths). This file is also a
 * compilation entry (tsconfig `files`), which is what keeps these modules in
 * `lib/` at all — the build prunes anything unreachable from an entry.
 */
import './shapes/index.js';
export * from './repository/grantMapping.js';
export * from './repository/linkedPolicyRepository.js';
export * from './shapes/AccessGrantEntity.js';
