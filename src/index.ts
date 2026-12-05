import './ontologies/index.js';
export * from './contracts/access.js';
export * from './evaluator/policyRepository.js';
export * from './evaluator/evaluator.js';
export * from './resolvers/boundary.js';
// The first import registers the cnacl ontology (the standard package layout:
// `linked build` requires the entry to import `./ontologies/index.js`), so the
// root barrel loads @_linked/core and the package registration. The storage
// layer (shapes + Linked Query repository) is still deliberately NOT
// re-exported here: pure-contract consumers (capability manifests, frontend
// bundles) never register shapes or pull in server-utils. Storage consumers
// import `@linked.cm/access/storage` (or its deep subpaths).
export * from './templates/grantTemplates.js';
export * from './queries/effectiveAccess.js';
export * from './management.js';
