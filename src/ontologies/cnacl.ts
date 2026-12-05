/**
 * cnacl — the CN access-control vocabulary (plan-029 T7 decision 1: ODRL rules
 * + CN selector extensions live under this namespace). The namespace matches
 * `CNACL` in contracts/access.ts exactly; the two must never drift.
 *
 * Hand-written (`"generated": false` in package.json `linkedOntologies`): each
 * term is an `{id}` literal. `./index.ts` registers the ontology with its data,
 * `../data/cnacl.ttl`, which states the suggested prefix `cnacl`.
 */

// classes
export const AccessGrant = {id: 'https://data.create.now/access#AccessGrant'};
export const PolicyRegistry = {id: 'https://data.create.now/access#PolicyRegistry'};

// queryable grant fields (the rest of the grant rides in `payload`)
export const assignee = {id: 'https://data.create.now/access#assignee'};
export const effect = {id: 'https://data.create.now/access#effect'};
export const action = {id: 'https://data.create.now/access#action'};
export const targetKey = {id: 'https://data.create.now/access#targetKey'};
export const validFrom = {id: 'https://data.create.now/access#validFrom'};
export const validUntil = {id: 'https://data.create.now/access#validUntil'};
export const derivedFromGrant = {id: 'https://data.create.now/access#derivedFromGrant'};
export const payload = {id: 'https://data.create.now/access#payload'};

// registry
export const version = {id: 'https://data.create.now/access#version'};

export const cnacl = {
  AccessGrant,
  PolicyRegistry,
  assignee,
  effect,
  action,
  targetKey,
  validFrom,
  validUntil,
  derivedFromGrant,
  payload,
  version,
};
