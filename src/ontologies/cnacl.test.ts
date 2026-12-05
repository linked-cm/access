/**
 * Stored grants and the policy registry are typed and keyed with these IRIs:
 * they must read the same on every core version (no migration). The term list
 * and the IRIs below are the pre-core-3 values, written out on purpose.
 */
import { describe, expect, it } from '@jest/globals';
import { readFileSync } from 'node:fs';
import { getRegisteredOntologies } from '@_linked/core/utils/Package';
import { CNACL } from '../contracts/access.js';
import * as terms from './cnacl.js';
import { cnacl } from './cnacl.js';
import './index.js';

const NAMESPACE = 'https://data.create.now/access#';

const PRE_UPGRADE_IRIS: Record<string, string> = {
  AccessGrant: 'https://data.create.now/access#AccessGrant',
  PolicyRegistry: 'https://data.create.now/access#PolicyRegistry',
  assignee: 'https://data.create.now/access#assignee',
  effect: 'https://data.create.now/access#effect',
  action: 'https://data.create.now/access#action',
  targetKey: 'https://data.create.now/access#targetKey',
  validFrom: 'https://data.create.now/access#validFrom',
  validUntil: 'https://data.create.now/access#validUntil',
  derivedFromGrant: 'https://data.create.now/access#derivedFromGrant',
  payload: 'https://data.create.now/access#payload',
  version: 'https://data.create.now/access#version',
};

describe('cnacl ontology', () => {
  it('keeps the namespace equal to the contract constant', () => {
    expect(CNACL).toBe(NAMESPACE);
  });

  it('keeps every term IRI unchanged', () => {
    expect(Object.fromEntries(Object.entries(cnacl).map(([name, term]) => [name, term.id]))).toEqual(
      PRE_UPGRADE_IRIS,
    );
    for (const [name, iri] of Object.entries(PRE_UPGRADE_IRIS)) {
      expect(iri.startsWith(CNACL)).toBe(true);
      expect((terms as Record<string, unknown>)[name]).toEqual({ id: iri });
    }
  });

  it('states its suggested prefix and namespace in its Turtle data (vann)', () => {
    const ttl = readFileSync(new URL('../data/cnacl.ttl', import.meta.url), 'utf8').replace(/\s+/g, ' ');
    expect(ttl).toContain('@prefix vann: <http://purl.org/vocab/vann/> .');
    expect(ttl).toContain(`<${NAMESPACE}> a owl:Ontology ;`);
    expect(ttl).toContain('vann:preferredNamespacePrefix "cnacl"');
    expect(ttl).toContain(`vann:preferredNamespaceUri "${NAMESPACE}"`);
  });

  it('registers under the @_linked/access package identity with the suggested prefix cnacl', () => {
    const registration = getRegisteredOntologies().find((entry) => entry.namespace === NAMESPACE);
    expect(registration).toMatchObject({
      packageName: '@_linked/access',
      name: 'cnacl',
      suggestedPrefix: 'cnacl',
      files: ['../data/cnacl.ttl'],
    });
  });
});
