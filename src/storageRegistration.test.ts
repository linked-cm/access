/**
 * A server that imports only the storage entry (as the README says) must still
 * get the cnacl ontology registered, as it did under core 2. This file imports
 * nothing else from the package, so the root entry's registration cannot mask
 * a missing one (jest gives each test file its own module registry).
 */
import { describe, expect, it } from '@jest/globals';
import { getRegisteredOntologies } from '@_linked/core/utils/Package';
import './storage.js';

describe('storage entry', () => {
  it('registers the cnacl ontology under the @_linked/access identity', () => {
    expect(
      getRegisteredOntologies().filter((entry) => entry.namespace === 'https://data.create.now/access#'),
    ).toEqual([
      expect.objectContaining({ packageName: '@_linked/access', name: 'cnacl', suggestedPrefix: 'cnacl' }),
    ]);
  });
});
