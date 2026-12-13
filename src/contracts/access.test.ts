/**
 * Contract tests (plan-029 T7): every consumer compiles against and round-trips
 * through this one contract; the validators reject exactly what the plan says
 * they must.
 */
import { describe, expect, it } from '@jest/globals';
import {
  ACTION_NAMES, type AccessGrant, AccessContractError, type AccessSelector,
  assertAccessGrant, canonicalSelector, decisionCacheKey, deserializeGrant, serializeGrant, cacheExpiry,
} from './access.js';

const base = (): AccessGrant => ({
  id: 'urn:grant:1',
  effect: 'permit',
  assignee: 'https://webid.email/id/u1',
  actions: ['documents.read'],
  target: { kind: 'project', projectId: 'urn:project:1' },
  conditions: [{ kind: 'role', role: 'member' }],
  provenance: { grantedBy: 'https://webid.email/id/owner', grantedAt: '2026-08-19T00:00:00.000Z', basis: 'urn:membership:1' },
  policyVersion: 3,
});

describe('selector serialization', () => {
  const selectors: AccessSelector[] = [
    { kind: 'workspace', workspaceId: 'urn:ws:1' },
    { kind: 'project', projectId: 'urn:project:1' },
    { kind: 'capability', projectId: 'urn:project:1', capability: 'documents' },
    { kind: 'class', projectId: 'urn:project:1', classIri: 'https://x/Product' },
    { kind: 'instance', projectId: 'urn:project:1', instanceIri: 'https://x/product/1' },
    { kind: 'property', projectId: 'urn:project:1', classIri: 'https://x/Product', propertyIri: 'https://x/sku' },
  ];

  it.each(selectors.map((selector) => [selector.kind, selector] as const))('round-trips a %s selector inside a grant', (_kind, selector) => {
    const grant = { ...base(), target: selector };
    expect(deserializeGrant(serializeGrant(grant))).toEqual(grant);
  });

  it('canonical form is stable and distinct per kind', () => {
    const keys = selectors.map(canonicalSelector);
    expect(new Set(keys).size).toBe(selectors.length);
  });

  it('rejects a selector missing its required field', () => {
    const grant = { ...base(), target: { kind: 'property', projectId: 'p', classIri: 'c' } as never };
    expect(() => assertAccessGrant(grant)).toThrow(AccessContractError);
  });
});

describe('delegation and validity', () => {
  it('rejects delegation without attenuation bounds', () => {
    const grant = { ...base(), delegation: { delegable: true } };
    expect(() => assertAccessGrant(grant)).toThrow(/attenuation bounds/);
  });

  it('rejects attenuation broader than the grant itself', () => {
    const grant = { ...base(), delegation: { delegable: true, attenuation: { actions: ['documents.commit'], maxDepth: 1 } } } as AccessGrant;
    expect(() => assertAccessGrant(grant)).toThrow(/exceeds the grant/);
  });

  it('accepts bounded delegation', () => {
    const grant = { ...base(), delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth: 2 } } } as AccessGrant;
    expect(() => assertAccessGrant(grant)).not.toThrow();
  });

  it('rejects an inverted validity window', () => {
    const grant = { ...base(), validity: { from: '2026-09-01T00:00:00.000Z', until: '2026-08-01T00:00:00.000Z' } };
    expect(() => assertAccessGrant(grant)).toThrow(/precede/);
  });

  it('rejects non-ISO validity bounds', () => {
    const grant = { ...base(), validity: { from: 'next tuesday' } };
    expect(() => assertAccessGrant(grant)).toThrow(/ISO/);
  });
});

describe('actions', () => {
  it('the vocabulary is closed', () => {
    const grant = { ...base(), actions: ['documents.hack'] as never };
    expect(() => assertAccessGrant(grant)).toThrow(/Unknown action/);
  });

  it('every declared action name validates', () => {
    for (const action of ACTION_NAMES) {
      expect(() => assertAccessGrant({ ...base(), actions: [action] })).not.toThrow();
    }
  });
});

describe('decision & cache contract', () => {
  it('cache keys carry actor, action, canonical target and policy version', () => {
    const key = decisionCacheKey({
      context: { actorWebId: 'https://webid.email/id/u1', memberships: [], capabilityActivations: [] },
      action: 'documents.read',
      target: { kind: 'project', projectId: 'urn:project:1' },
    }, 7);
    expect(key).toBe('https://webid.email/id/u1|documents.read|project:urn:project:1|7');

    const orgA = decisionCacheKey({
      context: { actorWebId: 'https://webid.email/id/u1', memberships: [{ id: 'm1', role: 'admin', scope: { kind: 'project', projectId: 'urn:project:a' } }], capabilityActivations: [] },
      action: 'documents.read',
      target: { kind: 'project', projectId: 'urn:project:1' },
    }, 7);
    const orgB = decisionCacheKey({
      context: { actorWebId: 'https://webid.email/id/u1', memberships: [{ id: 'm2', role: 'viewer', scope: { kind: 'project', projectId: 'urn:project:b' } }], capabilityActivations: [] },
      action: 'documents.read',
      target: { kind: 'project', projectId: 'urn:project:1' },
    }, 7);
    expect(orgA).not.toBe(orgB);
    expect(orgA).not.toBe(key);
  });

  it('cache expiry is the earliest future validity bound', () => {
    const now = '2026-08-19T00:00:00.000Z';
    const grants = [
      { ...base(), validity: { until: '2026-08-21T00:00:00.000Z' } },
      { ...base(), id: 'urn:grant:2', validity: { until: '2026-08-20T00:00:00.000Z' } },
      { ...base(), id: 'urn:grant:3' },
    ];
    expect(cacheExpiry(grants, now)).toBe('2026-08-20T00:00:00.000Z');
  });

  it('compares instants as times, not strings: an offset that sorts earlier as text still bounds the entry', () => {
    const now = '2026-10-01T21:00:00.000Z';
    // 20:00 at -10:00 is 06:00 UTC the next day: after `now`, though the string sorts before it.
    const offset = { ...base(), validity: { until: '2026-10-01T20:00:00-10:00' } };
    expect(cacheExpiry([offset], now)).toBe('2026-10-01T20:00:00-10:00');
    // The earliest by time wins, whatever its spelling; a bound already passed does not count.
    const sooner = { ...base(), id: 'urn:grant:2', validity: { until: '2026-10-02T03:00:00.000Z' } };
    const passed = { ...base(), id: 'urn:grant:3', validity: { until: '2026-10-01T23:00:00+03:00' } };
    expect(cacheExpiry([offset, sooner, passed], now)).toBe('2026-10-02T03:00:00.000Z');
    expect(cacheExpiry([passed, { ...base(), id: 'urn:grant:4' }], now)).toBeUndefined();
  });

  it('fails closed on a date it cannot read: the entry expires at once', () => {
    const now = '2026-10-01T21:00:00.000Z';
    const fine = { ...base(), validity: { until: '2026-12-01T00:00:00.000Z' } };
    const unreadable = { ...base(), id: 'urn:grant:2', validity: { until: 'next week' } };
    expect(cacheExpiry([fine, unreadable], now)).toBe(now);
    expect(cacheExpiry([fine], 'not a date')).toBe('not a date');
    // Control.
    expect(cacheExpiry([fine], now)).toBe('2026-12-01T00:00:00.000Z');
  });
});

describe('strict shapes', () => {
  const delegableWith = (maxDepth: unknown) => ({ ...base(), delegation: { delegable: true, attenuation: { actions: ['documents.read'], maxDepth } } });

  it('maxDepth is an integer >= 1', () => {
    for (const bad of ['x', '2', {}, Number.NaN, Number.POSITIVE_INFINITY, 1.5, 0, -1, null, undefined]) {
      expect(() => assertAccessGrant(delegableWith(bad))).toThrow(/integer maxDepth/);
    }
    for (const good of [1, 2, 256]) expect(() => assertAccessGrant(delegableWith(good))).not.toThrow();
  });

  it('conditions is a list, delegable a boolean, assignee a string', () => {
    const { conditions: _conditions, ...withoutConditions } = base();
    expect(() => assertAccessGrant(withoutConditions)).toThrow(/conditions must be an array/);
    expect(() => assertAccessGrant({ ...base(), conditions: 'none' })).toThrow(/conditions must be an array/);
    expect(() => assertAccessGrant({ ...base(), conditions: [null] })).toThrow(/unknown condition kind/);
    expect(() => assertAccessGrant({ ...base(), delegation: { delegable: 'false' } })).toThrow(/delegable must be a boolean/);
    expect(() => assertAccessGrant({ ...base(), delegation: {} })).toThrow(/delegable must be a boolean/);
    expect(() => assertAccessGrant({ ...base(), delegation: null })).toThrow(/delegable must be a boolean/);
    expect(() => assertAccessGrant({ ...base(), assignee: ['https://webid.email/id/u1'] })).toThrow(/assignee/);
    for (const id of [7, '', undefined, { id: 'urn:grant:1' }]) expect(() => assertAccessGrant({ ...base(), id })).toThrow(/grant.id/);
    for (const derivedFrom of [{}, null, { grantId: 'urn:grant:0' }, { grantId: 'urn:grant:0', depth: '1' }, { grantId: 'urn:grant:0', depth: 0 }, { grantId: 7, depth: 1 }]) {
      expect(() => assertAccessGrant({ ...base(), derivedFrom })).toThrow(/derivedFrom/);
    }
    // Controls.
    expect(() => assertAccessGrant({ ...base(), derivedFrom: { grantId: 'urn:grant:0', depth: 1 } })).not.toThrow();
    expect(() => assertAccessGrant({ ...base(), conditions: [] })).not.toThrow();
    expect(() => assertAccessGrant({ ...base(), delegation: { delegable: false } })).not.toThrow();
  });
});

describe('validity windows are compared as instants', () => {
  const withWindow = (from: string, until: string) => ({ ...base(), validity: { from, until } });

  it('accepts a real window whose strings sort the other way', () => {
    // 10:00 at +05:00 is 05:00 UTC, before 09:00 UTC.
    expect(() => assertAccessGrant(withWindow('2026-10-01T10:00:00+05:00', '2026-10-01T09:00:00Z'))).not.toThrow();
  });

  it('refuses an empty or inverted window whose strings sort in order', () => {
    // 09:00 at +05:00 is 04:00 UTC, before 08:00 UTC.
    expect(() => assertAccessGrant(withWindow('2026-10-01T08:00:00Z', '2026-10-01T09:00:00+05:00'))).toThrow(/must precede/);
    expect(() => assertAccessGrant(withWindow('2026-10-01T02:00:00+02:00', '2026-10-01T00:00:00Z'))).toThrow(/must precede/);
    expect(() => assertAccessGrant(withWindow('2026-10-02T00:00:00Z', '2026-10-01T00:00:00Z'))).toThrow(/must precede/);
  });
});

describe('provenance and policy version', () => {
  it('requires grantedBy/grantedAt', () => {
    const grant = { ...base(), provenance: { grantedAt: 'x' } as never };
    expect(() => assertAccessGrant(grant)).toThrow(/provenance/);
  });

  it('requires an integer policy version', () => {
    expect(() => assertAccessGrant({ ...base(), policyVersion: -1 })).toThrow(/policyVersion/);
  });
});

describe('revocation', () => {
  const revocation = { revokedBy: 'https://webid.email/id/owner', revokedAt: '2026-08-20T00:00:00.000Z' };

  it('round-trips with and without includeDelegated', () => {
    for (const grant of [{ ...base(), revocation }, { ...base(), revocation: { ...revocation, includeDelegated: true } }]) {
      expect(deserializeGrant(serializeGrant(grant))).toEqual(grant);
    }
  });

  it('rejects an includeDelegated that is not a boolean', () => {
    const grant = { ...base(), revocation: { ...revocation, includeDelegated: 'yes' as never } };
    expect(() => assertAccessGrant(grant)).toThrow(/includeDelegated/);
  });
});
