/**
 * Pure-function tests for MR# generation and CNIC hashing.
 * No DB needed; runs in any CI shadow.
 */
import { describe, it, expect } from 'vitest';
import { generateMrNumber, hashCnic, isValidCnicFormat } from '../src/utils/mr.js';

describe('MR#', () => {
  it('matches the MHR-YYYYMMDD-XXXXX format', () => {
    const mr = generateMrNumber(new Date('2026-05-12T00:00:00Z'));
    expect(mr).toMatch(/^MHR-20260512-[0-9A-HJ-NP-TV-Z]{5}$/);
  });

  it('does not include disallowed Crockford characters I, L, O, U', () => {
    for (let i = 0; i < 1000; i++) {
      const mr = generateMrNumber();
      const suffix = mr.split('-')[2]!;
      expect(suffix).not.toMatch(/[ILOU]/);
    }
  });

  it('produces 32 KB unique suffixes per day at scale (sanity)', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 5_000; i++) {
      seen.add(generateMrNumber().split('-')[2]!);
    }
    // 5k random Base32^5 -> negligible collision; expect near-zero dupes.
    expect(seen.size).toBeGreaterThan(4_990);
  });
});

describe('CNIC', () => {
  it('hashes 13-digit CNIC deterministically', () => {
    const h1 = hashCnic('3520112345671');
    const h2 = hashCnic('35201-1234567-1');
    expect(Buffer.compare(h1, h2)).toBe(0);   // dashes ignored
    expect(h1.length).toBe(32);                 // SHA-256 = 32 bytes
  });

  it('rejects non-13-digit input', () => {
    expect(() => hashCnic('123')).toThrow();
    expect(() => hashCnic('12345678901234')).toThrow();
  });

  it('validates format', () => {
    expect(isValidCnicFormat('35201-1234567-1')).toBe(true);
    expect(isValidCnicFormat('3520112345671')).toBe(true);
    expect(isValidCnicFormat('352011234567')).toBe(false);
  });
});
