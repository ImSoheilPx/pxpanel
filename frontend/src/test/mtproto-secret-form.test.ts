import { describe, expect, it } from 'vitest';

import { generateMtprotoSecret } from '@/lib/xray/inbound-defaults';

describe('generateMtprotoSecret', () => {
  it('mints the canonical 32-character ee-prefixed form the field displays', () => {
    const secret = generateMtprotoSecret();
    expect(secret).toHaveLength(32);
    expect(secret.startsWith('ee')).toBe(true);
    // The tail is exactly 30 hex characters.
    expect(/^[0-9a-f]{30}$/.test(secret.slice(2))).toBe(true);
  });

  it('generates a distinct secret per call', () => {
    expect(generateMtprotoSecret()).not.toBe(generateMtprotoSecret());
  });
});
