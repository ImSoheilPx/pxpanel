import { describe, expect, it } from 'vitest';

import {
  createDefaultInboundSettings,
  createDefaultVpnProtocolSettings,
  generateMtprotoWebSecret,
} from '@/lib/xray/inbound-defaults';

describe('createDefaultVpnProtocolSettings', () => {
  it('seeds the ssh sidecar with the hint-recommended production knobs', () => {
    const s = createDefaultVpnProtocolSettings('ssh') as Record<string, unknown>;
    // The values each field's own hint recommends, pre-filled so a new inbound
    // is production-shaped from the start (mobile keepalives, the OpenSSH
    // caps); the ghost-connection reaper stays opt-in (0 = off).
    expect(s.keepaliveInterval).toBe(30);
    expect(s.keepaliveCountMax).toBe(3);
    expect(s.maxSessions).toBe(10);
    expect(s.idleTimeout).toBe(1800);
    expect(s.loginGraceTime).toBe(30);
    expect(s.maxStartups).toBe(100);
    expect(s.unusedConnTimeout).toBe(0);
    expect(s.bannerEnable).toBe(false);
    expect(s.banner).toBe('');
    expect(s.userLimit).toBe(0);
    expect(s.externalProxy).toBe(false);
  });

  it('seeds mtproto-web with the engine defaults and a fresh plain secret', () => {
    const s = createDefaultVpnProtocolSettings('mtproto-web') as Record<string, unknown>;
    expect(s.port).toBe(0); // mirrors the inbound's listen port
    expect(s.host).toBe(''); // falls back to the panel share address
    expect(s.secretMode).toBe('plain');
    expect(s.secret).toMatch(/^[0-9a-f]{32}$/);
    expect(s.carrierMode).toBe('https');
    expect(s.tlsEnable).toBe(false);
    expect(s.certFile).toBe('');
    expect(s.keyFile).toBe('');
    expect(s.backendPort).toBe(0); // runtime-resolved backend
    expect(s.maxSessions).toBe(4096);
    expect(s.maskTitle).toBe('Maintenance');
  });

  it('generates a distinct secret per call', () => {
    expect(generateMtprotoWebSecret()).not.toBe(generateMtprotoWebSecret());
  });

  it('returns null for protocols outside the vpn family and keeps mtproto seeded separately', () => {
    expect(createDefaultVpnProtocolSettings('mtproto')).toBeNull();
    // The plain mtproto stays with the mtg-sidecar seeding (sponsored defaults included).
    const mtp = createDefaultInboundSettings('mtproto') as Record<string, unknown>;
    expect(mtp.fakeTlsDomain).toBe('www.cloudflare.com');
    expect(mtp.adtagEnable).toBe(false);
    expect(mtp.adtag).toBe('');
  });
});
