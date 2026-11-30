import { describe, expect, it } from 'vitest';

import {
  createDefaultInboundSettings,
  createDefaultVpnProtocolSettings,
  generateMtprotoWebSecret,
} from '@/lib/xray/inbound-defaults';

describe('createDefaultVpnProtocolSettings', () => {
  it('seeds the ssh sidecar with the server-default knobs', () => {
    const s = createDefaultVpnProtocolSettings('ssh') as Record<string, unknown>;
    // 0 = server default / disabled, exactly what the BE falls back to.
    expect(s.keepaliveInterval).toBe(0);
    expect(s.keepaliveCountMax).toBe(0);
    expect(s.maxSessions).toBe(0);
    expect(s.idleTimeout).toBe(0);
    // loginGraceTime pins OpenSSH's own 30s default as an explicit value.
    expect(s.loginGraceTime).toBe(30);
    expect(s.bannerEnable).toBe(false);
    expect(s.banner).toBe('');
    expect(s.userLimit).toBe(0);
    expect(s.externalProxy).toBe(false);
  });

  it('seeds mtproto-c with FakeTLS on and the sponsored section off', () => {
    const s = createDefaultVpnProtocolSettings('mtproto-c') as Record<string, unknown>;
    expect(s.modeTls).toBe(true);
    expect(s.modeClassic).toBe(false);
    expect(s.modeSecure).toBe(false);
    expect(s.tlsDomain).toBe('www.cloudflare.com');
    expect(s.adtagEnable).toBe(false);
    expect(s.adtag).toBe('');
    expect(s.userLimit).toBe(0);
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
