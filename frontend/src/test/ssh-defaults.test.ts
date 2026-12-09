import { describe, expect, it } from 'vitest';

import { createDefaultSshInboundSettings } from '@/lib/xray/inbound-defaults';

describe('createDefaultSshInboundSettings', () => {
  it('seeds the hint-recommended production values, not all-zeros', () => {
    const s = createDefaultSshInboundSettings();
    expect(s.keepaliveInterval).toBe(30); // the hint's mobile-friendly value
    expect(s.keepaliveCountMax).toBe(3); // OpenSSH's ClientAliveCountMax default
    expect(s.maxSessions).toBe(10); // OpenSSH's MaxSessions default
    expect(s.idleTimeout).toBe(1800); // the hint's 30-minute idle reaper
    expect(s.loginGraceTime).toBe(30); // OpenSSH's LoginGraceTime default
    expect(s.maxStartups).toBe(100); // OpenSSH's MaxStartups full bound
    expect(s.unusedConnTimeout).toBe(0); // the ghost-connection reaper stays opt-in
    expect(s.bannerEnable).toBe(false);
    expect(s.banner).toBe('');
    expect(s.externalProxy).toBe(false);
    expect(s.userLimit).toBe(0);
  });
});
