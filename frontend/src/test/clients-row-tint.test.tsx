import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { Table } from 'antd';
import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { ClientRecord } from '@/hooks/useClients';
import { clientBucket, clientRowClassName } from '@/pages/clients/rowBuckets';
import '@/pages/clients/ClientsPage.css';

const DAY = 86_400_000;

function row(overrides: Partial<ClientRecord>): ClientRecord {
  return {
    email: 'a@x',
    enable: true,
    totalGB: 0,
    expiryTime: 0,
    traffic: {},
    ...overrides,
  } as ClientRecord;
}

const EXPIRE_DIFF = 3 * DAY;
const TRAFFIC_DIFF = 1024 * 1024 * 1024;

describe('clients row depleting/ended tint (#7084)', () => {
  it('tints a client whose expiry has passed red (depleted)', () => {
    const expired = row({ expiryTime: Date.now() - DAY });
    expect(clientRowClassName(expired, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('client-row-depleted');
  });

  it('tints a client whose quota is exhausted red (depleted)', () => {
    const exhausted = row({
      totalGB: 10 * 1024 ** 3,
      traffic: { up: 6 * 1024 ** 3, down: 4 * 1024 ** 3 },
    });
    expect(clientRowClassName(exhausted, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('client-row-depleted');
  });

  it('tints a client nearing expiry amber (expiring)', () => {
    const near = row({ expiryTime: Date.now() + DAY });
    expect(clientRowClassName(near, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('client-row-expiring');
  });

  it('tints a client nearing its traffic limit amber (expiring)', () => {
    const near = row({ totalGB: 10 * 1024 ** 3, traffic: { up: 9.5 * 1024 ** 3, down: 0 } });
    expect(clientRowClassName(near, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('client-row-expiring');
  });

  it('leaves healthy clients untinted and keeps a manually disabled client off the amber/red tint', () => {
    const healthy = row({ expiryTime: Date.now() + 30 * DAY });
    const disabled = row({ enable: false, expiryTime: Date.now() + DAY });
    expect(clientRowClassName(healthy, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('');
    expect(clientRowClassName(disabled, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('');
    expect(clientBucket(disabled, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('deactive');
  });

  it('keeps the tint on an expired client that is also disabled (depleted wins)', () => {
    const gone = row({ enable: false, expiryTime: Date.now() - DAY });
    expect(clientRowClassName(gone, EXPIRE_DIFF, TRAFFIC_DIFF)).toBe('client-row-depleted');
  });

  it('reaches the rendered table rows through rowClassName', () => {
    const rows = [
      row({ email: 'gone@x', expiryTime: Date.now() - DAY }),
      row({ email: 'near@x', expiryTime: Date.now() + DAY }),
      row({ email: 'ok@x', expiryTime: Date.now() + 30 * DAY }),
    ];
    render(
      <Table
        rowKey="email"
        rowClassName={(r: ClientRecord) => clientRowClassName(r, EXPIRE_DIFF, TRAFFIC_DIFF)}
        columns={[{ title: 'Email', dataIndex: 'email' }]}
        dataSource={rows}
        pagination={false}
      />,
    );
    const tr = (email: string) =>
      [...document.querySelectorAll('tbody tr')].find((tr) => tr.textContent?.includes(email));
    expect(tr('gone@x')?.className).toContain('client-row-depleted');
    expect(tr('near@x')?.className).toContain('client-row-expiring');
    expect(tr('ok@x')?.className).not.toContain('client-row-');
  });

  it('the stylesheet backs the amber and red tints', () => {
    // The rules themselves live in ClientsPage.css; jsdom cannot resolve the
    // cascade here, so assert the rules are present.
    const css = readFileSync(resolve(process.cwd(), 'src/pages/clients/ClientsPage.css'), 'utf8');
    expect(css).toMatch(/client-row-expiring/);
    expect(css).toMatch(/client-row-depleted/);
  });
});
