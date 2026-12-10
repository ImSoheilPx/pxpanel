import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InboundBrief, ResellerView } from '@/schemas/api/vpn';

import { renderWithProviders } from './test-utils';

const addReseller = vi.fn();
const updateReseller = vi.fn();
const removeReseller = vi.fn();
const rechargeReseller = vi.fn();

// Mutable mocks the tests set before rendering.
let resellersData: ResellerView[] = [];
let inboundsData: InboundBrief[] = [];
let balanceData:
  | { isReseller?: boolean; allowanceBytes?: number; spentBytes?: number; availableBytes?: number }
  | undefined;

vi.mock('@/layouts/AppSidebar', () => ({ default: () => <aside /> }));

vi.mock('@/api/queries/useVpnResellers', () => ({
  useVpnResellersQuery: () => ({
    resellers: resellersData,
    loading: false,
    refetch: vi.fn(),
    fetched: true,
    fetchError: null,
  }),
  useVpnResellerInboundsQuery: () => inboundsData,
  useVpnResellerMutations: () => ({
    add: (...args: unknown[]) => addReseller(...args),
    update: (...args: unknown[]) => updateReseller(...args),
    remove: (...args: unknown[]) => removeReseller(...args),
    recharge: (...args: unknown[]) => rechargeReseller(...args),
  }),
}));

vi.mock('@/api/queries/useVpnAccounts', () => ({
  useVpnResellerBalance: () => balanceData,
  useVpnAccountMutations: () => ({
    previewBulk: vi.fn(),
    applyBulk: vi.fn(),
  }),
  // ResellerBulkModal pulls more account hooks; the page only renders it
  // behind a click the tests never make, so loose fns cover the module.
  useVpnAccounts: vi.fn(() => []),
  useVpnAssignableInbounds: vi.fn(() => []),
}));

import ResellersPage from '@/pages/resellers/ResellersPage';

// Desktop viewport emulation: jsdom's matchMedia reports every query false,
// which hides the table's responsive:['md'] columns; the page's own
// useMediaQuery (max-width) must stay false.
const nativeMatchMedia = window.matchMedia;
vi.spyOn(window, 'matchMedia').mockImplementation((query) => ({
  ...nativeMatchMedia(query),
  matches: query.includes('min-width'),
}));

function makeReseller(over: Partial<ResellerView>): ResellerView {
  return {
    id: 1,
    username: 'res-a',
    nickname: 'Alpha',
    enable: true,
    twoFactorEnable: false,
    allowanceBytes: 10 * 1024 ** 3,
    spentBytes: 2 * 1024 ** 3,
    availableBytes: 8 * 1024 ** 3,
    unlimited: false,
    daysPerGb: 30,
    minCreateGb: 1,
    minAddGb: 1,
    allowExternalProxy: false,
    allowOverview: false,
    allowOverviewManage: false,
    inboundIds: [1, 2, 3, 4],
    clientCount: 7,
    createdBy: 0,
    ...over,
  } as ResellerView;
}

beforeEach(() => {
  vi.clearAllMocks();
  inboundsData = [
    { id: 1, remark: 'wg-main', protocol: 'wireguard', port: 51820 },
    { id: 2, remark: 'ssh-vpn', protocol: 'ssh', port: 2222 },
    { id: 3, remark: 'ovpn', protocol: 'openvpn', port: 1194 },
    { id: 4, remark: 'l2tp', protocol: 'l2tp', port: 1701 },
  ];
  balanceData = undefined;
});

describe('ResellersPage', () => {
  it('renders the manager summary card with bookkeeping totals', () => {
    resellersData = [
      makeReseller({
        id: 1,
        clientCount: 7,
        allowanceBytes: 10 * 1024 ** 3,
        spentBytes: 2 * 1024 ** 3,
        availableBytes: 8 * 1024 ** 3,
      }),
      makeReseller({
        id: 2,
        username: 'res-b',
        clientCount: 3,
        unlimited: true,
        availableBytes: 5 * 1024 ** 3,
      }),
    ];
    renderWithProviders(<ResellersPage />);
    // The reseller count and the summed clients are real aggregates; the
    // unlimited reseller's bytes stay out of the available total.
    expect(screen.getByText('2')).toBeTruthy();
    expect(screen.getByText('10')).toBeTruthy();
  });

  it('filters rows by username or nickname', () => {
    resellersData = [
      makeReseller({ id: 1, username: 'res-alpha', nickname: 'North' }),
      makeReseller({ id: 2, username: 'res-beta', nickname: 'South' }),
    ];
    renderWithProviders(<ResellersPage />);
    const box = screen.getByRole('textbox', { name: /search/i }) as HTMLInputElement;
    fireEvent.change(box, { target: { value: 'beta' } });
    expect(screen.getByText('res-beta')).toBeTruthy();
    expect(screen.queryByText('res-alpha')).toBeNull();
  });

  it('toggles enable straight from the row posting the full form', async () => {
    updateReseller.mockResolvedValue({ success: true });
    resellersData = [makeReseller({ id: 1, enable: true })];
    renderWithProviders(<ResellersPage />);
    const sw = screen.getByRole('switch', { name: /enabled res-a/i });
    expect(sw.getAttribute('aria-checked')).toBe('true');
    fireEvent.click(sw);
    await waitFor(() => expect(updateReseller).toHaveBeenCalledTimes(1));
    const [id, values] = updateReseller.mock.calls[0];
    expect(id).toBe(1);
    expect((values as { enable: boolean }).enable).toBe(false);
    // The toggle posts the reseller's own values, not a half form.
    expect((values as { username: string }).username).toBe('res-a');
  });

  it('caps the inbound tags at three with a +N overflow tag', () => {
    resellersData = [makeReseller({ id: 1, inboundIds: [1, 2, 3, 4, 5] })];
    renderWithProviders(<ResellersPage />);
    expect(screen.getByText('wg-main')).toBeTruthy();
    expect(screen.getByText('ssh-vpn')).toBeTruthy();
    expect(screen.getByText('ovpn')).toBeTruthy();
    expect(screen.queryByText('l2tp')).toBeNull();
    expect(screen.getByText('+2')).toBeTruthy();
  });

  it('shows a usage bar for capped resellers and none for unlimited', () => {
    resellersData = [
      makeReseller({ id: 1, unlimited: false }),
      makeReseller({ id: 2, username: 'res-unlim', unlimited: true }),
    ];
    renderWithProviders(<ResellersPage />);
    expect(screen.getAllByRole('progressbar').length).toBe(1);
  });
});
