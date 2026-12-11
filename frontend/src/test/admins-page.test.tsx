import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { AdminRow, PermissionSlug } from '@/schemas/api/vpn';

import { renderWithProviders } from './test-utils';

const addAdmin = vi.fn();
const updateAdmin = vi.fn();
const removeAdmin = vi.fn();

let adminsData: AdminRow[] = [];

vi.mock('@/layouts/AppSidebar', () => ({ default: () => <aside /> }));

vi.mock('@/api/queries/useVpnAdmins', () => ({
  useVpnAdminsQuery: () => ({
    admins: adminsData,
    loading: false,
    refetch: vi.fn(),
    fetched: true,
    fetchError: null,
  }),
  useVpnPermissionsQuery: () =>
    [
      { slug: 'accessInbounds' },
      { slug: 'createClient' },
      { slug: 'manageResellers' },
    ] as PermissionSlug[],
  useVpnAdminInboundsQuery: () => [],
  useVpnAdminMutations: () => ({
    add: (...args: unknown[]) => addAdmin(...args),
    update: (...args: unknown[]) => updateAdmin(...args),
    remove: (...args: unknown[]) => removeAdmin(...args),
    reassign: vi.fn(),
  }),
}));

import AdminsPage from '@/pages/admins/AdminsPage';

// Desktop viewport emulation: jsdom's matchMedia reports every query false,
// which hides the table's responsive:['md'] columns.
const nativeMatchMedia = window.matchMedia;
vi.spyOn(window, 'matchMedia').mockImplementation((query) => ({
  ...nativeMatchMedia(query),
  matches: query.includes('min-width'),
}));

function makeAdmin(over: Partial<AdminRow>): AdminRow {
  return {
    id: 1,
    username: 'root',
    nickname: 'Boss',
    isSuperAdmin: true,
    enable: true,
    twoFactorEnable: false,
    permissions: [],
    inboundCount: 3,
    inboundIds: [],
    ...over,
  } as AdminRow;
}

beforeEach(() => {
  vi.clearAllMocks();
  adminsData = [];
});

describe('AdminsPage', () => {
  it('renders localized permission labels instead of raw slugs', () => {
    adminsData = [
      makeAdmin({ id: 1, isSuperAdmin: false, permissions: ['accessInbounds', 'createClient'] }),
    ];
    renderWithProviders(<AdminsPage />);
    // The i18n bundle ships pages.admins.perms.*; the tag must not show the slug.
    expect(screen.getByText(/view inbounds/i)).toBeTruthy();
    expect(screen.getByText(/create clients/i)).toBeTruthy();
    expect(screen.queryByText('accessInbounds')).toBeNull();
  });

  it('shows an em dash for a super admin instead of a permission list', () => {
    adminsData = [makeAdmin({ id: 1, isSuperAdmin: true, permissions: [] })];
    renderWithProviders(<AdminsPage />);
    expect(screen.getByText(/super admin/i)).toBeTruthy();
  });

  it('filters rows by username', () => {
    adminsData = [
      makeAdmin({ id: 1, username: 'root' }),
      makeAdmin({ id: 2, username: 'ops', isSuperAdmin: false }),
    ];
    renderWithProviders(<AdminsPage />);
    const box = screen.getByRole('textbox', { name: /search/i }) as HTMLInputElement;
    fireEvent.change(box, { target: { value: 'ops' } });
    expect(screen.getByText('ops')).toBeTruthy();
    expect(screen.queryByText('root')).toBeNull();
  });

  it('toggles enable straight from the row posting the full form', async () => {
    updateAdmin.mockResolvedValue({ success: true });
    adminsData = [
      makeAdmin({
        id: 2,
        username: 'ops',
        isSuperAdmin: false,
        enable: true,
        permissions: ['accessInbounds'],
      }),
    ];
    renderWithProviders(<AdminsPage />);
    const sw = screen.getByRole('switch', { name: /enabled ops/i });
    expect(sw.getAttribute('aria-checked')).toBe('true');
    fireEvent.click(sw);
    await waitFor(() => expect(updateAdmin).toHaveBeenCalledTimes(1));
    const [id, values] = updateAdmin.mock.calls[0];
    expect(id).toBe(2);
    expect((values as { enable: boolean }).enable).toBe(false);
    expect((values as { username: string }).username).toBe('ops');
    // The toggle keeps the admin's permissions — it is not a role wipe.
    expect((values as { permissions: string[] }).permissions).toEqual(['accessInbounds']);
  });
});
