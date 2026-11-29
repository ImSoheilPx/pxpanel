import { fireEvent, screen, waitFor } from '@testing-library/react';
import i18next from 'i18next';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { CoreCatalog, CoreStatusEnvelope } from '@/schemas/api/vpn';

import { renderWithProviders } from './test-utils';

const startProvision = vi.fn();
const restartCore = vi.fn();
const stopCore = vi.fn();

// Mutable console payload the mocked provision poll serves; individual tests
// set it before opening the console.
let provisionState: { running: boolean; done: boolean; steps: unknown[] } | undefined;

const statusEnvelope: CoreStatusEnvelope = {
  cores: [
    { name: 'xray', state: 'running', detail: '', version: '25.8.31', inbounds: 3 },
    {
      name: 'l2tp',
      state: 'not_installed',
      detail: 'xl2tpd not installed',
      version: '',
      inbounds: 0,
    },
    {
      name: 'ipsec',
      state: 'not_installed',
      detail: 'libreswan (ipsec) not installed',
      version: '',
      inbounds: 0,
    },
    { name: 'ssh', state: 'idle', detail: '', version: '1.0.2', inbounds: 0 },
    { name: 'openvpn', state: 'stopped', detail: '', version: '2.6.12', inbounds: 4 },
    { name: 'radius', state: 'not_installed', detail: '', version: '1.0.2', inbounds: 0 },
  ],
  system: {
    ipForward: true,
    nftables: true,
    iproute: true,
    modules: [{ name: 'tun', loaded: true, optional: false }],
    modulesOk: true,
  },
  provisioned: true,
  missingProtocols: [],
  rebootRequired: false,
  rebootModules: [],
  rebootPkg: '',
};

const catalog: CoreCatalog = {
  cores: [
    {
      name: 'l2tp',
      title: 'L2TP',
      backend: 'xl2tpd',
      desc: '',
      installed: false,
      inbounds: 0,
      shares: [],
      builtin: false,
    },
    {
      name: 'openvpn',
      title: 'OpenVPN',
      backend: 'OpenVPN',
      desc: '',
      installed: false,
      inbounds: 0,
      shares: [],
      builtin: false,
    },
    {
      name: 'ssh',
      title: 'SSH',
      backend: 'Built-in (pxpanel)',
      desc: '',
      installed: true,
      inbounds: 0,
      shares: [],
      builtin: true,
    },
    {
      name: 'xray',
      title: 'Xray',
      backend: 'Xray-core',
      desc: '',
      installed: true,
      inbounds: 0,
      shares: [],
      builtin: true,
    },
    {
      name: 'radius',
      title: 'RADIUS',
      backend: 'Built-in (pxpanel)',
      desc: '',
      installed: true,
      inbounds: 0,
      shares: [],
      builtin: true,
    },
  ],
  provisioned: true,
};

vi.mock('@/layouts/AppSidebar', () => ({ default: () => <aside /> }));

vi.mock('@/api/queries/useVpnCore', () => ({
  useVpnCoreStatus: () => ({ status: statusEnvelope, loading: false, refetch: vi.fn() }),
  useVpnCoreCatalog: () => catalog,
  useVpnProvisionStatus: () => ({ data: provisionState }),
  useVpnUninstallStatus: () => ({ data: undefined }),
  useVpnCoreLogs: () => ({ data: undefined, isFetching: false, refetch: vi.fn() }),
  useVpnCoreConfig: () => ({ data: undefined, isFetching: false, refetch: vi.fn() }),
  useVpnCoreMutations: () => ({
    restart: (...args: unknown[]) => restartCore(...args),
    restartAll: vi.fn().mockResolvedValue({ success: true }),
    stop: (...args: unknown[]) => stopCore(...args),
    reboot: vi.fn().mockResolvedValue({ success: true }),
    startProvision: (...args: unknown[]) => startProvision(...args),
    startUninstall: vi.fn().mockResolvedValue({}),
  }),
}));

import CoreSettingsPage from '@/pages/core/CoreSettingsPage';

// Desktop viewport emulation: the jsdom stub in setup.components.ts reports
// every query false, which makes antd's ResponsiveObserver hide the table's
// responsive:['md'] columns (Detail/Inbounds). Report min-width queries true
// so the page renders its desktop form; the page's own useMediaQuery
// (max-width: 768px) stays false.
const nativeMatchMedia = window.matchMedia;
vi.spyOn(window, 'matchMedia').mockImplementation((query) => ({
  ...nativeMatchMedia(query),
  matches: query.includes('min-width'),
}));

// The page's new bulk-operation keys land in the locale files with the next
// translation drop; register them here (deep merge, no overwrite) so the
// controls render their labels until then. Once en-US.json carries the keys
// the shipped strings win.
i18next.addResourceBundle(
  'en-US',
  'translation',
  {
    pages: {
      core: {
        bulkToolbar: 'Bulk actions',
        bulkInstall: 'Install selected',
        bulkInstallHint: 'Install the selected cores in one provisioning run.',
        bulkInstallConfirm: 'Install {count} selected core(s)?',
        bulkInstallDesc:
          'Provisioning runs in the background for every selected core and a console shows per-step progress.',
        bulkRestart: 'Restart selected',
        bulkRestartHint: 'Restart every selected core, one after another.',
        bulkStop: 'Stop selected',
        bulkStopHint: 'Stop the selected cores that are currently running.',
        bulkStopConfirm: 'Stop {count} running core(s)?',
        bulkUninstall: 'Uninstall selected',
        bulkUninstallHint: 'Uninstall the selected cores.',
        bulkFailed: 'Operation failed for: {cores}',
        bulkNothingInstallable: 'None of the selected cores can be installed here.',
        bulkNothingRunning: 'None of the selected cores is running.',
        bulkNothingUninstallable: 'None of the selected cores can be uninstalled.',
      },
    },
  },
  true,
  false,
);

function rowCheckboxes(): HTMLInputElement[] {
  // The scroll's hidden measure row also carries a checkbox; only the data
  // rows' selection boxes are clickable targets here.
  return [
    ...document.querySelectorAll<HTMLInputElement>('.ant-table-tbody .ant-checkbox-input'),
  ].filter((checkbox) => checkbox.closest('tr.ant-table-measure-row') === null);
}

describe('CoreSettingsPage (3x-ui redesign) smoke', () => {
  beforeEach(() => {
    provisionState = undefined;
    startProvision.mockReset().mockResolvedValue({ running: true, done: false, steps: [] });
    restartCore.mockReset().mockResolvedValue({ success: true });
    stopCore.mockReset().mockResolvedValue({ success: true });
  });

  it('renders summary stats, localized state tags and the toolbar', () => {
    renderWithProviders(<CoreSettingsPage />);

    // Summary card tiles
    expect(screen.getByText('Cores')).toBeTruthy();
    // "Running" matches both the stat tile and the running row's tag
    expect(screen.getAllByText('Running').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Not installed').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Inbounds').length).toBeGreaterThanOrEqual(2);

    // Localized tags, not raw state strings
    expect(screen.getByText('Running', { selector: '.ant-tag' })).toBeTruthy();
    expect(screen.getByText('Idle', { selector: '.ant-tag' })).toBeTruthy();
    expect(screen.getByText('Stopped', { selector: '.ant-tag' })).toBeTruthy();
    expect(screen.getAllByText('Not installed', { selector: '.ant-tag' })).toHaveLength(3);
    expect(screen.queryByText('not_installed')).toBeNull();

    // Toolbar actions kept
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Provision' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Uninstall' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Restart all' })).toBeTruthy();

    // Host system card still present
    expect(screen.getByText('Host system')).toBeTruthy();
  });

  it('shows Install only for not-installed catalog cores; derived rows get none', () => {
    renderWithProviders(<CoreSettingsPage />);

    const installButtons = screen.getAllByRole('button', { name: 'Install' });
    // l2tp only: openvpn is installed-but-stopped here; ipsec/radius are
    // derived rows with nothing of their own to install
    expect(installButtons).toHaveLength(1);

    // Stop is offered only on the running row
    expect(screen.getAllByRole('button', { name: 'Stop' })).toHaveLength(1);
    // Restart/Logs/Configs icon buttons on every installed row (xray, ssh, openvpn)
    expect(screen.getAllByRole('button', { name: 'Restart' })).toHaveLength(3);
  });

  it('per-core Install confirms and provisions exactly that core', async () => {
    renderWithProviders(<CoreSettingsPage />);

    fireEvent.click(screen.getAllByRole('button', { name: 'Install' })[0]);
    expect((await screen.findAllByText('Install the L2TP/IPsec core?')).length).toBeGreaterThan(0);

    // Confirm the dialog (the last "Install" button is the dialog's OK)
    fireEvent.click(screen.getAllByRole('button', { name: 'Install' }).at(-1)!);
    await waitFor(() => expect(startProvision).toHaveBeenCalledWith(['l2tp']));

    // The shared provision console opens over the run
    expect(await screen.findByText('Provisioning console')).toBeTruthy();
  });

  it('renders provision console steps with their name and message', async () => {
    // Backend ProvisionStep is {name, ok, warn, msg, log}: the regression here
    // was two undefined fields rendering N icon-only rows. warn flips a
    // passing step from success to warning.
    provisionState = {
      running: false,
      done: true,
      steps: [
        { name: 'install daemon', ok: true, msg: 'installed' },
        { name: 'tun module', ok: true, warn: true, msg: 'loaded with a warning' },
      ],
    };
    renderWithProviders(<CoreSettingsPage />);

    fireEvent.click(screen.getAllByRole('button', { name: 'Install' })[0]);
    fireEvent.click(screen.getAllByRole('button', { name: 'Install' }).at(-1)!);
    await waitFor(() => expect(startProvision).toHaveBeenCalledWith(['l2tp']));

    // The step name is the alert title and msg its body
    expect(await screen.findByText('install daemon')).toBeTruthy();
    expect(screen.getByText('installed')).toBeTruthy();
    expect(screen.getByText('tun module')).toBeTruthy();
    expect(screen.getByText('loaded with a warning')).toBeTruthy();
    expect(document.querySelector('.ant-alert-success')).toBeTruthy();
    expect(document.querySelector('.ant-alert-warning')).toBeTruthy();
  });

  it('shows the bulk toolbar once rows are checked and restarts exactly the selection', async () => {
    renderWithProviders(<CoreSettingsPage />);

    // Hidden until at least one row is checked
    expect(screen.queryByRole('button', { name: 'Restart selected' })).toBeNull();

    fireEvent.click(rowCheckboxes()[0]); // xray
    fireEvent.click(rowCheckboxes()[4]); // openvpn

    fireEvent.click(screen.getByRole('button', { name: 'Restart selected' }));
    await waitFor(() => expect(restartCore).toHaveBeenCalledWith('xray'));
    await waitFor(() => expect(restartCore).toHaveBeenCalledWith('openvpn'));
    expect(restartCore).toHaveBeenCalledTimes(2);
  });

  it('bulk stop skips the selected cores that are not running', async () => {
    renderWithProviders(<CoreSettingsPage />);

    fireEvent.click(rowCheckboxes()[0]); // xray: running
    fireEvent.click(rowCheckboxes()[3]); // ssh: idle -> skipped
    fireEvent.click(rowCheckboxes()[4]); // openvpn: stopped -> skipped

    fireEvent.click(screen.getByRole('button', { name: 'Stop selected' }));
    // The danger confirm guards the stop, like the per-row one; the confirm
    // title renders in both the modal title and the confirm body
    expect((await screen.findAllByText('Stop 1 running core(s)?')).length).toBeGreaterThan(0);
    fireEvent.click(screen.getAllByRole('button', { name: 'Stop' }).at(-1)!);
    await waitFor(() => expect(stopCore).toHaveBeenCalledTimes(1));
    expect(stopCore).toHaveBeenCalledWith('xray');
  });
});
