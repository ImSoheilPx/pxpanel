import { fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { CoreConfigTarget } from '@/schemas/api/vpn';

import { renderWithProviders } from './test-utils';

const saveConfig = vi.fn();
const refetch = vi.fn();

const target = {
  Core: 'l2tp',
  InboundId: 3,
  File: 'xl2tpd.conf',
  Label: 'xl2tpd.conf',
  Remark: 'office',
  Path: '/etc/xl2tpd/xl2tpd.conf',
  Format: 'text',
  Mode: 'replace',
  Text: 'port 1701\n',
} as unknown as CoreConfigTarget;

// Mutable query payload; each test sets it before rendering.
let configData: { targets: CoreConfigTarget[] } | undefined;

vi.mock('@/layouts/AppSidebar', () => ({ default: () => <aside /> }));

vi.mock('@/api/queries/useVpnCore', () => ({
  useVpnCoreConfig: () => ({ data: configData, isFetching: false, refetch }),
  useVpnCoreMutations: () => ({
    saveConfig: (...args: unknown[]) => saveConfig(...args),
  }),
}));

import CoreConfigModal from '@/pages/core/CoreConfigModal';

function openEditor() {
  renderWithProviders(<CoreConfigModal core="l2tp" onClose={() => undefined} />);
}

function textarea(): HTMLTextAreaElement {
  return screen.getByRole('textbox');
}

beforeEach(() => {
  vi.clearAllMocks();
  configData = { targets: [target] };
});

function saveButton(): HTMLButtonElement {
  return screen.getByRole('button', { name: /save/i });
}

describe('CoreConfigModal', () => {
  it('disables Save until the text actually differs from the stored file', () => {
    openEditor();
    expect(saveButton().disabled).toBe(true);
    fireEvent.change(textarea(), { target: { value: 'port 1702\n' } });
    expect(saveButton().disabled).toBe(false);
    // Editing back to the stored text returns the editor to clean.
    fireEvent.change(textarea(), { target: { value: 'port 1701\n' } });
    expect(saveButton().disabled).toBe(true);
  });

  it('sends the edited text and clears the dirty state on a kept save', async () => {
    saveConfig.mockResolvedValue({ health: { ok: true, reverted: false, logs: 'ok' } });
    openEditor();
    fireEvent.change(textarea(), { target: { value: 'port 1702\n' } });
    fireEvent.click(saveButton());
    await waitFor(() =>
      expect(saveConfig).toHaveBeenCalledWith('l2tp', 3, 'xl2tpd.conf', 'port 1702\n'),
    );
    // The buffer is cleared: back to the stored text, Save goes quiet again.
    await waitFor(() => expect(saveButton().disabled).toBe(true));
  });

  it('warns about the rollback instead of celebrating success when reverted', async () => {
    saveConfig.mockResolvedValue({
      health: { ok: true, reverted: true, logs: 'rolled back: core would not start' },
    });
    openEditor();
    fireEvent.change(textarea(), { target: { value: 'port 1702\n' } });
    fireEvent.click(saveButton());
    await waitFor(() =>
      expect(screen.getByText(/The core would not come up with the new config/)).toBeTruthy(),
    );
  });

  it('confirms before closing while the editor is dirty, discarding on accept', async () => {
    openEditor();
    fireEvent.change(textarea(), { target: { value: 'port 1702\n' } });
    // The modal's close affordance (x); the discard-confirm dialog appears.
    fireEvent.click(document.querySelector('.ant-modal-close')!);
    await waitFor(() =>
      expect(screen.getAllByText(/Discard unsaved edits\?/).length).toBeGreaterThanOrEqual(1),
    );
    // Accept the discard: the dirty buffer is dropped, the textarea shows the
    // stored file again (the confirm node itself lingers through its jsdom
    // exit animation, so the observable side effect is the state, not the DOM).
    const discard = document.querySelector(
      '.ant-modal-confirm .ant-btn-dangerous',
    ) as HTMLButtonElement | null;
    expect(discard).toBeTruthy();
    if (discard) fireEvent.click(discard);
    await waitFor(() => expect(textarea().value).toBe('port 1701\n'));
    expect(saveButton().disabled).toBe(true);
  });
});
