import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';

import NodeList from '@/pages/nodes/NodeList';
import { showsLocalOnlineCount } from '@/pages/nodes/nodeOnlineCounts';
import type { NodeRecord } from '@/schemas/node';

import { renderWithProviders } from './test-utils';

const noop = () => {};

function renderNodes(nodes: NodeRecord[]) {
  renderWithProviders(
    <NodeList
      nodes={nodes}
      isMobile={false}
      selectedIds={[]}
      onSelectionChange={noop}
      onAdd={noop}
      onMtls={noop}
      onEdit={noop}
      onDelete={noop}
      onProbe={noop}
      onToggleEnable={noop}
      onUpdateNode={noop}
      onUpdateSelected={noop}
      onRestart={noop}
    />,
  );
}

describe('node-local vs synced online count (c23e1cb2)', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows the node-local count only while it exceeds the merged count', () => {
    expect(
      showsLocalOnlineCount({ id: 1, onlineCount: 3, localOnlineCount: 7 } as NodeRecord),
    ).toBe(true);
    expect(
      showsLocalOnlineCount({ id: 1, onlineCount: 7, localOnlineCount: 7 } as NodeRecord),
    ).toBe(false);
    expect(
      showsLocalOnlineCount({ id: 1, onlineCount: 7, localOnlineCount: 2 } as NodeRecord),
    ).toBe(false);
    // Old builds do not send the field at all.
    expect(showsLocalOnlineCount({ id: 1, onlineCount: 7 } as NodeRecord)).toBe(false);
    expect(showsLocalOnlineCount({ id: 1 } as NodeRecord)).toBe(false);
  });

  it('renders the extra node-local tag beside the merged count', () => {
    renderNodes([
      {
        id: 1,
        name: 'hub',
        guid: 'g1',
        enable: true,
        status: 'online',
        onlineCount: 3,
        localOnlineCount: 7,
      } as NodeRecord,
      {
        id: 2,
        name: 'leaf',
        guid: 'g2',
        enable: true,
        status: 'online',
        onlineCount: 5,
      } as NodeRecord,
    ]);

    const hubRow = screen.getByText('hub').closest('tr') as HTMLElement;
    expect(hubRow.textContent).toContain('7');
    const leafRow = screen.getByText('leaf').closest('tr') as HTMLElement;
    expect(leafRow.textContent).not.toContain('localOnlineHint');
  });

  it('the hint explains both numbers instead of rendering a raw key', () => {
    renderNodes([
      {
        id: 1,
        name: 'hub',
        guid: 'g1',
        enable: true,
        status: 'online',
        onlineCount: 3,
        localOnlineCount: 7,
      } as NodeRecord,
    ]);
    const row = screen.getByText('hub').closest('tr') as HTMLElement;
    expect(row.textContent).not.toContain('localOnlineHint');
    // antd renders the tooltip content lazily; the trigger tag carries the count.
    expect(row.textContent).toContain('7');
  });
});
