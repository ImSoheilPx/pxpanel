import { useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Button, Modal, Select, Space, Spin, Tooltip, message } from 'antd';

import { useMediaQuery } from '@/hooks/useMediaQuery';
import type { CoreConfigTarget } from '@/schemas/api/vpn';
import { useVpnCoreConfig, useVpnCoreMutations } from '@/api/queries/useVpnCore';

interface Props {
  core: string | null;
  onClose: () => void;
}

// The per-core config editor (super-admin gated server-side): the GET names
// every generated file the core writes with its current text, the POST stores an
// override by inbound + file NAME and restarts the core, answering with fresh
// logs and the refreshed target list.
export default function CoreConfigModal({ core, onClose }: Props) {
  const { t } = useTranslation();
  const { isMobile } = useMediaQuery();
  const [modal, modalContextHolder] = Modal.useModal();
  // The second slot is the holder: without rendering it the toasts and the
  // confirm dialogs are silently dropped (a useMessage/useModal contract).
  const [messageApi, messageContextHolder] = message.useMessage();
  const query = useVpnCoreConfig(core);
  const { saveConfig } = useVpnCoreMutations();

  const targets = useMemo(() => query.data?.targets ?? [], [query.data]);
  const [selected, setSelected] = useState('');
  const [saving, setSaving] = useState(false);
  const [health, setHealth] = useState<string>('');
  // The in-flight editor buffer, tagged with the target it was typed against.
  const [edit, setEdit] = useState<{ label: string; text: string } | null>(null);

  // Both derived during render instead of synced by effects: the stored label
  // falls back to the first target when it no longer exists, and the textarea
  // shows the fetched config until the user types against the current target.
  const selectedLabel = targets.some((target) => targetLabel(target) === selected)
    ? selected
    : targets[0]
      ? targetLabel(targets[0])
      : '';
  const current = targets.find((target) => targetLabel(target) === selectedLabel);
  const text = edit && edit.label === selectedLabel ? edit.text : (current?.Text ?? '');
  const setText = (value: string) => setEdit({ label: selectedLabel, text: value });

  const onSave = useCallback(async () => {
    if (!core || !current) return;
    setSaving(true);
    try {
      const result = await saveConfig(core, current.InboundId ?? 0, current.File ?? '', text);
      if (result) {
        const health = result.health;
        // Reverted outranks ok: a rollback restarts the core back to the
        // last-known-good file, so the daemon runs but the edit did not land.
        if (health?.reverted) {
          messageApi.warning(t('pages.core.configReverted'));
        } else if ((health?.ok ?? false) && health?.logs) {
          messageApi.success(t('pages.core.toasts.configSaved'));
        } else if (health?.ok ?? false) {
          messageApi.success(t('pages.core.toasts.configSaved'));
        } else {
          messageApi.warning(t('pages.core.configRestartFailed'));
        }
        setHealth(health?.logs ?? '');
        setEdit(null); // the stored state is what the editor now shows
      } else {
        messageApi.error(t('somethingWentWrong'));
      }
    } finally {
      setSaving(false);
    }
  }, [core, current, text, saveConfig, messageApi, t]);

  // The stored file's current text: what "clean" means for this target.
  const isDirty = edit != null && current != null && edit.text !== (current.Text ?? '');

  const onCloseEditor = useCallback(() => {
    if (isDirty) {
      modal.confirm({
        title: t('pages.core.unsavedTitle'),
        content: t('pages.core.unsavedHint'),
        okText: t('discard'),
        okType: 'danger',
        cancelText: t('cancel'),
        onOk: () => {
          setEdit(null);
          onClose();
        },
      });
      return;
    }
    onClose();
  }, [isDirty, modal, t, onClose]);

  return (
    <>
      {modalContextHolder}
      {messageContextHolder}
      <Modal
        open={core !== null}
        onCancel={onCloseEditor}
        footer={[
          <Button key="reload" onClick={() => void query.refetch()}>
            {t('refresh')}
          </Button>,
          <Button
            key="save"
            type="primary"
            loading={saving}
            disabled={!current || !isDirty}
            onClick={onSave}
          >
            {t('save')}
          </Button>,
        ]}
        title={t('pages.core.configTitle', { core: core || '' })}
        width={isMobile ? '100vw' : 960}
        style={isMobile ? { top: 0, paddingBottom: 0, maxWidth: '100vw' } : undefined}
      >
        <Spin spinning={query.isFetching} aria-live="off">
          {targets.length === 0 && !query.isFetching ? (
            <Alert type="info" showIcon message={t('pages.core.noConfigTargets')} />
          ) : (
            <>
              <Space direction="vertical" style={{ width: '100%' }} size="middle">
                <Tooltip title={t('pages.core.configTargetHint')}>
                  <Select
                    style={{ width: '100%' }}
                    value={selectedLabel || undefined}
                    onChange={setSelected}
                    aria-label={t('pages.core.config')}
                    options={targets.map((target) => ({
                      value: targetLabel(target),
                      label: targetDisplay(target),
                    }))}
                  />
                </Tooltip>
                <textarea
                  value={text}
                  onChange={(event) => setText(event.target.value)}
                  spellCheck={false}
                  style={{
                    width: '100%',
                    minHeight: isMobile ? 240 : 360,
                    fontFamily: 'monospace',
                    fontSize: 12,
                    whiteSpace: 'pre',
                    tabSize: 4,
                  }}
                />
                {current && (
                  <Alert
                    type="info"
                    showIcon
                    message={`${t('pages.core.configMode')}: replace`}
                    description={t('pages.core.configModeHint')}
                  />
                )}
                {health && (
                  <pre style={{ maxHeight: 160, overflow: 'auto', whiteSpace: 'pre-wrap' }}>
                    {health}
                  </pre>
                )}
              </Space>
            </>
          )}
        </Spin>
      </Modal>
    </>
  );
}

function targetLabel(target: CoreConfigTarget): string {
  return `${target.InboundId ?? 0}:${target.File ?? ''}`;
}

function targetDisplay(target: CoreConfigTarget): string {
  const owner = target.InboundId ? `${target.Remark || `#${target.InboundId}`} · ` : '';
  const name = target.Label || target.File;
  return `${owner}${name} (${target.Path})`;
}
