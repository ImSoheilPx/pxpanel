import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Button, Form, Input, InputNumber, Select, Space, Switch, message } from 'antd';
import { MinusCircleOutlined, PlusOutlined } from '@ant-design/icons';
import { useFormContext, useFieldArray, useWatch } from 'react-hook-form';

import type { VpnProtocol } from '@/schemas/api/vpn';
import { useVpnIkev2RemoteId, useVpnProtocolMutations } from '@/api/queries/useVpnProtocols';
import { downloadText } from '@/lib/download';
import { FormField } from '@/components/form/rhf';

/*
 * Per-protocol fields for the vpn-protocol inbounds (l2tp, pptp, openvpn, ...),
 * rendered inside the standard InboundFormModal's Protocol tab. The values live
 * on the form's loose `settings` object — the vpn backend stores them in the
 * same inbounds row's settings JSON, so no extra form state is needed. Every
 * field carries a tooltip: these controls (junk packets, FoU, PSKs, ...) are
 * opaque to anyone who has not run the underlying daemons before.
 */

type FieldKind = 'text' | 'number' | 'bool' | 'password' | 'select';

interface FieldDef {
  key: string;
  kind: FieldKind;
  min?: number;
  max?: number;
  /** 'select' only: the fixed value set, shown verbatim as the option labels. */
  options?: string[];
  /** Render this field only while the named sibling bool field is on. */
  showWhen?: string;
  /** Sibling text keys cleared when this bool field is switched off. */
  clears?: string[];
}

const COMMON_FIELDS: FieldDef[] = [
  { key: 'dns1', kind: 'text' },
  { key: 'dns2', kind: 'text' },
  { key: 'mtu', kind: 'number', min: 1000, max: 1500 },
  { key: 'userLimit', kind: 'number', min: 0 },
  { key: 'clientToClient', kind: 'bool' },
  { key: 'crossInbound', kind: 'bool' },
  { key: 'externalProxy', kind: 'bool' },
];

const PROTOCOL_FIELDS: Record<VpnProtocol, FieldDef[]> = {
  l2tp: [
    { key: 'ipsecEnable', kind: 'bool' },
    { key: 'ipsecPsk', kind: 'password' },
    { key: 'allowRaw', kind: 'bool' },
    ...COMMON_FIELDS,
  ],
  pptp: [...COMMON_FIELDS],
  openvpn: [
    { key: 'udpEnable', kind: 'bool' },
    { key: 'tcpEnable', kind: 'bool' },
    { key: 'friendlyName', kind: 'text' },
    { key: 'tlsCryptEnable', kind: 'bool' },
    ...COMMON_FIELDS,
  ],
  openconnect: [{ key: 'tlsUseFile', kind: 'bool' }, ...COMMON_FIELDS],
  sstp: [{ key: 'tlsUseFile', kind: 'bool' }, ...COMMON_FIELDS],
  ikev2: [
    { key: 'authMode', kind: 'text' },
    { key: 'psk', kind: 'password' },
    { key: 'serverAddr', kind: 'text' },
    { key: 'tlsUseFile', kind: 'bool' },
    ...COMMON_FIELDS,
  ],
  'wg-c': [
    { key: 'pskEnable', kind: 'bool' },
    { key: 'serverPubKey', kind: 'text' },
    ...COMMON_FIELDS,
  ],
  awg: [
    { key: 'pskEnable', kind: 'bool' },
    { key: 'serverPubKey', kind: 'text' },
    { key: 'jc', kind: 'number', min: 0 },
    { key: 'jmin', kind: 'number', min: 0 },
    { key: 'jmax', kind: 'number', min: 0 },
    { key: 's1', kind: 'number', min: 0 },
    { key: 's2', kind: 'number', min: 0 },
    { key: 'h1', kind: 'text' },
    { key: 'h2', kind: 'text' },
    { key: 'h3', kind: 'text' },
    { key: 'h4', kind: 'text' },
    ...COMMON_FIELDS,
  ],
  gre: [
    { key: 'ttl', kind: 'number', min: 1, max: 255 },
    { key: 'fouEnable', kind: 'bool' },
    { key: 'fouPort', kind: 'number', min: 0, max: 65535 },
    { key: 'ipsecEnable', kind: 'bool' },
    { key: 'ipsecPsk', kind: 'password' },
    { key: 'allowRaw', kind: 'bool' },
    ...COMMON_FIELDS,
  ],
  ssh: [
    { key: 'externalProxy', kind: 'bool' },
    { key: 'userLimit', kind: 'number', min: 0 },
    // Server-side connection hygiene: 0 disables keepalives / the session cap /
    // the idle deadline, loginGraceTime defaults to 30s server-side.
    { key: 'keepaliveInterval', kind: 'number', min: 0 },
    { key: 'keepaliveCountMax', kind: 'number', min: 0 },
    { key: 'maxSessions', kind: 'number', min: 0 },
    { key: 'idleTimeout', kind: 'number', min: 0 },
    { key: 'loginGraceTime', kind: 'number', min: 0 },
    { key: 'bannerEnable', kind: 'bool' },
    { key: 'banner', kind: 'text', showWhen: 'bannerEnable' },
  ],
  'mtproto-c': [
    { key: 'modeClassic', kind: 'bool' },
    { key: 'modeSecure', kind: 'bool' },
    { key: 'modeTls', kind: 'bool' },
    { key: 'tlsDomain', kind: 'text' },
    // Sponsored channel: the @MTProxybot ad tag credited to this inbound.
    // Turning middle-proxy mode on is the BE's call (it follows the tag); the
    // stored tag is emptied with the switch so a disabled section stays empty.
    { key: 'adtagEnable', kind: 'bool', clears: ['adtag'] },
    { key: 'adtag', kind: 'text', showWhen: 'adtagEnable' },
    { key: 'userLimit', kind: 'number', min: 0 },
  ],
  'mtproto-web': [
    // Telegram WEB-proxy relay: one profile per inbound, no user accounts. The
    // host/port/secret triple below is exactly what the tg://proxy deep link
    // carries, so it doubles as the share-link source.
    { key: 'port', kind: 'number', min: 0, max: 65535 },
    { key: 'host', kind: 'text' },
    { key: 'secretMode', kind: 'select', options: ['plain', 'dd'] },
    { key: 'secret', kind: 'password' },
    { key: 'carrierMode', kind: 'select', options: ['https', 'websocket'] },
    { key: 'tlsEnable', kind: 'bool' },
    { key: 'certFile', kind: 'text', showWhen: 'tlsEnable' },
    { key: 'keyFile', kind: 'text', showWhen: 'tlsEnable' },
    { key: 'backendPort', kind: 'number', min: 0, max: 65535 },
    { key: 'maxSessions', kind: 'number', min: 0 },
    { key: 'maskTitle', kind: 'text' },
  ],
};

// Relays without an address plane: no IP ranges to allocate, so the editor is
// hidden for them like the other clientless sidecars.
const NO_IP_RANGES: ReadonlySet<VpnProtocol> = new Set(['ssh', 'mtproto-c', 'mtproto-web']);

const CERT_PATHS: Partial<Record<VpnProtocol, string>> = {
  openvpn: 'generate-openvpn-certs',
  openconnect: 'generate-ocserv-cert',
  sstp: 'generate-sstp-cert',
  ikev2: 'generate-ikev2-cert',
};

export interface VpnProtocolFieldsProps {
  protocol: VpnProtocol;
  /** Saved inbound id, or null while adding (cert generation then posts unscoped). */
  inboundId: number | null;
}

export default function VpnProtocolFields({ protocol, inboundId }: VpnProtocolFieldsProps) {
  const { t } = useTranslation();
  const [messageApi, messageContextHolder] = message.useMessage();
  const { control, getValues, setValue } = useFormContext();
  const { generateCert, checkIkev2Cert } = useVpnProtocolMutations();
  const [certBusy, setCertBusy] = useState(false);
  const [certWarning, setCertWarning] = useState('');

  const fields = PROTOCOL_FIELDS[protocol];
  const certKind = CERT_PATHS[protocol];
  // Conditional fields (banner←bannerEnable, adtag←adtagEnable, cert/key
  // paths←tlsEnable) watch the settings blob once instead of one hook per
  // trigger key: the field list changes with the protocol, so a per-key hook
  // loop could not keep its order across a protocol switch.
  const settingsWatch = useWatch({ control, name: 'settings' }) as
    | Record<string, unknown>
    | undefined;

  const {
    fields: rangeFields,
    append,
    remove,
  } = useFieldArray({
    control,
    name: 'settings.ipRanges',
  });

  const onGenerateCert = useCallback(async () => {
    if (!certKind) return;
    setCertBusy(true);
    try {
      const msg = await generateCert(
        inboundId
          ? `/panel/api/inbounds/${inboundId}/${certKind}`
          : `/panel/api/inbounds/${certKind}`,
      );
      if (!msg?.success || !msg.obj) {
        messageApi.error(msg?.msg || t('somethingWentWrong'));
        return;
      }
      const obj = msg.obj as Record<string, unknown>;
      for (const [key, value] of Object.entries(obj)) {
        setValue(`settings.${key}`, value, { shouldDirty: true });
      }
      if (protocol !== 'openvpn') {
        setValue('settings.tlsUseFile', false, { shouldDirty: true });
      }
      messageApi.success(t('pages.vpnProtocols.toasts.certGenerated'));
    } finally {
      setCertBusy(false);
    }
  }, [certKind, inboundId, generateCert, messageApi, protocol, setValue, t]);

  const onCheckCert = useCallback(async () => {
    const check = await checkIkev2Cert((getValues('settings') ?? {}) as Record<string, unknown>);
    if (!check) {
      messageApi.error(t('somethingWentWrong'));
      return;
    }
    setCertWarning(check.warning || '');
    if (!check.warning) {
      messageApi.success(`${t('pages.vpnProtocols.fields.keyType')}: ${check.keyType}`);
    }
  }, [checkIkev2Cert, getValues, messageApi, t]);

  const onDownloadCertFiles = useCallback(() => {
    const current = (getValues('settings') ?? {}) as Record<string, unknown>;
    const cert = (current.certificate as string) || (current.caCert as string) || '';
    if (!cert) {
      messageApi.info(t('pages.vpnProtocols.noCertYet'));
      return;
    }
    if (current.caCert) downloadText('ca.crt', String(current.caCert), 'application/x-pem-file');
    if (current.certificate)
      downloadText('server.crt', String(current.certificate), 'application/x-pem-file');
    if (current.key) downloadText('server.key', String(current.key), 'application/x-pem-file');
  }, [getValues, messageApi, t]);

  return (
    <>
      {messageContextHolder}
      {!NO_IP_RANGES.has(protocol) && (
        <Form.Item
          label={t('pages.vpnProtocols.ipRanges')}
          tooltip={t('pages.vpnProtocols.ipRangesHint')}
        >
          {rangeFields.map((range, index) => (
            <Space key={range.id} style={{ display: 'flex', marginBottom: 8 }}>
              <FormField name={['settings', 'ipRanges', index]} noStyle>
                <Input
                  aria-label={`${t('pages.vpnProtocols.ipRanges')} ${index + 1}`}
                  placeholder="10.0.5.2-10.0.5.254"
                  style={{ width: 280 }}
                />
              </FormField>
              <MinusCircleOutlined
                aria-label={t('remove')}
                onClick={() => remove(index)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') remove(index);
                }}
                role="button"
                tabIndex={0}
              />
            </Space>
          ))}
          <Button size="small" icon={<PlusOutlined aria-hidden />} onClick={() => append('')}>
            {t('add')}
          </Button>
        </Form.Item>
      )}

      {fields
        .filter((field) => !field.showWhen || Boolean(settingsWatch?.[field.showWhen]))
        .map((field) => {
          // Bound outside the JSX so the clear callback sees a narrowed list.
          const clears = field.kind === 'bool' ? field.clears : undefined;
          return (
            <FormField
              key={field.key}
              name={['settings', field.key]}
              label={t(`pages.vpnProtocols.fields.${field.key}`)}
              tooltip={t(`pages.vpnProtocols.fields.${field.key}Hint`)}
              transform={
                field.kind === 'bool'
                  ? { input: (value: unknown) => Boolean(value) }
                  : field.kind === 'text' || field.kind === 'password' || field.kind === 'select'
                    ? { input: (value: unknown) => (typeof value === 'string' ? value : '') }
                    : {
                        input: (value: unknown) => (typeof value === 'number' ? value : undefined),
                        output: (value: unknown) => (value == null ? 0 : Number(value)),
                      }
              }
              valueProp={field.kind === 'bool' ? 'checked' : 'value'}
              onAfterChange={
                clears
                  ? (value) => {
                      // "empty when disabled": switching the section off drops
                      // the text it governed, so the stored blob never keeps a
                      // tag the switch says is off.
                      if (value) return;
                      for (const cleared of clears) {
                        setValue(`settings.${cleared}`, '', { shouldDirty: true });
                      }
                    }
                  : undefined
              }
            >
              {field.kind === 'bool' ? (
                <Switch />
              ) : field.kind === 'number' ? (
                <InputNumber min={field.min} max={field.max} />
              ) : field.kind === 'select' ? (
                <Select
                  options={(field.options ?? []).map((option) => ({
                    value: option,
                    label: option,
                  }))}
                  placeholder={field.options?.[0]}
                  style={{ width: 280 }}
                />
              ) : (
                <Input
                  type={field.kind === 'password' ? 'password' : 'text'}
                  style={{ width: 280 }}
                />
              )}
            </FormField>
          );
        })}

      {protocol === 'mtproto-c' && Boolean(settingsWatch?.adtagEnable) && (
        <Alert type="warning" showIcon message={t('pages.vpnProtocols.fields.adtagWarning')} />
      )}

      {certKind && (
        <>
          <Form.Item label={t('pages.vpnProtocols.certificate')}>
            <Space wrap>
              <Button loading={certBusy} onClick={onGenerateCert}>
                {t('pages.vpnProtocols.generateCert')}
              </Button>
              <Button onClick={onDownloadCertFiles}>{t('download')}</Button>
              {protocol === 'ikev2' && (
                <Button onClick={onCheckCert}>{t('pages.vpnProtocols.checkCert')}</Button>
              )}
            </Space>
          </Form.Item>
          {certWarning && <Alert type="warning" showIcon message={certWarning} />}
          {protocol === 'ikev2' && inboundId !== null && (
            <Ikev2RemoteIdLine inboundId={inboundId} />
          )}
        </>
      )}
    </>
  );
}

function Ikev2RemoteIdLine({ inboundId }: { inboundId: number }) {
  const { t } = useTranslation();
  const { data } = useVpnIkev2RemoteId(inboundId);
  if (!data?.remoteId) return null;
  return (
    <Form.Item
      label={t('pages.vpnProtocols.remoteId')}
      tooltip={t('pages.vpnProtocols.remoteIdHint')}
      htmlFor="vpn-ikev2-remote-id"
    >
      <Input id="vpn-ikev2-remote-id" value={data.remoteId} readOnly style={{ width: 280 }} />
    </Form.Item>
  );
}
