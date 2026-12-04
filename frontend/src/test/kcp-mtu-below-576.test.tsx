import { fireEvent, render } from '@testing-library/react';
import { FormProvider, useForm } from 'react-hook-form';
import { describe, expect, it } from 'vitest';

import { KcpStreamSettingsSchema } from '@/schemas/protocols/stream/kcp';
import KcpForm from '@/pages/inbounds/form/transport/kcp';

/*
 * xray-core's kcp config builder rejects MTU below 21 ("MTU must be at least
 * 21") and no longer enforces the historical 576 floor (#7132). The form and
 * schema must accept everything the current core accepts.
 */

function KcpHarness() {
  const methods = useForm<{ streamSettings: { kcpSettings: { mtu?: number } } }>({
    defaultValues: { streamSettings: { kcpSettings: { mtu: 1350 } } },
  });
  return (
    <FormProvider {...methods}>
      <KcpForm />
    </FormProvider>
  );
}

describe('mKCP MTU accepts the core minimum (#7132)', () => {
  it('parses MTU below 576 down to the core floor of 21', () => {
    expect(KcpStreamSettingsSchema.parse({ mtu: 500 }).mtu).toBe(500);
    expect(KcpStreamSettingsSchema.parse({ mtu: 21 }).mtu).toBe(21);
  });

  it('keeps the core ceiling and rejects below the floor', () => {
    expect(KcpStreamSettingsSchema.parse({ mtu: 1460 }).mtu).toBe(1460);
    expect(() => KcpStreamSettingsSchema.parse({ mtu: 20 })).toThrow();
    expect(() => KcpStreamSettingsSchema.parse({ mtu: 1461 })).toThrow();
  });

  it('defaults to the core default 1350', () => {
    expect(KcpStreamSettingsSchema.parse({}).mtu).toBe(1350);
  });

  it('the mKCP form keeps a sub-576 MTU typed by the operator', () => {
    const { container } = render(<KcpHarness />);
    const mtu = container.querySelector('input[role="spinbutton"]') as HTMLInputElement;
    fireEvent.change(mtu, { target: { value: '500' } });
    fireEvent.blur(mtu);
    expect(mtu.value).toBe('500');
  });
});
