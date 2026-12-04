import type { ClientRecord } from '@/hooks/useClients';

export type ClientBucket = 'active' | 'deactive' | 'depleted' | 'expiring';

// Bucket rules shared by the summary cards, the status column, the mobile
// cards, and the row tint (#7084): depleted/ended beats disabled, and the
// "expiring" amber state only applies to clients that are still enabled.
export function clientBucket(
  row: ClientRecord | null | undefined,
  expireDiff: number | undefined,
  trafficDiff: number | undefined,
): ClientBucket | null {
  if (!row) return null;
  const traffic = row.traffic || {};
  const used = (traffic.up || 0) + (traffic.down || 0);
  const total = row.totalGB || 0;
  const now = Date.now();
  const expired = (row.expiryTime ?? 0) > 0 && (row.expiryTime ?? 0) <= now;
  const exhausted = total > 0 && used >= total;
  if (expired || exhausted) return 'depleted';
  if (!row.enable) return 'deactive';
  const nearExpiry = (row.expiryTime ?? 0) > 0 && (row.expiryTime ?? 0) - now < (expireDiff || 0);
  const nearLimit = total > 0 && total - used < (trafficDiff || 0);
  if (nearExpiry || nearLimit) return 'expiring';
  return 'active';
}

// Row tint (#7084): amber while nearing depletion, red once depleted/ended.
export function clientRowClassName(
  row: ClientRecord,
  expireDiff: number | undefined,
  trafficDiff: number | undefined,
): string {
  const bucket = clientBucket(row, expireDiff, trafficDiff);
  if (bucket === 'depleted') return 'client-row-depleted';
  if (bucket === 'expiring') return 'client-row-expiring';
  return '';
}
