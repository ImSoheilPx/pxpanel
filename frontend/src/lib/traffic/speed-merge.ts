import type { InboundSpeedEntry } from '@/pages/inbounds/list/types';

// The shape of one tag's traffic delta as the WS polls deliver it. Kept local
// so this module has no import cycle with useInbounds (which re-exports it).
export interface SpeedDelta {
  Tag?: string;
  IsInbound?: boolean;
  Up?: number;
  Down?: number;
}

// How long a zero/idle window keeps showing the last active speed before the
// entry is dropped. Two poll windows: bursty sources (chat-heavy mtproto
// clients especially) alternate traffic/no-traffic windows, and clearing on
// the first zero made the Speed column flicker between a value and "—".
export const SPEED_HOLD_MULTIPLIER = 2;

// mergeInboundSpeed folds one poll's deltas into the speed map. It is pure so
// the bursty-hold behaviour is testable without a websocket: for every inbound
// id in scope, a non-zero delta replaces the entry (and refreshes its hold),
// a zero or missing delta keeps the entry while its hold is fresh, and only an
// entry whose hold expired is dropped.
//
// `inScopeIds` = the ids the caller scopes to this poll (e.g. local, node or
// mtproto inbounds); ids outside the scope are left untouched — each poll only
// ever writes its own rows.
export function mergeInboundSpeed(
  prev: Record<number, InboundSpeedEntry>,
  deltas: Map<string, SpeedDelta>,
  tagToIds: Map<string, number[]>,
  windowSeconds: number,
  now: number,
  holds: Map<number, number>,
): Record<number, InboundSpeedEntry> {
  const next = { ...prev };
  const holdMs = windowSeconds * SPEED_HOLD_MULTIPLIER * 1000;
  for (const [tag, ids] of tagToIds) {
    const delta = deltas.get(tag);
    const active = !!delta && ((delta.Up || 0) > 0 || (delta.Down || 0) > 0);
    for (const id of ids) {
      if (active) {
        next[id] = {
          up: (delta!.Up || 0) / windowSeconds,
          down: (delta!.Down || 0) / windowSeconds,
        };
        holds.set(id, now);
      } else if (holds.get(id) !== undefined && now - holds.get(id)! < holdMs) {
        // Hold: keep showing the last active speed through zero/idle windows.
      } else if (holds.get(id) !== undefined) {
        holds.delete(id);
        delete next[id];
      } else {
        delete next[id];
      }
    }
  }
  return next;
}
