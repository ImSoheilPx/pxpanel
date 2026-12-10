import { describe, expect, it } from 'vitest';

import { mergeInboundSpeed } from '@/lib/traffic/speed-merge';

const WIN = 10; // the mtproto window (s)
const T0 = 1_000_000;

function deltas(entries: [string, number, number][]) {
  return new Map(entries.map(([tag, up, down]) => [tag, { Tag: tag, Up: up, Down: down }]));
}

function tagMap(...pairs: [string, number][]): Map<string, number[]> {
  const m = new Map<string, number[]>();
  for (const [tag, id] of pairs) m.set(tag, [id]);
  return m;
}

describe('mergeInboundSpeed', () => {
  it('converts a non-zero delta into a per-second speed and refreshes the hold', () => {
    const holds = new Map<number, number>();
    const next = mergeInboundSpeed(
      {},
      deltas([['mt-1', 2048, 512]]),
      tagMap(['mt-1', 7]),
      WIN,
      T0,
      holds,
    );
    expect(next[7]).toEqual({ up: 204.8, down: 51.2 });
    expect(holds.get(7)).toBe(T0);
  });

  it('keeps the last speed through a zero window inside the hold', () => {
    const holds = new Map<number, number>([[7, T0]]);
    const prev = { 7: { up: 204.8, down: 51.2 } };
    const within = T0 + WIN * 2 * 1000 - 1; // just inside 2 windows
    const next = mergeInboundSpeed(
      prev,
      deltas([['mt-1', 0, 0]]),
      tagMap(['mt-1', 7]),
      WIN,
      within,
      holds,
    );
    expect(next[7]).toEqual(prev[7]);
  });

  it('keeps the last speed when the tag is absent from the window', () => {
    const holds = new Map<number, number>([[7, T0]]);
    const prev = { 7: { up: 204.8, down: 51.2 } };
    const next = mergeInboundSpeed(prev, deltas([]), tagMap(['mt-1', 7]), WIN, T0 + 15_000, holds);
    expect(next[7]).toEqual(prev[7]);
  });

  it('clears the entry once the hold expires', () => {
    const holds = new Map<number, number>([[7, T0]]);
    const prev = { 7: { up: 204.8, down: 51.2 } };
    const expired = T0 + WIN * 2 * 1000 + 1;
    const next = mergeInboundSpeed(
      prev,
      deltas([['mt-1', 0, 0]]),
      tagMap(['mt-1', 7]),
      WIN,
      expired,
      holds,
    );
    expect(next[7]).toBeUndefined();
    expect(holds.has(7)).toBe(false);
  });

  it('never held an entry: an idle row stays cleared (no stale resurrection)', () => {
    const holds = new Map<number, number>();
    const next = mergeInboundSpeed({}, deltas([]), tagMap(['mt-1', 9]), WIN, T0, holds);
    expect(next[9]).toBeUndefined();
  });

  it('does not touch ids outside this poll scope', () => {
    const holds = new Map<number, number>([[8, T0]]);
    const prev = { 8: { up: 1, down: 1 } };
    // mt-1 maps to id 7 only; id 8 belongs to another scope's poll.
    const next = mergeInboundSpeed(
      prev,
      deltas([['mt-1', 100, 100]]),
      tagMap(['mt-1', 7]),
      WIN,
      T0,
      holds,
    );
    expect(next[8]).toEqual(prev[8]);
    expect(next[7]).toEqual({ up: 10, down: 10 });
  });
});
