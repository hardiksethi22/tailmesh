import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getStaticDemoSnapshot } from '../../../utils/staticDemo';
import { useTailmeshData } from './useTailmeshData';
import type { StreamStatus } from './types';

class MockEventSource {
  static instances: MockEventSource[] = [];
  url: string;
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, Array<(ev: MessageEvent) => void>>();

  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }

  addEventListener(type: string, cb: (ev: MessageEvent) => void) {
    const list = this.listeners.get(type) ?? [];
    list.push(cb);
    this.listeners.set(type, list);
  }

  emit(type: string, data = '{}') {
    const ev = { data } as MessageEvent;
    for (const cb of this.listeners.get(type) ?? []) cb(ev);
  }

  close() {
    this.closed = true;
  }
}

describe('useTailmeshData SSE heartbeat and fallback polling', () => {
  const origES = globalThis.EventSource;
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    vi.useFakeTimers();
    MockEventSource.instances = [];
    globalThis.EventSource = MockEventSource as unknown as typeof EventSource;
    globalThis.fetch = vi.fn(async () => ({
      ok: true,
      json: async () => getStaticDemoSnapshot(),
    })) as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.EventSource = origES;
    globalThis.fetch = origFetch;
  });

  it('does not poll /api/tailmesh while healthy SSE emits heartbeat events', async () => {
    const statuses: StreamStatus[] = [];
    const updateSnapshot = vi.fn();
    const onStreamStatus = (s: StreamStatus) => statuses.push(s);
    const setSelection = vi.fn();
    renderHook(() =>
      useTailmeshData({
        autoRefresh: true,
        refreshIntervalMs: 15000,
        updateSnapshot,
        onStreamStatus,
        setSelection,
      }),
    );

    await act(async () => {
      await Promise.resolve();
    });

    const es = MockEventSource.instances[0];
    expect(es).toBeDefined();
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);

    act(() => {
      es.onopen?.();
      es.onmessage?.({ data: JSON.stringify(getStaticDemoSnapshot()) } as MessageEvent);
    });

    // Advance 45s with heartbeats every 15s (no data frames).
    for (let i = 0; i < 3; i++) {
      await act(async () => {
        vi.advanceTimersByTime(14000);
        es.emit('heartbeat', '{}');
        vi.advanceTimersByTime(1000);
      });
    }

    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    expect(statuses).not.toContain('polling');
  });

  it('falls back to polling if SSE goes silent and reconnects on error', async () => {
    const statuses: StreamStatus[] = [];
    const updateSnapshot = vi.fn();
    const onStreamStatus = (s: StreamStatus) => statuses.push(s);
    const setSelection = vi.fn();
    renderHook(() =>
      useTailmeshData({
        autoRefresh: true,
        refreshIntervalMs: 5000,
        updateSnapshot,
        onStreamStatus,
        setSelection,
      }),
    );

    await act(async () => {
      await Promise.resolve();
    });

    const first = MockEventSource.instances[0];
    act(() => {
      first.onopen?.();
    });

    await act(async () => {
      vi.advanceTimersByTime(12000);
    });

    expect(statuses).toContain('polling');
    expect((globalThis.fetch as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(1);

    act(() => {
      first.onerror?.();
    });
    expect(first.closed).toBe(true);
    expect(statuses).toContain('reconnecting');

    await act(async () => {
      vi.advanceTimersByTime(2500);
    });
    expect(MockEventSource.instances.length).toBe(2);
  });
});
