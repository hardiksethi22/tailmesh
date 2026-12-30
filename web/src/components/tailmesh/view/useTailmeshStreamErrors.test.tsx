import { act, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getStaticDemoSnapshot } from '../../../utils/staticDemo';
import { useTailmeshData } from './useTailmeshData';
import type { StreamStatus } from './types';

class ReconnectMockEventSource {
  static instances: ReconnectMockEventSource[] = [];
  closed = false;
  onopen: (() => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(public url: string) {
    ReconnectMockEventSource.instances.push(this);
  }
  addEventListener() {}
  close() {
    this.closed = true;
  }
}

describe('useTailmeshData error states and stream reconnect', () => {
  const origES = globalThis.EventSource;
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    vi.useFakeTimers();
    ReconnectMockEventSource.instances = [];
    globalThis.EventSource = ReconnectMockEventSource as unknown as typeof EventSource;
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.EventSource = origES;
    globalThis.fetch = origFetch;
  });

  it('surfaces HTTP fetch errors and ignores malformed SSE payloads', async () => {
    globalThis.fetch = vi.fn(async () => ({
      ok: false,
      status: 503,
      json: async () => ({ error: 'unavailable' }),
    })) as unknown as typeof fetch;

    const updateSnapshot = vi.fn();
    const setSelection = vi.fn();
    const { result } = renderHook(() =>
      useTailmeshData({
        autoRefresh: true,
        refreshIntervalMs: 15000,
        updateSnapshot,
        setSelection,
      }),
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(result.current.error).toContain('503');
    expect(result.current.loading).toBe(false);

    // Malformed SSE frame does not crash or overwrite error.
    const es = ReconnectMockEventSource.instances[0];
    act(() => {
      es.onmessage?.({ data: '{not-json' } as MessageEvent);
    });
    expect(result.current.error).toContain('503');
  });

  it('surfaces POST /api/ping failures and clears pingingIps', async () => {
    const snap = getStaticDemoSnapshot();
    const targetPeer = snap.peers.find((p) => p.tailscaleIp)!;
    globalThis.fetch = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).includes('/api/ping')) {
        return {
          ok: false,
          status: 429,
          json: async () => ({ error: 'rate limit exceeded' }),
        };
      }
      return { ok: true, status: 200, json: async () => snap };
    }) as unknown as typeof fetch;

    const updateSnapshot = vi.fn();
    const setSelection = vi.fn();
    const { result } = renderHook(() =>
      useTailmeshData({
        autoRefresh: false,
        refreshIntervalMs: 15000,
        updateSnapshot,
        setSelection,
      }),
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    await act(async () => {
      await result.current.pingPeer(targetPeer);
    });

    expect(result.current.error).toBe('rate limit exceeded');
    expect(result.current.pingingIps.size).toBe(0);
  });

  it('reconnects SSE after onerror and disconnects when tab is hidden', async () => {
    globalThis.fetch = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => getStaticDemoSnapshot(),
    })) as unknown as typeof fetch;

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
      await Promise.resolve();
    });

    const es1 = ReconnectMockEventSource.instances[0];
    act(() => {
      es1.onerror?.();
    });
    expect(es1.closed).toBe(true);
    expect(statuses).toContain('reconnecting');

    await act(async () => {
      vi.advanceTimersByTime(2500);
    });
    expect(ReconnectMockEventSource.instances).toHaveLength(2);

    const es2 = ReconnectMockEventSource.instances[1];
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(es2.closed).toBe(true);

    Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(ReconnectMockEventSource.instances).toHaveLength(3);
  });
});
