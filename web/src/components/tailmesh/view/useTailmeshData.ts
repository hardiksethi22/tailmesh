import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  TailmeshPeer,
  TailmeshPingResult,
  TailmeshSnapshot,
  TailmeshSnapshotSource,
} from '../../../types';
import { getStaticDemoSnapshot, simulateStaticDemoPing } from '../../../utils/staticDemo';
import { IS_STATIC_DEMO, type StreamStatus, type TailmeshSelection } from './types';

interface UseTailmeshDataInput {
  autoRefresh: boolean;
  refreshIntervalMs: number;
  updateSnapshot: (snapshot: TailmeshSnapshot | null) => void;
  onSnapshot?: (snapshot: TailmeshSnapshot) => void;
  onStreamStatus?: (status: StreamStatus) => void;
  onSourceChange?: (source: TailmeshSnapshotSource) => void;
  setSelection: React.Dispatch<React.SetStateAction<TailmeshSelection | null>>;
}

export function useTailmeshData({
  autoRefresh,
  refreshIntervalMs,
  updateSnapshot,
  onSnapshot,
  onStreamStatus,
  onSourceChange,
  setSelection,
}: UseTailmeshDataInput) {
  const [snapshot, setSnapshot] = useState<TailmeshSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [pingingIps, setPingingIps] = useState<Set<string>>(new Set());
  const [pingResultsByIp, setPingResultsByIp] = useState<Record<string, TailmeshPingResult>>({});
  const lastSseAtRef = useRef<number>(0);
  const sseLiveRef = useRef<boolean>(false);

  const effectiveIntervalMs = Math.max(5000, refreshIntervalMs);

  const applySnapshot = useCallback(
    (data: TailmeshSnapshot) => {
      const normalized: TailmeshSnapshot = {
        ...data,
        exposures: Array.isArray(data.exposures) ? data.exposures : [],
        peers: Array.isArray(data.peers) ? data.peers : [],
        edges: Array.isArray(data.edges) ? data.edges : [],
        subnetZones: Array.isArray(data.subnetZones) ? data.subnetZones : [],
        isolationChecks: Array.isArray(data.isolationChecks) ? data.isolationChecks : [],
        warnings: Array.isArray(data.warnings) ? data.warnings : [],
      };
      setSnapshot((prev) => {
        if (prev && prev.peers.length > 0 && normalized.peers.length === 0) {
          return { ...prev, warnings: normalized.warnings, collectedAt: normalized.collectedAt };
        }
        return normalized;
      });
      setSelection((cur) => {
        if (cur?.kind !== 'peer' || !cur.peer) return cur;
        const updated = normalized.peers.find((p) => p.id === cur.peer!.id);
        return updated ? { ...cur, peer: updated } : cur;
      });
      updateSnapshot(normalized);
      onSnapshot?.(normalized);
      onSourceChange?.(normalized.source);
      setError(null);
    },
    [onSnapshot, onSourceChange, setSelection, updateSnapshot],
  );

  const fetchSnapshot = useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        if (IS_STATIC_DEMO) {
          applySnapshot(getStaticDemoSnapshot());
          onStreamStatus?.('static');
        } else {
          const res = await fetch('/api/tailmesh');
          if (!res.ok) throw new Error(`Tailmesh API error (${res.status})`);
          const data = (await res.json()) as TailmeshSnapshot;
          applySnapshot(data);
        }
      } catch (err) {
        if (!silent) {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [applySnapshot, onStreamStatus],
  );

  useEffect(() => {
    void fetchSnapshot(false);
  }, [fetchSnapshot]);

  useEffect(() => {
    if (IS_STATIC_DEMO) {
      onStreamStatus?.('static');
      return;
    }
    if (!autoRefresh) {
      onStreamStatus?.('paused');
      return;
    }

    let es: EventSource | null = null;
    let reconnectTimer: number | null = null;
    let fallbackTimer: number | null = null;
    let disposed = false;

    const disconnect = () => {
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (es) {
        es.close();
        es = null;
      }
    };

    const connect = () => {
      if (disposed || es || document.visibilityState === 'hidden') return;
      onStreamStatus?.('connecting');
      es = new EventSource('/api/tailmesh/stream');
      es.onopen = () => {
        if (!disposed) {
          sseLiveRef.current = true;
          lastSseAtRef.current = Date.now();
          onStreamStatus?.('live');
        }
      };
      es.addEventListener('heartbeat', () => {
        if (!disposed) {
          sseLiveRef.current = true;
          lastSseAtRef.current = Date.now();
          onStreamStatus?.('live');
        }
      });
      es.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data) as TailmeshSnapshot;
          sseLiveRef.current = true;
          lastSseAtRef.current = Date.now();
          applySnapshot(data);
          onStreamStatus?.('live');
          setLoading(false);
        } catch {
          // Ignore malformed event payload
        }
      };
      es.onerror = () => {
        sseLiveRef.current = false;
        disconnect();
        if (!disposed && document.visibilityState !== 'hidden') {
          onStreamStatus?.('reconnecting');
          reconnectTimer = window.setTimeout(connect, 2500);
        }
      };
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        sseLiveRef.current = false;
        disconnect();
      } else {
        void fetchSnapshot(true);
        connect();
      }
    };

    const onFocus = () => {
      if (document.visibilityState !== 'hidden' && !sseLiveRef.current) {
        void fetchSnapshot(true);
      }
    };

    connect();
    // Allow a 2x interval grace window so a heartbeat emitted at KeepaliveInterval
    // does not race fallbackTimer and trigger spurious polling on a healthy stream.
    fallbackTimer = window.setInterval(() => {
      if (document.visibilityState === 'hidden') return;
      if (Date.now() - lastSseAtRef.current >= effectiveIntervalMs * 2) {
        sseLiveRef.current = false;
        onStreamStatus?.('polling');
        void fetchSnapshot(true);
      }
    }, effectiveIntervalMs);

    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('focus', onFocus);
    return () => {
      disposed = true;
      sseLiveRef.current = false;
      disconnect();
      if (fallbackTimer !== null) window.clearInterval(fallbackTimer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('focus', onFocus);
    };
  }, [applySnapshot, autoRefresh, effectiveIntervalMs, fetchSnapshot, onStreamStatus]);

  const pingPeer = useCallback(
    async (peer: TailmeshPeer) => {
      if (!peer.tailscaleIp) return;
      setPingingIps((prev) => new Set(prev).add(peer.tailscaleIp));
      try {
        let result: TailmeshPingResult;
        if (IS_STATIC_DEMO) {
          await new Promise((resolve) => window.setTimeout(resolve, 260));
          result = simulateStaticDemoPing(peer.tailscaleIp);
        } else {
          const res = await fetch('/api/ping', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ targetIp: peer.tailscaleIp }),
          });
          if (!res.ok) {
            const body = (await res.json().catch(() => ({}))) as { error?: string };
            throw new Error(body.error || `Ping failed (${res.status})`);
          }
          result = (await res.json()) as TailmeshPingResult;
        }
        setPingResultsByIp((prev) => ({ ...prev, [result.targetIp]: result }));

        const resolveNextConn = (current: TailmeshPeer['connectionType']): TailmeshPeer['connectionType'] =>
          current === 'self'
            ? 'self'
            : result.connectionType === 'local'
              ? 'self'
              : result.connectionType === 'unreachable'
                ? current
                : result.connectionType;

        setSnapshot((cur) => {
          if (!cur) return cur;
          const pingedPeerIds = new Set<string>();
          const updatedPeers: TailmeshPeer[] = cur.peers.map((p): TailmeshPeer => {
            if (p.tailscaleIp !== result.targetIp) return p;
            pingedPeerIds.add(p.id);
            return {
              ...p,
              latencyMs: result.latencyMs ?? p.latencyMs,
              connectionType: resolveNextConn(p.connectionType),
              relay: result.relay ?? p.relay,
              curAddr: result.endpoint ?? p.curAddr,
            };
          });
          const updatedEdges = cur.edges.map((e) => {
            if (!pingedPeerIds.has(e.targetPeerId) && !pingedPeerIds.has(e.sourcePeerId)) return e;
            if (e.kind !== 'transport' && e.kind !== 'policy') return e;
            const targetPeer = updatedPeers.find((p) => p.id === e.targetPeerId);
            const nextEdgeConn =
              targetPeer && targetPeer.connectionType !== 'self'
                ? targetPeer.connectionType
                : resolveNextConn(e.connectionType || 'direct');
            const nextLatency = result.latencyMs ?? e.latencyMs;
            const nextRelay = result.relay ?? e.relay;
            return {
              ...e,
              connectionType: nextEdgeConn,
              relay: nextRelay,
              latencyMs: nextLatency,
              label:
                e.kind === 'transport'
                  ? nextEdgeConn === 'derp'
                    ? `DERP${nextRelay ? `:${nextRelay}` : ''}${nextLatency ? ` · ${nextLatency}ms` : ''}`
                    : `Direct${nextLatency ? ` · ${nextLatency}ms` : ''}`
                  : e.label,
            };
          });
          return { ...cur, peers: updatedPeers, edges: updatedEdges };
        });

        setSelection((cur) => {
          if (cur?.kind !== 'peer' || !cur.peer || cur.peer.tailscaleIp !== result.targetIp) {
            return cur;
          }
          return {
            ...cur,
            peer: {
              ...cur.peer,
              latencyMs: result.latencyMs ?? cur.peer.latencyMs,
              connectionType: resolveNextConn(cur.peer.connectionType),
              relay: result.relay ?? cur.peer.relay,
              curAddr: result.endpoint ?? cur.peer.curAddr,
            },
          };
        });
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setPingingIps((prev) => {
          const next = new Set(prev);
          next.delete(peer.tailscaleIp);
          return next;
        });
      }
    },
    [setSelection],
  );

  return { snapshot, loading, error, pingingIps, pingResultsByIp, fetchSnapshot, pingPeer };
}
