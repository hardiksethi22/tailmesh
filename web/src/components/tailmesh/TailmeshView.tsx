import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  FileCode2,
  Globe,
  Grid,
  KeyRound,
  Lock,
  Network,
  RefreshCw,
  Shield,
  ShieldCheck,
  ShieldOff,
  Table2,
  Waypoints,
} from 'lucide-react';
import {
  formatTailmeshPort,
  resolveCellVerification,
  resolveEdgeVerification,
  type TailmeshEdge,
  type TailmeshExposure,
  type TailmeshNodeAction,
  type TailmeshPeer,
  type TailmeshPingResult,
  type TailmeshReachabilityCell,
  type TailmeshSnapshot,
  type TailmeshSnapshotSource,
} from '../../types';
import { usePrivacy } from '../../utils/privacy';
import {
  getStaticDemoSnapshot,
  simulateStaticDemoPing,
} from '../../utils/staticDemo';
import { DetailSideCard } from '../DetailSideCard';
import { ExposureSummary } from '../ExposureSummary';
import { VERIFICATION_META, VerificationBadge } from '../VerificationBadge';
import { TailmeshGraph } from './TailmeshGraph';
import { TailmeshMatrix } from './TailmeshMatrix';
import { TailmeshPeersTable } from './TailmeshPeersTable';
import { TailmeshPolicyDiagrams } from './TailmeshPolicyDiagrams';

export type TailmeshViewMode = 'graph' | 'exposures' | 'policies' | 'matrix' | 'table';
export type StreamStatus = 'connecting' | 'live' | 'polling' | 'reconnecting' | 'paused' | 'static';
type PeerFilter = 'all' | 'servers' | 'direct' | 'derp';

const IS_STATIC_DEMO = import.meta.env.VITE_STATIC_DEMO === 'true';

export interface TailmeshSelection {
  kind: 'peer' | 'cell' | 'edge';
  peer?: TailmeshPeer;
  cell?: {
    cell: TailmeshReachabilityCell;
    srcPeer: TailmeshPeer;
    dstPeer: TailmeshPeer;
  };
  edge?: TailmeshEdge;
}

interface TailmeshViewProps {
  viewMode: TailmeshViewMode;
  onChangeViewMode: (mode: TailmeshViewMode) => void;
  nodeActions?: TailmeshNodeAction[];
  refreshIntervalMs?: number;
  onSnapshot?: (snapshot: TailmeshSnapshot) => void;
  onStreamStatus?: (status: StreamStatus) => void;
  onSourceChange?: (source: TailmeshSnapshotSource) => void;
}

function formatTraffic(bytes?: number): string {
  if (!bytes || bytes <= 0) return '—';
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}

export const TailmeshView: React.FC<TailmeshViewProps> = ({
  viewMode,
  onChangeViewMode,
  nodeActions,
  refreshIntervalMs = 15000,
  onSnapshot,
  onStreamStatus,
  onSourceChange,
}) => {
  const privacy = usePrivacy();
  const { updateSnapshot } = privacy;
  const [snapshot, setSnapshot] = useState<TailmeshSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [peerFilter, setPeerFilter] = useState<PeerFilter>('all');
  const [showSubnetZones, setShowSubnetZones] = useState(true);
  const [showAclPorts, setShowAclPorts] = useState(true);
  const [showBlockedBoundaries, setShowBlockedBoundaries] = useState(true);
  const [pingingIps, setPingingIps] = useState<Set<string>>(new Set());
  const [selection, setSelection] = useState<TailmeshSelection | null>(null);
  const clearSelection = useCallback(() => setSelection(null), []);
  const [pingResultsByIp, setPingResultsByIp] = useState<Record<string, TailmeshPingResult>>({});
  const lastSseAtRef = useRef<number>(0);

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
    [onSnapshot, onSourceChange, updateSnapshot],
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

  const hasPolicyLoaded = Boolean(snapshot?.policySummary.loaded);
  useEffect(() => {
    if (snapshot && !hasPolicyLoaded && viewMode === 'matrix') {
      onChangeViewMode('graph');
    }
  }, [snapshot, hasPolicyLoaded, viewMode, onChangeViewMode]);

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
        if (!disposed) onStreamStatus?.('live');
      };
      es.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data) as TailmeshSnapshot;
          lastSseAtRef.current = Date.now();
          applySnapshot(data);
          onStreamStatus?.('live');
          setLoading(false);
        } catch {
          // Ignore malformed event payload
        }
      };
      es.onerror = () => {
        disconnect();
        if (!disposed && document.visibilityState !== 'hidden') {
          onStreamStatus?.('reconnecting');
          reconnectTimer = window.setTimeout(connect, 2500);
        }
      };
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        disconnect();
      } else {
        void fetchSnapshot(true);
        connect();
      }
    };

    const onFocus = () => {
      if (document.visibilityState !== 'hidden') {
        void fetchSnapshot(true);
      }
    };

    connect();
    fallbackTimer = window.setInterval(() => {
      if (document.visibilityState === 'hidden') return;
      if (Date.now() - lastSseAtRef.current >= effectiveIntervalMs) {
        onStreamStatus?.('polling');
        void fetchSnapshot(true);
      }
    }, effectiveIntervalMs);

    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('focus', onFocus);
    return () => {
      disposed = true;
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
    [],
  );

  const filteredPeers = useMemo(() => {
    if (!snapshot) return [];
    return snapshot.peers.filter((p) => {
      if (peerFilter === 'servers') return Boolean(p.nodeId || p.tags.length > 0);
      if (peerFilter === 'direct') return p.connectionType === 'direct' || p.connectionType === 'self';
      if (peerFilter === 'derp') return p.connectionType === 'derp';
      return true;
    });
  }, [snapshot, peerFilter]);

  const peerFilterApplies =
    viewMode === 'graph' || viewMode === 'table' || (viewMode === 'matrix' && !hasPolicyLoaded);

  const exposuresByPeerId = useMemo(() => {
    const map = new Map<string, TailmeshExposure[]>();
    const seen = new Set<string>();
    const push = (exp: TailmeshExposure) => {
      if (seen.has(exp.id)) return;
      seen.add(exp.id);
      const list = map.get(exp.peerId) ?? [];
      list.push(exp);
      map.set(exp.peerId, list);
    };
    for (const exp of snapshot?.exposures || []) push(exp);
    for (const peer of snapshot?.peers || []) {
      for (const exp of peer.exposures || []) push(exp);
    }
    return map;
  }, [snapshot]);

  const allExposures = useMemo(() => {
    const out: TailmeshExposure[] = [];
    for (const list of exposuresByPeerId.values()) {
      for (const exp of list) out.push(exp);
    }
    return out;
  }, [exposuresByPeerId]);

  const summary = useMemo(() => {
    const peers = snapshot?.peers || [];
    const online = peers.filter((p) => p.online).length;
    const direct = peers.filter((p) => p.connectionType === 'direct').length;
    const derp = peers.filter((p) => p.connectionType === 'derp').length;
    const tagged = peers.filter((p) => p.tags.length > 0).length;
    const subnetRouters = peers.filter(
      (p) => p.approvedRoutes.length > 0 || p.advertisedRoutes.length > 0,
    ).length;
    const iso = snapshot?.isolationChecks || [];
    const isoPass = iso.filter((i) => i.status === 'pass').length;
    const funnelCount = allExposures.filter((e) => e.kind === 'funnel').length;
    const serveCount = allExposures.filter((e) => e.kind === 'serve').length;
    return {
      total: peers.length,
      online,
      direct,
      derp,
      tagged,
      subnetRouters,
      isoTotal: iso.length,
      isoPass,
      funnelCount,
      serveCount,
    };
  }, [snapshot, allExposures]);

  const peerById = useMemo(
    () => new Map((snapshot?.peers || []).map((p) => [p.id, p])),
    [snapshot?.peers],
  );

  const selectedPeerRules = useMemo(() => {
    if (selection?.kind !== 'peer' || !selection.peer || !snapshot) return { outbound: [], inbound: [] };
    const pid = selection.peer.id;
    const idx = snapshot.reachabilityMatrix.peerIds.indexOf(pid);
    if (idx === -1) return { outbound: [], inbound: [] };

    const outbound: Array<{ targetName: string; access: string; ports: string[] }> = [];
    const inbound: Array<{ sourceName: string; access: string; ports: string[] }> = [];

    snapshot.reachabilityMatrix.peerIds.forEach((otherId, otherIdx) => {
      if (otherId === pid) return;
      const otherPeer = peerById.get(otherId);
      const otherName = otherPeer
        ? privacy.redactHostName(otherPeer.nodeId || otherPeer.id, otherPeer.hostName)
        : otherId;

      const outCell = snapshot.reachabilityMatrix.cells[idx]?.[otherIdx];
      if (outCell && (outCell.access === 'full' || outCell.access === 'scoped')) {
        outbound.push({ targetName: otherName, access: outCell.access, ports: outCell.ports });
      }
      const inCell = snapshot.reachabilityMatrix.cells[otherIdx]?.[idx];
      if (inCell && (inCell.access === 'full' || inCell.access === 'scoped')) {
        inbound.push({ sourceName: otherName, access: inCell.access, ports: inCell.ports });
      }
    });

    return { outbound, inbound };
  }, [selection, snapshot, peerById, privacy]);

  const activePeer = selection?.kind === 'peer' ? selection.peer : undefined;
  const activePeerExposures = activePeer ? (exposuresByPeerId.get(activePeer.id) ?? []) : [];
  const activePeerPing = activePeer?.tailscaleIp ? pingResultsByIp[activePeer.tailscaleIp] : undefined;

  const sideCardMeta = useMemo(() => {
    if (!selection) return null;
    if (selection.kind === 'peer' && selection.peer) {
      const p = selection.peer;
      return {
        title: privacy.redactHostName(p.nodeId || p.id, p.hostName),
        subtitle: `${privacy.redactIp(p.tailscaleIp)} · ${p.os}${p.role ? ` · ${p.role}` : ''}`,
      };
    }
    if (selection.kind === 'cell' && selection.cell) {
      const { cell, srcPeer, dstPeer } = selection.cell;
      const srcName = privacy.redactHostName(srcPeer.nodeId || srcPeer.id, srcPeer.hostName);
      const dstName = privacy.redactHostName(dstPeer.nodeId || dstPeer.id, dstPeer.hostName);
      return {
        title: `${srcName} → ${dstName}`,
        subtitle: `Reachability: ${cell.access.toUpperCase()}`,
      };
    }
    if (selection.kind === 'edge' && selection.edge) {
      const e = selection.edge;
      const src = peerById.get(e.sourcePeerId);
      const dst = peerById.get(e.targetPeerId);
      const srcName = src ? privacy.redactHostName(src.nodeId || src.id, src.hostName) : e.sourcePeerId;
      const dstName = dst ? privacy.redactHostName(dst.nodeId || dst.id, dst.hostName) : privacy.redactText(e.targetPeerId);
      return {
        title: privacy.redactText(e.label),
        subtitle: `${srcName} → ${dstName} · ${e.kind}`,
      };
    }
    return null;
  }, [selection, peerById, privacy]);

  const viewTabs = useMemo(() => {
    const tabs: Array<{
      id: TailmeshViewMode;
      label: string;
      fullTitle: string;
      icon: React.ComponentType<{ className?: string }>;
      count?: number;
    }> = [
      { id: 'graph', label: 'Graph', fullTitle: 'Mesh Graph', icon: Network },
      {
        id: 'exposures',
        label: 'Exposures',
        fullTitle: 'Serve & Funnel Exposures',
        icon: Globe,
        count: allExposures.length,
      },
      ...(hasPolicyLoaded || (snapshot?.isolationChecks.length ?? 0) > 0
        ? [{ id: 'policies' as const, label: 'Policies', fullTitle: 'Policy & ACL Diagrams', icon: FileCode2 }]
        : []),
      ...(hasPolicyLoaded
        ? [{ id: 'matrix' as const, label: 'Matrix', fullTitle: 'Reachability Matrix', icon: Grid }]
        : []),
      { id: 'table', label: 'Table', fullTitle: 'Peers Table', icon: Table2 },
    ];
    return tabs;
  }, [allExposures.length, hasPolicyLoaded, snapshot?.isolationChecks.length]);

  const selectedCellVerification = selection?.kind === 'cell' && selection.cell
    ? resolveCellVerification(selection.cell.cell)
    : undefined;
  const selectedEdgeVerification = selection?.kind === 'edge' && selection.edge
    ? resolveEdgeVerification(selection.edge)
    : undefined;

  return (
    <div className="space-y-3.5">
      {/* Hairline View Toolbar */}
      <section className="pb-3 border-b border-[var(--surface-border)] space-y-2.5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              {snapshot?.tailnetName && (
                <span className="surface-chip rounded-full px-2.5 py-0.5 font-mono text-xs sm:text-[11px] ink-2">
                  {privacy.redactText(snapshot.tailnetName)}
                </span>
              )}
              {snapshot?.policySummary.previewVerified && (
                <span
                  title="Reachability reconciled against control-plane /acl/preview"
                  className="pill-ok inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px]"
                >
                  <ShieldCheck className="w-3 h-3 shrink-0" aria-hidden="true" />
                  /acl/preview
                  {snapshot.policySummary.aclPreviewCheckedCount
                    ? ` (${snapshot.policySummary.aclPreviewCheckedCount})`
                    : ''}
                </span>
              )}
            </div>

            <div className="flex lg:hidden items-center gap-2 shrink-0">
              {!IS_STATIC_DEMO && (
                <button
                  type="button"
                  aria-pressed={autoRefresh}
                  onClick={() => setAutoRefresh((v) => !v)}
                  className={`pressable inline-flex min-h-[40px] items-center gap-1.5 rounded-full border px-3 text-xs font-mono cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                    autoRefresh ? 'pill-ok' : 'surface-chip ink-3'
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      autoRefresh ? 'bg-emerald-400' : 'bg-current opacity-40'
                    }`}
                  />
                  {autoRefresh ? 'Stream' : 'Paused'}
                </button>
              )}
              <button
                type="button"
                onClick={() => void fetchSnapshot(false)}
                disabled={loading}
                aria-label="Refresh Tailmesh snapshot"
                className="surface-chip pressable inline-flex h-10 w-10 items-center justify-center rounded-full ink-2 cursor-pointer"
              >
                <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 w-full lg:w-auto">
            <div
              role="group"
              aria-label="Tailmesh view mode"
              className="surface-chip flex w-full sm:w-auto items-center gap-0.5 rounded-2xl p-1 overflow-x-auto scrollbar-none"
            >
              {viewTabs.map((tab) => {
                const Icon = tab.icon;
                const active = viewMode === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    aria-pressed={active}
                    title={tab.fullTitle}
                    onClick={() => onChangeViewMode(tab.id)}
                    className={`pressable inline-flex flex-1 sm:flex-initial justify-center items-center gap-1.5 rounded-xl px-2.5 py-1.5 min-h-[40px] sm:min-h-[32px] text-xs font-medium transition-[background-color,color,border-color] duration-150 ease-[var(--ease-out)] cursor-pointer whitespace-nowrap ${
                      active ? 'liquid-pill ink-1' : 'ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                    }`}
                  >
                    <Icon className="hidden sm:inline w-3.5 h-3.5 shrink-0" />
                    <span>{tab.label}</span>
                    {tab.count !== undefined && tab.count > 0 && (
                      <span
                        className={`font-mono text-[10.5px] tabular-nums ${
                          tab.id === 'exposures' && summary.funnelCount > 0
                            ? 'text-amber-300 font-semibold'
                            : 'ink-3'
                        }`}
                      >
                        {tab.count}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            {!IS_STATIC_DEMO && (
              <button
                type="button"
                aria-pressed={autoRefresh}
                onClick={() => setAutoRefresh((v) => !v)}
                title={
                  autoRefresh
                    ? 'Live SSE stream active (click to pause)'
                    : 'Stream paused (click to resume)'
                }
                className={`hidden lg:inline-flex pressable items-center gap-1.5 rounded-full border px-2.5 py-1.5 text-[11px] font-mono cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                  autoRefresh ? 'pill-ok' : 'surface-chip ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    autoRefresh ? 'bg-emerald-400' : 'bg-current opacity-40'
                  }`}
                />
                {autoRefresh ? 'Stream' : 'Paused'}
              </button>
            )}

            <button
              type="button"
              onClick={() => void fetchSnapshot(false)}
              disabled={loading}
              title="Refresh Tailmesh snapshot now"
              className="hidden lg:inline-flex surface-chip pressable rounded-full p-2 ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1 cursor-pointer"
              aria-label="Refresh Tailmesh snapshot"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {/* Inline Summary Metrics + Peer Filters + Graph Overlays */}
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 pt-2.5 border-t border-[var(--surface-border)]">
          <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-xs sm:text-[11px]">
            <span className="inline-flex items-center gap-1.5 ink-3">
              <span className="h-2 w-2 sm:h-1.5 sm:w-1.5 rounded-full bg-emerald-400" />
              <span>Online</span>
              <span className="font-mono font-semibold ink-1 tabular-nums">
                {summary.online}/{summary.total}
              </span>
            </span>

            <span className="inline-flex items-center gap-1.5 ink-3">
              <span>Direct / DERP</span>
              <span className="font-mono font-semibold tabular-nums">
                <span className="text-emerald-300">{summary.direct}</span>
                <span className="ink-3 mx-0.5">/</span>
                <span className={summary.derp > 0 ? 'text-amber-300' : 'ink-2'}>{summary.derp}</span>
              </span>
            </span>

            <span className="inline-flex items-center gap-1.5 ink-3">
              <Shield className="w-3.5 h-3.5 sm:w-3 sm:h-3 text-indigo-300" />
              <span>Tagged</span>
              <span className="font-mono font-semibold ink-1 tabular-nums">{summary.tagged}</span>
            </span>

            <span className="inline-flex items-center gap-1.5 ink-3">
              <Waypoints className="w-3.5 h-3.5 sm:w-3 sm:h-3 text-amber-300" />
              <span>Routers</span>
              <span className="font-mono font-semibold ink-1 tabular-nums">{summary.subnetRouters}</span>
            </span>

            {summary.funnelCount > 0 && (
              <button
                type="button"
                onClick={() => onChangeViewMode('exposures')}
                className="pill-funnel pressable inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums cursor-pointer"
              >
                <Globe className="w-3 h-3 shrink-0" aria-hidden="true" />
                {summary.funnelCount} Public Funnel
              </button>
            )}

            {summary.isoTotal > 0 && (
              <span className="inline-flex items-center gap-1.5 ink-3">
                <ShieldCheck
                  className={`w-3.5 h-3.5 sm:w-3 sm:h-3 ${
                    summary.isoPass === summary.isoTotal ? 'text-emerald-300' : 'text-amber-300'
                  }`}
                />
                <span>Isolation</span>
                <span className="font-mono font-semibold ink-1 tabular-nums">
                  {summary.isoPass}/{summary.isoTotal}
                </span>
              </span>
            )}

            {snapshot?.policySummary.packetFilterNodes && snapshot.policySummary.packetFilterNodes.length > 0 && (
              <span
                title={`Compiled PacketFilter reconciled from: ${snapshot.policySummary.packetFilterNodes.join(', ')}`}
                className="inline-flex items-center gap-1.5 ink-3"
              >
                <ShieldCheck className="w-3.5 h-3.5 sm:w-3 sm:h-3 text-emerald-300" />
                <span>PacketFilter</span>
                <span className="font-mono font-semibold ink-1 tabular-nums">
                  {snapshot.policySummary.packetFilterNodes.length}
                </span>
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {peerFilterApplies && (
              <div
                role="group"
                aria-label="Filter Tailmesh peers"
                className="surface-chip inline-flex max-w-full items-center gap-0.5 rounded-full p-0.5 overflow-x-auto scrollbar-none"
              >
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'servers', label: 'Servers' },
                    { id: 'direct', label: 'Direct' },
                    { id: 'derp', label: 'DERP' },
                  ] as const
                ).map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    aria-pressed={peerFilter === f.id}
                    onClick={() => setPeerFilter(f.id)}
                    className={`pressable rounded-full px-3 sm:px-2.5 py-1 min-h-[36px] sm:min-h-[28px] text-xs sm:text-[11px] font-medium transition-[background-color,color] duration-150 ease-[var(--ease-out)] cursor-pointer whitespace-nowrap ${
                      peerFilter === f.id ? 'liquid-pill ink-1' : 'ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            )}

            {viewMode === 'graph' && (
              <div
                role="group"
                aria-label="Graph overlays"
                className="hidden md:flex flex-wrap items-center gap-1.5 text-[11px]"
              >
                <button
                  type="button"
                  aria-pressed={showSubnetZones}
                  title="Toggle LAN Subnet Zones"
                  onClick={() => setShowSubnetZones((v) => !v)}
                  className={`pressable rounded-full border px-2.5 py-1 min-h-[28px] font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                    showSubnetZones ? 'badge-peach' : 'surface-chip ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                  }`}
                >
                  Zones
                </button>
                <button
                  type="button"
                  aria-pressed={showAclPorts}
                  title="Toggle ACL Port Labels"
                  onClick={() => setShowAclPorts((v) => !v)}
                  className={`pressable rounded-full border px-2.5 py-1 min-h-[28px] font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                    showAclPorts ? 'badge-sky' : 'surface-chip ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                  }`}
                >
                  ACL Ports
                </button>
                <button
                  type="button"
                  aria-pressed={showBlockedBoundaries}
                  title="Toggle Blocked Zero-Trust Boundaries"
                  onClick={() => setShowBlockedBoundaries((v) => !v)}
                  className={`pressable rounded-full border px-2.5 py-1 min-h-[28px] font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                    showBlockedBoundaries ? 'pill-err' : 'surface-chip ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                  }`}
                >
                  Blocked
                </button>
              </div>
            )}
          </div>
        </div>

        {(error || (snapshot && (snapshot.warnings.length > 0 || snapshot.policySummary.warnings.length > 0))) && (
          <div className="space-y-1.5">
            {error && (
              <div className="pill-err rounded-xl border px-3 py-2 text-xs">{privacy.redactText(error)}</div>
            )}
            {snapshot?.policySummary.warnings.map((w) => (
              <div
                key={w.id}
                className="pill-warn flex items-start gap-2 rounded-xl border px-3 py-2.5 text-[13px] sm:text-xs"
              >
                <AlertTriangle className="w-4 h-4 sm:w-3.5 sm:h-3.5 shrink-0 mt-0.5" />
                <div>
                  <span className="font-semibold">{privacy.redactText(w.title)}</span>
                  <span className="ml-1.5">{privacy.redactText(w.detail)}</span>
                </div>
              </div>
            ))}
            {snapshot?.warnings.map((w, i) => (
              <div key={i} className="surface-chip rounded-xl px-3 py-2 sm:py-1.5 text-xs sm:text-[11px] ink-2">
                {privacy.redactText(w)}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Collapsible Exposure Summary Bar (always accessible above Graph/Matrix/Table/Policies) */}
      {snapshot && viewMode !== 'exposures' && (allExposures.length > 0 || (snapshot.services?.length ?? 0) > 0) && (
        <ExposureSummary
          exposures={allExposures}
          services={snapshot.services}
          peers={snapshot.peers}
          onSelectPeer={(peer) => setSelection({ kind: 'peer', peer })}
          defaultOpen={false}
        />
      )}

      {/* Active Workspace View */}
      {!snapshot ? (
        <div className="liquid-glass rounded-3xl p-10 text-center text-[13px] sm:text-xs ink-3">
          {loading ? 'Collecting Tailmesh topology…' : 'No Tailmesh snapshot available.'}
        </div>
      ) : viewMode === 'exposures' ? (
        <ExposureSummary
          exposures={allExposures}
          services={snapshot.services}
          peers={snapshot.peers}
          onSelectPeer={(peer) => setSelection({ kind: 'peer', peer })}
          alwaysOpen
        />
      ) : peerFilterApplies && snapshot.peers.length > 0 && filteredPeers.length === 0 ? (
        <div className="liquid-glass rounded-3xl p-8 text-center space-y-3">
          <p className="text-[13px] sm:text-xs ink-2">
            No peers match the <span className="font-mono font-semibold ink-1">{peerFilter}</span> filter right now.
          </p>
          <button
            type="button"
            onClick={() => setPeerFilter('all')}
            className="liquid-pill inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-full px-4 sm:px-3.5 py-2 sm:py-1.5 text-[13px] sm:text-xs font-medium cursor-pointer"
          >
            Show All Peers ({snapshot.peers.length})
          </button>
        </div>
      ) : viewMode === 'graph' ? (
        <TailmeshGraph
          snapshot={snapshot}
          peers={filteredPeers}
          showSubnetZones={showSubnetZones}
          showAclPorts={showAclPorts}
          showBlockedBoundaries={showBlockedBoundaries}
          selectedPeerId={selection?.peer?.id ?? null}
          selectedEdgeId={selection?.edge?.id ?? null}
          onSelectPeer={(peer) => setSelection({ kind: 'peer', peer })}
          onSelectEdge={(edge) => setSelection({ kind: 'edge', edge })}
          onClearSelection={clearSelection}
          onToggleSubnetZones={() => setShowSubnetZones((v) => !v)}
          onToggleAclPorts={() => setShowAclPorts((v) => !v)}
          onToggleBlockedBoundaries={() => setShowBlockedBoundaries((v) => !v)}
        />
      ) : viewMode === 'policies' ? (
        <TailmeshPolicyDiagrams snapshot={snapshot} />
      ) : viewMode === 'matrix' && hasPolicyLoaded ? (
        <TailmeshMatrix
          snapshot={snapshot}
          selectedCellKey={
            selection?.cell ? `${selection.cell.srcPeer.id}->${selection.cell.dstPeer.id}` : null
          }
          onSelectCell={(cell, srcPeer, dstPeer) =>
            setSelection({ kind: 'cell', cell: { cell, srcPeer, dstPeer } })
          }
        />
      ) : (
        <TailmeshPeersTable
          peers={filteredPeers}
          exposures={allExposures}
          pingingIps={pingingIps}
          selectedPeerId={selection?.peer?.id ?? null}
          onSelectPeer={(peer) => setSelection({ kind: 'peer', peer })}
          onPingPeer={(peer) => void pingPeer(peer)}
        />
      )}

      {/* Slide-over Inspector Drawer */}
      <DetailSideCard
        inspector
        open={Boolean(selection && sideCardMeta)}
        title={sideCardMeta?.title || 'Mesh Details'}
        subtitle={sideCardMeta?.subtitle}
        onClose={() => setSelection(null)}
        footer={
          activePeer ? (
            <>
              {activePeer.tailscaleIp && (
                <button
                  type="button"
                  disabled={pingingIps.has(activePeer.tailscaleIp) || !activePeer.online || activePeer.connectionType === 'self'}
                  onClick={() => void pingPeer(activePeer)}
                  className="liquid-pill inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-full px-4 sm:px-3.5 py-2 sm:py-1.5 text-[13px] sm:text-xs font-medium cursor-pointer disabled:opacity-45"
                >
                  {pingingIps.has(activePeer.tailscaleIp) ? (
                    <RefreshCw className="w-4 h-4 sm:w-3.5 sm:h-3.5 animate-spin" />
                  ) : (
                    <Activity className="w-4 h-4 sm:w-3.5 sm:h-3.5 text-emerald-400" />
                  )}
                  Ping Peer
                </button>
              )}
              {nodeActions?.map((action) => (
                <button
                  key={action.id}
                  type="button"
                  onClick={() => action.onSelect(activePeer)}
                  className="surface-chip pressable inline-flex min-h-[44px] sm:min-h-[34px] items-center gap-1.5 rounded-full px-4 sm:px-3.5 py-2 sm:py-1.5 text-[13px] sm:text-xs font-medium ink-1 cursor-pointer"
                >
                  {action.label}
                </button>
              ))}
            </>
          ) : undefined
        }
      >
        {selection?.kind === 'peer' && activePeer && (
          <div className="space-y-4">
            {/* Serve & Funnel Exposures (surfaced first when present for immediate visibility) */}
            {activePeerExposures.length > 0 && (
              <section className="space-y-2">
                <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
                  Serve & Funnel Exposures
                </div>
                <div className="space-y-2">
                  {activePeerExposures.map((exp) => {
                    const isFunnel = exp.kind === 'funnel';
                    const dispHost = privacy.redactExposureHost(exp.hostName, exp.kind);
                    const dispPath = exp.path ? privacy.redactExposurePath(exp.path) : '';
                    const dispTarget = exp.target ? privacy.redactExposureTarget(exp.target) : '';
                    return (
                      <div
                        key={exp.id}
                        className={`rounded-xl border p-3 space-y-1.5 ${
                          isFunnel ? 'pill-funnel' : 'badge-sky'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold">
                            {isFunnel ? (
                              <Globe className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            ) : (
                              <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            )}
                            {isFunnel ? 'Public Funnel' : 'Tailnet Serve'}
                          </span>
                          <span className="rounded-md bg-black/15 px-1.5 py-0.5 font-mono text-[10.5px] uppercase">
                            {exp.source}
                          </span>
                        </div>
                        <div className="font-mono text-xs break-all">
                          {exp.protocol}://{dispHost}:{exp.port}
                          {dispPath && dispPath !== '/' ? dispPath : ''}
                        </div>
                        {dispTarget && (
                          <div className="font-mono text-[11px] opacity-90 break-all">
                            Target: {dispTarget}
                          </div>
                        )}
                        {isFunnel && (
                          <div className="text-[11px] font-sans opacity-90">
                            Reachable from the public internet without tailnet membership.
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            )}

            <section className="liquid-glass-subtle rounded-2xl p-4 sm:p-3.5 space-y-2.5 sm:space-y-2 text-[13px] sm:text-xs font-mono">
              <div className="text-xs sm:text-[10.5px] font-sans font-semibold uppercase tracking-wider ink-3 mb-1">
                Identity & WireGuard Transport
              </div>
              <div className="flex justify-between gap-2">
                <span className="ink-3">Status</span>
                <span className={activePeer.online ? 'text-emerald-300 font-semibold' : 'ink-3'}>
                  {activePeer.online ? 'Online' : 'Offline'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="ink-3">MagicDNS</span>
                <span className="truncate ink-1">{privacy.redactText(activePeer.dnsName)}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="ink-3">Transport</span>
                <span className="ink-1">
                  {activePeer.connectionType === 'derp'
                    ? `DERP:${privacy.redactRelay(activePeer.relay || 'rel')}`
                    : activePeer.connectionType}
                  {activePeer.latencyMs !== undefined ? ` · ${activePeer.latencyMs}ms` : ''}
                </span>
              </div>
              {activePeer.curAddr && (
                <div className="flex justify-between gap-2">
                  <span className="ink-3">Endpoint</span>
                  <span className="truncate ink-1">{privacy.redactText(activePeer.curAddr)}</span>
                </div>
              )}
              {activePeer.userLogin && (
                <div className="flex justify-between gap-2">
                  <span className="ink-3">User</span>
                  <span className="truncate ink-1">{privacy.redactUser(activePeer.userLogin)}</span>
                </div>
              )}
              <div className="flex justify-between gap-2">
                <span className="ink-3">Key Expiry</span>
                <span className="inline-flex items-center gap-1.5 ink-1">
                  <KeyRound className="w-4 h-4 sm:w-3 sm:h-3 shrink-0" />
                  {activePeer.expiryDisabled
                    ? 'Expiry disabled'
                    : activePeer.keyExpiry
                      ? activePeer.keyExpiry.slice(0, 10)
                      : 'Active'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="ink-3">Traffic RX / TX</span>
                <span className="ink-1">
                  {formatTraffic(activePeer.rxBytes)} / {formatTraffic(activePeer.txBytes)}
                </span>
              </div>
            </section>

            {(activePeer.tags.length > 0 ||
              activePeer.advertisedRoutes.length > 0 ||
              activePeer.exposedPorts?.length ||
              activePeer.services?.length) && (
              <section className="space-y-2">
                <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
                  Tags, Routes & Services
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {activePeer.tags.map((t) => (
                    <span key={t} className="badge-lavender rounded-lg border px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
                      {t}
                    </span>
                  ))}
                  {activePeer.advertisedRoutes.map((cidr) => (
                    <span
                      key={cidr}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px] ${
                        activePeer.approvedRoutes.includes(cidr) ? 'badge-peach' : 'pill-warn'
                      }`}
                    >
                      <Waypoints className="w-4 h-4 sm:w-3 sm:h-3" />
                      {privacy.redactText(cidr)}
                      {activePeer.approvedRoutes.includes(cidr) ? '' : ' (unapproved)'}
                    </span>
                  ))}
                  {activePeer.services?.map((svc) => (
                    <span key={svc} className="badge-mint rounded-lg border px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
                      {privacy.redactText(svc)}
                    </span>
                  ))}
                  {activePeer.exposedPorts?.map((ep) => (
                    <span key={ep} className="surface-chip rounded-lg px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px] ink-2">
                      {privacy.redactText(ep)}
                    </span>
                  ))}
                </div>
              </section>
            )}

            {activePeerPing && (
              <section className="surface-chip rounded-2xl p-3.5 sm:p-3 space-y-1.5 text-[13px] sm:text-xs">
                <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
                  Latest Peer Ping Probe
                </div>
                <div className="font-mono text-[13px] sm:text-xs ink-1">
                  {activePeerPing.reachable
                    ? `${activePeerPing.connectionType.toUpperCase()} · ${activePeerPing.latencyMs}ms${activePeerPing.relay ? ` (DERP:${privacy.redactRelay(activePeerPing.relay)})` : ''}`
                    : `Unreachable: ${privacy.redactText(activePeerPing.error || 'timeout')}`}
                </div>
                {activePeerPing.samples.length > 0 && (
                  <div className="space-y-0.5 font-mono text-xs sm:text-[10.5px] ink-3">
                    {activePeerPing.samples.map((s, i) => (
                      <div key={i}>
                        sample #{i + 1}: {s.latencyMs}ms via {privacy.redactText(s.via)}
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}

            {(selectedPeerRules.outbound.length > 0 || selectedPeerRules.inbound.length > 0) && (
              <section className="space-y-2">
                <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
                  Policy Reachability
                </div>
                {selectedPeerRules.outbound.length > 0 && (
                  <div className="space-y-1.5 sm:space-y-1">
                    <div className="text-xs sm:text-[11px] ink-3">Outbound Allowed</div>
                    {selectedPeerRules.outbound.map((r) => (
                      <div key={`out-${r.targetName}`} className="surface-chip flex min-h-[40px] sm:min-h-0 items-center justify-between gap-2 rounded-xl px-3 py-2 sm:py-1.5 text-[13px] sm:text-xs">
                        <span className="font-medium ink-1">→ {r.targetName}</span>
                        <span className="font-mono text-xs sm:text-[11px] ink-2">
                          {r.ports.includes('*') ? '*:*' : r.ports.map(formatTailmeshPort).join(', ')}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
                {selectedPeerRules.inbound.length > 0 && (
                  <div className="space-y-1.5 sm:space-y-1 pt-1">
                    <div className="text-xs sm:text-[11px] ink-3">Inbound Allowed</div>
                    {selectedPeerRules.inbound.map((r) => (
                      <div key={`in-${r.sourceName}`} className="surface-chip flex min-h-[40px] sm:min-h-0 items-center justify-between gap-2 rounded-xl px-3 py-2 sm:py-1.5 text-[13px] sm:text-xs">
                        <span className="font-medium ink-1">{r.sourceName} →</span>
                        <span className="font-mono text-xs sm:text-[11px] ink-2">
                          {r.ports.includes('*') ? '*:*' : r.ports.map(formatTailmeshPort).join(', ')}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}
          </div>
        )}

        {selection?.kind === 'cell' && selection.cell && selectedCellVerification && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-1.5">
              <span className="surface-chip rounded-full px-2.5 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px] uppercase ink-1">
                Access: {selection.cell.cell.access}
                {selection.cell.cell.conditional ? ' (conditional)' : ''}
              </span>
              <VerificationBadge
                verification={selectedCellVerification}
                detail={selection.cell.cell.verificationDetail || selection.cell.cell.drift}
              />
              {selection.cell.cell.ports.map((p) => (
                <span key={p} className="badge-sky shrink-0 whitespace-nowrap rounded-full border px-2.5 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
                  {formatTailmeshPort(p)}
                </span>
              ))}
            </div>

            {selection.cell.cell.via && selection.cell.cell.via.length > 0 && (
              <div className="surface-chip rounded-xl px-3 py-2 text-xs font-mono ink-2">
                via routers: {selection.cell.cell.via.map((v) => privacy.redactText(v)).join(', ')}
              </div>
            )}

            {VERIFICATION_META[selectedCellVerification].caveat && (
              <div className="badge-sky rounded-xl border p-3 text-xs leading-relaxed">
                {VERIFICATION_META[selectedCellVerification].caveat}
              </div>
            )}

            {(selection.cell.cell.drift || (selectedCellVerification === 'drift' && selection.cell.cell.verificationDetail)) && (
              <div className="pill-warn rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs space-y-1.5">
                <div className="font-semibold">Drift Diff — Local Estimate vs Enforced Policy</div>
                <pre className="font-mono text-xs sm:text-[11px] whitespace-pre-wrap break-words m-0">
                  {privacy.redactText(selection.cell.cell.drift || selection.cell.cell.verificationDetail || '')}
                </pre>
              </div>
            )}

            {selectedCellVerification !== 'drift' && selection.cell.cell.verificationDetail && (
              <div className="surface-chip rounded-xl px-3 py-2 text-xs font-mono ink-2 break-words">
                {privacy.redactText(selection.cell.cell.verificationDetail)}
              </div>
            )}

            {selection.cell.cell.matchingRules.length > 0 ? (
              <section className="space-y-2">
                <div className="text-xs sm:text-[11px] font-semibold uppercase tracking-wider ink-3">
                  Matching ACL / Grant Rules
                </div>
                {selection.cell.cell.matchingRules.map((r) => (
                  <div key={r.index} className="surface-chip rounded-xl p-3.5 sm:p-3 font-mono text-[13px] sm:text-xs ink-1 space-y-1">
                    <div className="text-xs sm:text-[11px] uppercase ink-3">{r.ruleType} · accept</div>
                    <div className="break-words">
                      {privacy.redactText(r.src.join(', '))} → {privacy.redactText(r.dst.join(', '))}
                    </div>
                    {r.srcPosture && r.srcPosture.length > 0 && (
                      <div className="text-xs sm:text-[11px] ink-3">srcPosture: {r.srcPosture.join(', ')}</div>
                    )}
                  </div>
                ))}
                {selection.cell.cell.conditions && selection.cell.cell.conditions.length > 0 && (
                  <div className="pill-warn rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs space-y-1">
                    <div className="font-semibold">
                      {selection.cell.cell.conditional
                        ? 'Access depends on conditions the policy file cannot confirm'
                        : 'Some matching rules depend on runtime conditions'}
                    </div>
                    <ul className="list-disc pl-4 space-y-0.5">
                      {selection.cell.cell.conditions.map((c) => (
                        <li key={c}>{c}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </section>
            ) : (
              <div className="surface-chip rounded-xl p-3.5 sm:p-3 text-[13px] sm:text-xs ink-3">
                {selection.cell.cell.access === 'denied'
                  ? 'No ACL or grant rule permits traffic along this path (default deny).'
                  : 'No ACL policy loaded; supply a policy file or Tailscale API access to evaluate exact rule paths.'}
              </div>
            )}

            {selection.cell.cell.isolationChecks.length > 0 && (
              <section className="space-y-2">
                <div className="text-xs sm:text-[11px] font-semibold uppercase tracking-wider ink-3">
                  Latest Isolation Probe Results
                </div>
                {selection.cell.cell.isolationChecks.map((iso) => (
                  <div
                    key={iso.id}
                    className={`rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs space-y-1 ${
                      iso.status === 'pass'
                        ? 'pill-ok'
                        : iso.status === 'fail'
                          ? 'pill-err'
                          : 'surface-chip ink-2'
                    }`}
                  >
                    <div className="font-semibold flex items-center justify-between gap-2">
                      <span>{privacy.redactText(iso.name)}</span>
                      <span className="font-mono text-xs sm:text-[11px] uppercase">{iso.status}</span>
                    </div>
                    {iso.detail && (
                      <div className="font-mono text-xs sm:text-[11px]">
                        {privacy.redactText(iso.detail)}
                      </div>
                    )}
                  </div>
                ))}
              </section>
            )}
          </div>
        )}

        {selection?.kind === 'edge' && selection.edge && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-1.5 font-mono text-xs">
              <span className="surface-chip rounded-full px-2.5 py-1 sm:py-0.5 ink-1">
                {selection.edge.kind}
              </span>
              {selection.edge.ruleType && (
                <span className="badge-sky shrink-0 whitespace-nowrap rounded-full border px-2.5 py-1 sm:py-0.5">
                  {selection.edge.ruleType}
                </span>
              )}
              {selectedEdgeVerification && (
                <VerificationBadge verification={selectedEdgeVerification} detail={selection.edge.drift} />
              )}
              {selection.edge.isolationStatus && (
                <span
                  className={`rounded-full border px-2.5 py-1 sm:py-0.5 ${
                    selection.edge.isolationStatus === 'pass' ? 'pill-ok' : 'pill-err'
                  }`}
                >
                  probe: {selection.edge.isolationStatus}
                </span>
              )}
            </div>
            {selection.edge.via && selection.edge.via.length > 0 && (
              <div className="surface-chip rounded-xl px-3 py-2 text-xs font-mono ink-2">
                via routers: {selection.edge.via.map((v) => privacy.redactText(v)).join(', ')}
              </div>
            )}
            {selectedEdgeVerification && VERIFICATION_META[selectedEdgeVerification].caveat && (
              <div className="badge-sky rounded-xl border p-3 text-xs leading-relaxed">
                {VERIFICATION_META[selectedEdgeVerification].caveat}
              </div>
            )}
            {selection.edge.drift && (
              <div className="pill-warn rounded-xl border p-3 text-xs space-y-1">
                <div className="font-semibold">Drift Diff</div>
                <pre className="font-mono text-[11px] whitespace-pre-wrap break-words m-0">
                  {privacy.redactText(selection.edge.drift)}
                </pre>
              </div>
            )}
            {selection.edge.description && (
              <p className="text-[13px] sm:text-xs ink-2 leading-relaxed">
                {privacy.redactText(selection.edge.description)}
              </p>
            )}
            {selection.edge.ports.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs sm:text-[11px] font-semibold uppercase tracking-wider ink-3">
                  Ports
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {selection.edge.ports.map((p) => (
                    <span key={p} className="surface-chip rounded-lg px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs ink-1">
                      {formatTailmeshPort(p)}
                    </span>
                  ))}
                </div>
              </div>
            )}
            {selection.edge.kind === 'isolation-blocked' && (
              <div className="pill-err flex items-center gap-2 rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs">
                <ShieldOff className="w-4 h-4 shrink-0" />
                <span>Zero-trust boundary verified: traffic on this path is expected to be blocked.</span>
              </div>
            )}
          </div>
        )}
      </DetailSideCard>
    </div>
  );
};
