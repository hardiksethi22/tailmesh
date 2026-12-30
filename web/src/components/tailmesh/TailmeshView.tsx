import React, { Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, FileCode2, Globe, Grid, Network, RefreshCw, Table2 } from 'lucide-react';
import {
  resolveCellVerification,
  resolveEdgeVerification,
  type TailmeshExposure,
} from '../../types';
import { usePrivacy } from '../../utils/privacy';
import { DetailSideCard } from '../DetailSideCard';
import { ExposureSummary } from '../ExposureSummary';
import { InspectorCellContent, InspectorEdgeContent } from './view/InspectorPathContent';
import { InspectorPeerContent } from './view/InspectorPeerContent';
import { Toolbar, type ViewTabItem } from './view/Toolbar';
import type { PeerFilter, StreamStatus, TailmeshSelection, TailmeshViewMode, TailmeshViewProps } from './view/types';
import { useTailmeshData } from './view/useTailmeshData';

export type { StreamStatus, TailmeshSelection, TailmeshViewMode };

const TailmeshGraph = React.lazy(() =>
  import('./TailmeshGraph').then((m) => ({ default: m.TailmeshGraph })),
);
const TailmeshPolicyDiagrams = React.lazy(() =>
  import('./TailmeshPolicyDiagrams').then((m) => ({ default: m.TailmeshPolicyDiagrams })),
);
const TailmeshMatrix = React.lazy(() =>
  import('./TailmeshMatrix').then((m) => ({ default: m.TailmeshMatrix })),
);
const TailmeshPeersTable = React.lazy(() =>
  import('./TailmeshPeersTable').then((m) => ({ default: m.TailmeshPeersTable })),
);

const ViewFallback: React.FC<{ label: string }> = ({ label }) => (
  <div className="liquid-glass rounded-3xl p-10 text-center text-[13px] sm:text-xs ink-3">
    Loading {label}…
  </div>
);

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
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [peerFilter, setPeerFilter] = useState<PeerFilter>('all');
  const [showSubnetZones, setShowSubnetZones] = useState(true);
  const [showAclPorts, setShowAclPorts] = useState(true);
  const [showBlockedBoundaries, setShowBlockedBoundaries] = useState(true);
  const [selection, setSelection] = useState<TailmeshSelection | null>(null);
  const clearSelection = useCallback(() => setSelection(null), []);

  const { snapshot, loading, error, pingingIps, pingResultsByIp, fetchSnapshot, pingPeer } =
    useTailmeshData({
      autoRefresh,
      refreshIntervalMs,
      updateSnapshot: privacy.updateSnapshot,
      onSnapshot,
      onStreamStatus,
      onSourceChange,
      setSelection,
    });

  const hasPolicyLoaded = Boolean(snapshot?.policySummary.loaded);
  useEffect(() => {
    if (snapshot && !hasPolicyLoaded && viewMode === 'matrix') {
      onChangeViewMode('graph');
    }
  }, [snapshot, hasPolicyLoaded, viewMode, onChangeViewMode]);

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
    const iso = snapshot?.isolationChecks || [];
    return {
      total: peers.length,
      online: peers.filter((p) => p.online).length,
      direct: peers.filter((p) => p.connectionType === 'direct').length,
      derp: peers.filter((p) => p.connectionType === 'derp').length,
      tagged: peers.filter((p) => p.tags.length > 0).length,
      subnetRouters: peers.filter((p) => p.approvedRoutes.length > 0 || p.advertisedRoutes.length > 0).length,
      isoTotal: iso.length,
      isoPass: iso.filter((i) => i.status === 'pass').length,
      funnelCount: allExposures.filter((e) => e.kind === 'funnel').length,
      serveCount: allExposures.filter((e) => e.kind === 'serve').length,
    };
  }, [snapshot, allExposures]);

  const peerById = useMemo(() => new Map((snapshot?.peers || []).map((p) => [p.id, p])), [snapshot?.peers]);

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
      return { title: `${srcName} → ${dstName}`, subtitle: `Reachability: ${cell.access.toUpperCase()}` };
    }
    if (selection.kind === 'edge' && selection.edge) {
      const e = selection.edge;
      const src = peerById.get(e.sourcePeerId);
      const dst = peerById.get(e.targetPeerId);
      const srcName = src ? privacy.redactHostName(src.nodeId || src.id, src.hostName) : e.sourcePeerId;
      const dstName = dst ? privacy.redactHostName(dst.nodeId || dst.id, dst.hostName) : privacy.redactText(e.targetPeerId);
      return { title: privacy.redactText(e.label), subtitle: `${srcName} → ${dstName} · ${e.kind}` };
    }
    return null;
  }, [selection, peerById, privacy]);

  const viewTabs = useMemo<ViewTabItem[]>(
    () => [
      { id: 'graph', label: 'Graph', fullTitle: 'Mesh Graph', icon: Network },
      { id: 'exposures', label: 'Exposures', fullTitle: 'Serve & Funnel Exposures', icon: Globe, count: allExposures.length },
      ...(hasPolicyLoaded || (snapshot?.isolationChecks.length ?? 0) > 0
        ? [{ id: 'policies' as const, label: 'Policies', fullTitle: 'Policy & ACL Diagrams', icon: FileCode2 }]
        : []),
      ...(hasPolicyLoaded
        ? [{ id: 'matrix' as const, label: 'Matrix', fullTitle: 'Reachability Matrix', icon: Grid }]
        : []),
      { id: 'table', label: 'Table', fullTitle: 'Peers Table', icon: Table2 },
    ],
    [allExposures.length, hasPolicyLoaded, snapshot?.isolationChecks.length],
  );

  const selectedCellVerification =
    selection?.kind === 'cell' && selection.cell ? resolveCellVerification(selection.cell.cell) : undefined;
  const selectedEdgeVerification =
    selection?.kind === 'edge' && selection.edge ? resolveEdgeVerification(selection.edge) : undefined;

  return (
    <div className="space-y-3.5">
      <Toolbar
        snapshot={snapshot}
        summary={summary}
        viewTabs={viewTabs}
        viewMode={viewMode}
        loading={loading}
        error={error}
        autoRefresh={autoRefresh}
        peerFilter={peerFilter}
        peerFilterApplies={peerFilterApplies}
        showSubnetZones={showSubnetZones}
        showAclPorts={showAclPorts}
        showBlockedBoundaries={showBlockedBoundaries}
        onChangeViewMode={onChangeViewMode}
        onToggleAutoRefresh={() => setAutoRefresh((v) => !v)}
        onRefresh={() => void fetchSnapshot(false)}
        onPeerFilterChange={setPeerFilter}
        onToggleSubnetZones={() => setShowSubnetZones((v) => !v)}
        onToggleAclPorts={() => setShowAclPorts((v) => !v)}
        onToggleBlockedBoundaries={() => setShowBlockedBoundaries((v) => !v)}
      />

      {snapshot && viewMode !== 'exposures' && (allExposures.length > 0 || (snapshot.services?.length ?? 0) > 0) && (
        <ExposureSummary
          exposures={allExposures}
          services={snapshot.services}
          peers={snapshot.peers}
          onSelectPeer={(peer) => setSelection({ kind: 'peer', peer })}
          defaultOpen={false}
        />
      )}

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
        <Suspense fallback={<ViewFallback label="topology graph" />}>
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
        </Suspense>
      ) : viewMode === 'policies' ? (
        <Suspense fallback={<ViewFallback label="policy diagrams" />}>
          <TailmeshPolicyDiagrams snapshot={snapshot} />
        </Suspense>
      ) : viewMode === 'matrix' && hasPolicyLoaded ? (
        <Suspense fallback={<ViewFallback label="reachability matrix" />}>
          <TailmeshMatrix
            snapshot={snapshot}
            selectedCellKey={selection?.cell ? `${selection.cell.srcPeer.id}->${selection.cell.dstPeer.id}` : null}
            onSelectCell={(cell, srcPeer, dstPeer) => setSelection({ kind: 'cell', cell: { cell, srcPeer, dstPeer } })}
          />
        </Suspense>
      ) : (
        <Suspense fallback={<ViewFallback label="peers table" />}>
          <TailmeshPeersTable
            peers={filteredPeers}
            exposures={allExposures}
            pingingIps={pingingIps}
            selectedPeerId={selection?.peer?.id ?? null}
            onSelectPeer={(peer) => setSelection({ kind: 'peer', peer })}
            onPingPeer={(peer) => void pingPeer(peer)}
          />
        </Suspense>
      )}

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
          <InspectorPeerContent
            peer={activePeer}
            exposures={activePeerExposures}
            pingResult={activePeerPing}
            rules={selectedPeerRules}
          />
        )}
        {selection?.kind === 'cell' && selection.cell && selectedCellVerification && (
          <InspectorCellContent cell={selection.cell.cell} verification={selectedCellVerification} />
        )}
        {selection?.kind === 'edge' && selection.edge && (
          <InspectorEdgeContent edge={selection.edge} verification={selectedEdgeVerification} />
        )}
      </DetailSideCard>
    </div>
  );
};
