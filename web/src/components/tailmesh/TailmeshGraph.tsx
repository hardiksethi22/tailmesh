import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Background,
  Controls,
  ReactFlow,
  useNodesState,
  type Edge,
  type EdgeMouseHandler,
  type FitViewOptions,
} from '@xyflow/react';
import { useSpringGraph } from '../../hooks/useSpringGraph';
import { canvasAspectRatio } from './graphLayout';
import { CARD_H, CARD_W, layoutMesh } from './meshLayout';
import {
  buildGraphEdges,
  buildGraphNodes,
  useGraphDerivedData,
  type AnyGraphNode,
} from './graph/buildElements';
import { edgeTypes } from './graph/edges';
import { GraphToolbar } from './graph/GraphToolbar';
import { AutoFitView, SpringPositionBridge } from './graph/helpers';
import { MobilePeerCards } from './graph/MobilePeerCards';
import { nodeTypes } from './graph/nodes';
import type { MeshEdgeData, TailmeshGraphProps } from './graph/types';

export const TailmeshGraph: React.FC<TailmeshGraphProps> = ({
  snapshot,
  peers,
  showSubnetZones,
  showAclPorts,
  showBlockedBoundaries,
  selectedPeerId,
  selectedEdgeId,
  onSelectPeer,
  onSelectEdge,
  onClearSelection,
  onToggleSubnetZones,
  onToggleAclPorts,
  onToggleBlockedBoundaries,
}) => {
  const [isNarrow, setIsNarrow] = useState(() =>
    typeof window !== 'undefined' ? window.matchMedia('(max-width: 767px)').matches : false,
  );
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [springEnabled, setSpringEnabled] = useState(true);
  const [showAllEdges, setShowAllEdges] = useState(false);
  const [hoveredPeerId, setHoveredPeerId] = useState<string | null>(null);
  const flowContainerRef = useRef<HTMLDivElement | null>(null);
  const fsHistoryRef = useRef(false);

  const originId = snapshot.self?.id ?? peers.find((p) => p.connectionType === 'self')?.id;
  const { exposuresByPeerId, edgeCountsByPeer, mobileZones } = useGraphDerivedData(
    snapshot,
    peers,
    originId,
    showSubnetZones,
  );

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(max-width: 767px)');
    const onChange = () => setIsNarrow(mq.matches);
    onChange();
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    if (!isFullscreen) {
      if (fsHistoryRef.current) {
        fsHistoryRef.current = false;
        if (typeof window !== 'undefined' && window.history.state?.tailmeshFullscreen === 'graph') {
          window.history.back();
        }
      }
      return;
    }
    if (typeof window !== 'undefined' && !fsHistoryRef.current) {
      fsHistoryRef.current = true;
      window.history.pushState({ ...(window.history.state || {}), tailmeshFullscreen: 'graph' }, '');
    }
    const onPopState = () => {
      fsHistoryRef.current = false;
      setIsFullscreen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsFullscreen(false);
    };
    window.addEventListener('popstate', onPopState);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('popstate', onPopState);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [isFullscreen]);

  const verticalLayout = isNarrow;
  const activeFocusPeerId = selectedPeerId ?? hoveredPeerId;
  const layout = useMemo(
    () =>
      layoutMesh({
        peers,
        subnetZones: snapshot.subnetZones,
        edges: snapshot.edges,
        originId,
        vertical: verticalLayout,
        showSubnetZones,
        showAclPorts,
        showBlocked: showBlockedBoundaries,
        showAllEdges,
        focusPeerId: activeFocusPeerId,
        focusEdgeId: selectedEdgeId,
      }),
    [
      peers,
      snapshot.subnetZones,
      snapshot.edges,
      originId,
      verticalLayout,
      showSubnetZones,
      showAclPorts,
      showBlockedBoundaries,
      showAllEdges,
      activeFocusPeerId,
      selectedEdgeId,
    ],
  );
  const { bounds } = layout;

  const basePositions = useMemo(() => {
    const out: Record<string, { x: number; y: number }> = {};
    for (const c of layout.cards) out[c.id] = { x: c.x, y: c.y };
    return out;
  }, [layout.cards]);

  const springEdges = useMemo(
    () => layout.edges.map((e) => ({ source: e.edge.sourcePeerId, target: e.edge.targetPeerId })),
    [layout.edges],
  );

  const springLayoutKey = useMemo(
    () => `${verticalLayout ? 'v' : 'h'}-${showSubnetZones ? 1 : 0}-${peers.map((p) => p.id).join(',')}`,
    [verticalLayout, showSubnetZones, peers],
  );

  const imperativeSetterRef = useRef<
    ((positions: Record<string, { x: number; y: number }>) => void) | null
  >(null);
  const registerSetter = useCallback(
    (fn: ((positions: Record<string, { x: number; y: number }>) => void) | null) => {
      imperativeSetterRef.current = fn;
    },
    [],
  );
  const applyPositions = useCallback((positions: Record<string, { x: number; y: number }>) => {
    imperativeSetterRef.current?.(positions);
  }, []);

  const {
    applyOffset,
    movedIds,
    draggingId,
    hasMoved,
    resetNode,
    resetLayout,
    wasJustDragged,
    handleNodeDragStart,
    handleNodeDrag,
    handleNodeDragStop,
  } = useSpringGraph({
    layoutKey: springLayoutKey,
    persistKey: `mesh-${verticalLayout ? 'v' : 'h'}`,
    nodeSize: { w: CARD_W, h: CARD_H },
    basePositions,
    edges: springEdges,
    springEnabled,
    applyPositions,
  });

  const derivedNodes = useMemo(
    () =>
      buildGraphNodes({
        layout,
        originId,
        selectedPeerId,
        exposuresByPeerId,
        applyOffset,
        wasJustDragged,
        onSelectPeer,
        onHoverChange: setHoveredPeerId,
      }),
    [layout, originId, selectedPeerId, exposuresByPeerId, applyOffset, wasJustDragged, onSelectPeer],
  );

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<AnyGraphNode>(derivedNodes);

  const prevLayoutKeyRef = useRef(springLayoutKey);
  useEffect(() => {
    const layoutChanged = prevLayoutKeyRef.current !== springLayoutKey;
    prevLayoutKeyRef.current = springLayoutKey;
    setRfNodes((cur) => {
      if (layoutChanged || cur.length !== derivedNodes.length) return derivedNodes;
      const posById = new Map(cur.map((n) => [n.id, n.position]));
      return derivedNodes.map((n) => ({
        ...n,
        position: n.draggable ? (posById.get(n.id) ?? n.position) : n.position,
      }));
    });
  }, [derivedNodes, springLayoutKey, setRfNodes]);

  const edges = useMemo(
    () =>
      buildGraphEdges({
        layout,
        draggingId,
        movedIds,
        selectedEdgeId,
        quietMode: !showAllEdges,
        onSelectEdge,
      }),
    [layout, draggingId, movedIds, selectedEdgeId, showAllEdges, onSelectEdge],
  );

  const handleEdgeClick = useCallback<EdgeMouseHandler<Edge<MeshEdgeData>>>(
    (_event, edge) => {
      if (edge.data?.meshEdge) onSelectEdge(edge.data.meshEdge);
    },
    [onSelectEdge],
  );

  const nodeIdsSig = rfNodes.map((n) => n.id).join(',');
  const boundsSig = `${Math.round(bounds.maxX - bounds.minX)}x${Math.round(bounds.maxY - bounds.minY)}`;
  const layoutKey = `${verticalLayout ? 'v' : 'h'}-${isFullscreen ? 'fs' : 'inline'}-${boundsSig}-${nodeIdsSig}`;
  const fitPadding = useMemo<FitViewOptions['padding']>(
    () => (verticalLayout ? 0.04 : { x: '56px', y: 0.06 }),
    [verticalLayout],
  );

  const staticCanvas = verticalLayout && !isFullscreen;
  if (staticCanvas) {
    return (
      <MobilePeerCards
        groups={mobileZones}
        originId={originId}
        selectedPeerId={selectedPeerId}
        showSubnetZones={showSubnetZones}
        showBlockedBoundaries={showBlockedBoundaries}
        exposuresByPeerId={exposuresByPeerId}
        edgeCountsByPeer={edgeCountsByPeer}
        onSelectPeer={onSelectPeer}
        onOpenFullscreen={() => setIsFullscreen(true)}
      />
    );
  }

  const focusKey =
    selectedPeerId || selectedEdgeId
      ? layout.cards
          .filter((c) => !layout.dimmedCardIds.has(c.id))
          .map((c) => c.id)
          .join(',')
      : '';
  const aspectRatio = canvasAspectRatio(bounds, verticalLayout ? 300 : 960);

  const canvasNode = (
    <div
      className={
        isFullscreen
          ? 'fixed inset-0 z-[75] flex flex-col h-dvh w-screen bg-[var(--bg-canvas)] overflow-hidden'
          : 'flow-canvas relative overflow-hidden rounded-2xl'
      }
    >
      <GraphToolbar
        isFullscreen={isFullscreen}
        staticCanvas={staticCanvas}
        hasSelection={Boolean(selectedPeerId || selectedEdgeId)}
        springEnabled={springEnabled}
        showAllEdges={showAllEdges}
        hasMoved={hasMoved}
        showSubnetZones={showSubnetZones}
        showAclPorts={showAclPorts}
        showBlockedBoundaries={showBlockedBoundaries}
        onExitFullscreen={() => setIsFullscreen(false)}
        onEnterFullscreen={() => setIsFullscreen(true)}
        onToggleSpring={() => setSpringEnabled((v) => !v)}
        onToggleAllEdges={() => setShowAllEdges((v) => !v)}
        onResetLayout={resetLayout}
        onToggleSubnetZones={onToggleSubnetZones}
        onToggleAclPorts={onToggleAclPorts}
        onToggleBlockedBoundaries={onToggleBlockedBoundaries}
      />

      <div
        ref={flowContainerRef}
        className={
          isFullscreen
            ? 'relative flex-1 min-h-0'
            : verticalLayout
              ? 'relative w-full min-h-[320px] max-h-[2400px]'
              : 'relative w-full min-h-[360px] max-h-[calc(100dvh-260px)]'
        }
        style={isFullscreen ? undefined : { aspectRatio }}
      >
        <svg className="absolute h-0 w-0 pointer-events-none" aria-hidden="true">
          <defs>
            {[
              { id: 'tm-arrow-direct', fill: '#34d399' },
              { id: 'tm-arrow-derp', fill: '#eab308' },
              { id: 'tm-arrow-blocked', fill: '#f43f5e' },
              { id: 'tm-arrow-subnet', fill: '#d4a64a' },
            ].map((m) => (
              <marker key={m.id} id={m.id} viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto">
                <path d="M 1.5 2 L 8.5 5 L 1.5 8 z" fill={m.fill} />
              </marker>
            ))}
          </defs>
        </svg>

        <ReactFlow
          nodes={rfNodes}
          edges={edges}
          onNodesChange={onNodesChange}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          nodesConnectable={false}
          nodesDraggable={!staticCanvas}
          onNodeDragStart={handleNodeDragStart}
          onNodeDrag={handleNodeDrag}
          onNodeDragStop={handleNodeDragStop}
          onNodeDoubleClick={(_, node) => resetNode(node.id)}
          onEdgeClick={handleEdgeClick}
          onPaneClick={onClearSelection}
          className="tailmesh-flow"
          preventScrolling={isFullscreen}
          panOnDrag={!staticCanvas}
          zoomOnScroll={!staticCanvas}
          zoomOnPinch={!staticCanvas}
          zoomOnDoubleClick={!staticCanvas}
          fitView
          fitViewOptions={{ padding: fitPadding, maxZoom: 1 }}
          minZoom={0.2}
          maxZoom={1.5}
          proOptions={{ hideAttribution: true }}
        >
          <SpringPositionBridge register={registerSetter} />
          <AutoFitView
            layoutKey={layoutKey}
            padding={fitPadding}
            focusKey={focusKey}
            anchorId={selectedPeerId ?? ''}
            panToFocus={!staticCanvas}
            containerRef={flowContainerRef}
          />
          <Background color="rgba(255,255,255,0.045)" gap={28} size={1} />
          {!staticCanvas && <Controls showInteractive={false} />}
        </ReactFlow>
      </div>
    </div>
  );

  if (isFullscreen && typeof document !== 'undefined') {
    return createPortal(canvasNode, document.body);
  }
  return canvasNode;
};
