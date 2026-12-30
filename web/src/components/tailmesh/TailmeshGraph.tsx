import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  getBezierPath,
  Handle,
  Position,
  ReactFlow,
  useNodesState,
  useReactFlow,
  useViewportStore,
  type Edge,
  type EdgeMouseHandler,
  type EdgeProps,
  type FitViewOptions,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import {
  ArrowLeft,
  ChevronRight,
  Compass,
  Expand,
  Globe,
  KeyRound,
  Lock,
  Network,
  RotateCcw,
  Shield,
  ShieldOff,
  ShieldQuestion,
  Waves,
  Waypoints,
} from 'lucide-react';
import {
  resolveEdgeVerification,
  type TailmeshEdge,
  type TailmeshExposure,
  type TailmeshPeer,
  type TailmeshSnapshot,
  type TailmeshSubnetZone,
} from '../../types';
import { usePrivacy } from '../../utils/privacy';
import { useSpringGraph } from '../../hooks/useSpringGraph';
import { VERIFICATION_META } from '../VerificationBadge';
import { canvasAspectRatio } from './graphLayout';
import { CARD_H, CARD_W, HEADER_H, layoutMesh, type MeshEdgeLabel } from './meshLayout';

interface PeerNodeData extends Record<string, unknown> {
  peer: TailmeshPeer;
  exposures: TailmeshExposure[];
  isOrigin: boolean;
  isSelected: boolean;
  dimmed: boolean;
  onSelect: (peer: TailmeshPeer) => void;
}

interface SubnetNodeData extends Record<string, unknown> {
  zone: TailmeshSubnetZone;
  dimmed: boolean;
}

interface ZoneHeaderData extends Record<string, unknown> {
  title: string;
  online: number;
  total: number;
  toneClass: string;
}

interface MeshEdgeData extends Record<string, unknown> {
  meshEdge: TailmeshEdge;
  path: string;
  label?: MeshEdgeLabel;
  moved?: boolean;
  dimmed: boolean;
  dragActive?: boolean;
  isSelected: boolean;
  onSelect?: (edge: TailmeshEdge) => void;
}

const HIDDEN_HANDLE = '!h-1.5 !w-1.5 !border-0 !bg-transparent !opacity-0 !pointer-events-none';

function isKeyExpiringSoon(keyExpiry?: string): boolean {
  if (!keyExpiry) return false;
  const ts = Date.parse(keyExpiry);
  if (Number.isNaN(ts)) return false;
  return ts - Date.now() < 14 * 86400_000;
}

function summarizeExposures(exposures: TailmeshExposure[]) {
  const funnels = exposures.filter((e) => e.kind === 'funnel');
  const serves = exposures.filter((e) => e.kind === 'serve');
  return { funnels, serves };
}

const ZoneHeaderNode: React.FC<NodeProps<Node<ZoneHeaderData>>> = ({ data }) => (
  <div
    style={{ width: CARD_W, height: HEADER_H }}
    className="pointer-events-none flex items-center justify-between gap-3 border-b border-white/[0.08] px-1 pb-1"
  >
    <span className={`truncate text-[11px] font-semibold uppercase tracking-wide ${data.toneClass}`}>
      {data.title}
    </span>
    <span className="inline-flex shrink-0 items-center gap-1.5 font-mono text-[11px] tabular-nums ink-3">
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full ${data.online > 0 ? 'bg-emerald-400' : 'bg-zinc-600'}`}
      />
      {data.online}/{data.total}
      <span className="sr-only"> online</span>
    </span>
  </div>
);

const TailmeshPeerNode: React.FC<NodeProps<Node<PeerNodeData>>> = ({ data, dragging }) => {
  const privacy = usePrivacy();
  const { peer, exposures, isOrigin, isSelected, dimmed, onSelect } = data;
  const dispName = privacy.redactHostName(peer.nodeId || peer.id, peer.hostName);
  const dispIp = privacy.redactIp(peer.tailscaleIp);
  const expiringSoon = !peer.expiryDisabled && isKeyExpiringSoon(peer.keyExpiry);
  const { funnels, serves } = summarizeExposures(exposures);
  const hasFunnel = funnels.length > 0;

  const transportLabel = !peer.online
    ? 'Offline'
    : peer.connectionType === 'self'
      ? 'Self'
      : peer.connectionType === 'derp'
        ? `DERP${peer.relay ? ` · ${privacy.redactRelay(peer.relay)}` : ''}`
        : 'Direct';

  const transportClass = !peer.online
    ? 'surface-chip ink-3'
    : peer.connectionType === 'derp'
      ? 'pill-warn'
      : peer.connectionType === 'direct'
        ? 'pill-ok'
        : 'badge-sky';

  const [firstTag, ...moreTags] = peer.tags;
  const routesSubnets = peer.approvedRoutes.length > 0;

  const firstFunnel = funnels[0];
  const firstServe = serves[0];
  const funnelSummary = firstFunnel
    ? funnels.length === 1
      ? `${firstFunnel.port}${firstFunnel.path && firstFunnel.path !== '/' ? privacy.redactExposurePath(firstFunnel.path) : ''}`
      : `${funnels.length} ports`
    : '';
  const funnelTitle = funnels
    .map((f) => {
      const h = privacy.redactExposureHost(f.hostName, 'funnel');
      const p = f.path ? privacy.redactExposurePath(f.path) : '';
      return `${f.protocol}://${h}:${f.port}${p}`;
    })
    .join('\n');
  const serveTitle = serves
    .map((s) => {
      const h = privacy.redactExposureHost(s.hostName, 'serve');
      const p = s.path ? privacy.redactExposurePath(s.path) : '';
      return `${s.protocol}://${h}:${s.port}${p}`;
    })
    .join('\n');

  return (
    <div
      role="button"
      tabIndex={0}
      aria-pressed={isSelected}
      onClick={() => onSelect(peer)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(peer);
        }
      }}
      style={{ width: CARD_W, height: CARD_H }}
      className={`liquid-glass group relative flex select-none flex-col rounded-2xl p-3 transition-[opacity,border-color] duration-150 ease-[var(--ease-out)] ${
        dragging
          ? 'cursor-grabbing'
          : 'cursor-grab [@media(hover:hover)_and_(pointer:fine)]:hover:border-[var(--surface-border-strong)]'
      } ${hasFunnel ? 'border-[var(--funnel-border)]' : ''} ${
        dimmed ? 'opacity-35' : ''
      } ${isSelected ? 'ring-2 ring-[var(--focus-ring)] border-[var(--surface-border-strong)]' : ''}`}
    >
      <Handle type="target" position={Position.Left} className={HIDDEN_HANDLE} />
      <Handle type="source" position={Position.Right} className={HIDDEN_HANDLE} />

      <div className="flex min-w-0 items-center gap-1.5">
        <span
          aria-hidden="true"
          className={`h-2 w-2 shrink-0 rounded-full ${peer.online ? 'bg-emerald-400' : 'bg-zinc-600'}`}
        />
        <span className="truncate text-[13px] font-semibold leading-[18px] ink-1" title={dispName}>
          {dispName}
        </span>
        {peer.online && peer.connectionType !== 'self' && peer.latencyMs !== undefined && (
          <span className="ml-auto shrink-0 font-mono text-[11px] tabular-nums ink-3">
            {Math.round(peer.latencyMs)} ms
          </span>
        )}
      </div>
      <div className="mt-0.5 flex min-w-0 items-center gap-1.5 font-mono text-[11px] leading-4 ink-3">
        <span className="truncate">{dispIp}</span>
        <span aria-hidden="true">·</span>
        <span className="shrink-0 uppercase">{peer.os}</span>
      </div>

      <div className="mt-2 flex min-w-0 items-center gap-1.5 overflow-hidden whitespace-nowrap">
        <span className={`shrink-0 rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium ${transportClass}`}>
          {transportLabel}
        </span>
        {firstTag && (
          <span className="badge-lavender min-w-0 truncate rounded-md border px-1.5 py-0.5 font-mono text-[11px]" title={peer.tags.join(', ')}>
            {firstTag}
          </span>
        )}
        {moreTags.length > 0 && (
          <span className="shrink-0 font-mono text-[11px] ink-3" title={moreTags.join(', ')}>
            +{moreTags.length}
          </span>
        )}
      </div>

      {(funnels.length > 0 || serves.length > 0) && (
        <div className="mt-1.5 flex min-w-0 items-center gap-1 overflow-hidden whitespace-nowrap">
          {firstFunnel && (
            <span
              title={`Public Funnel (internet exposed):\n${funnelTitle}`}
              className="pill-funnel inline-flex min-w-0 shrink items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10.5px] font-semibold leading-none"
            >
              <Globe aria-hidden="true" className="h-3 w-3 shrink-0" />
              <span className="truncate">Funnel :{funnelSummary}</span>
            </span>
          )}
          {firstServe && (
            <span
              title={`Tailnet Serve (tailnet only):\n${serveTitle}`}
              className="badge-sky inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10.5px] font-medium leading-none"
            >
              <Lock aria-hidden="true" className="h-3 w-3 shrink-0" />
              <span>{serves.length === 1 ? `Serve :${firstServe.port}` : `${serves.length} Serve`}</span>
            </span>
          )}
        </div>
      )}

      <div className="mt-auto flex min-w-0 items-center gap-2 overflow-hidden whitespace-nowrap text-[11px] leading-4">
        {isOrigin && (
          <span title="Local Tailscale node" className="inline-flex shrink-0 items-center gap-1 font-medium text-emerald-200">
            <Compass aria-hidden="true" className="h-3 w-3" />
            Origin
          </span>
        )}
        {routesSubnets && (
          <span title="Approved subnet router" className="inline-flex shrink-0 items-center gap-1 font-medium text-amber-200">
            <Waypoints aria-hidden="true" className="h-3 w-3" />
            Router
          </span>
        )}
        {peer.exitNodeOption && (
          <span title="Offers exit node" className="inline-flex shrink-0 items-center gap-1 font-medium text-sky-200">
            <Globe aria-hidden="true" className="h-3 w-3" />
            Exit
          </span>
        )}
        {expiringSoon ? (
          <span title="Key expiring within 14 days" className="inline-flex shrink-0 items-center gap-1 font-medium text-amber-300">
            <KeyRound aria-hidden="true" className="h-3 w-3" />
            Expiring
          </span>
        ) : peer.expiryDisabled ? (
          <span title="Key expiry disabled" className="inline-flex shrink-0 items-center gap-1 ink-3">
            <KeyRound aria-hidden="true" className="h-3 w-3" />
            No expiry
          </span>
        ) : null}
      </div>
    </div>
  );
};

const TailmeshSubnetNode: React.FC<NodeProps<Node<SubnetNodeData>>> = ({ data, dragging }) => {
  const privacy = usePrivacy();
  const { zone, dimmed } = data;
  return (
    <div
      style={{ width: CARD_W, height: CARD_H }}
      className={`liquid-glass-subtle flex select-none flex-col rounded-2xl border border-dashed border-amber-400/35 p-3 transition-opacity duration-150 ease-[var(--ease-out)] ${
        dragging ? 'cursor-grabbing' : 'cursor-grab'
      } ${dimmed ? 'opacity-35' : ''}`}
    >
      <Handle type="target" position={Position.Left} className={HIDDEN_HANDLE} />
      <Handle type="source" position={Position.Right} className={HIDDEN_HANDLE} />
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold leading-[18px] ink-2">
          <Network aria-hidden="true" className="h-3.5 w-3.5 text-amber-300" />
          LAN subnet
        </span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
            zone.approved ? 'pill-ok' : 'pill-warn'
          }`}
        >
          {zone.approved ? 'Approved' : 'Pending'}
        </span>
      </div>
      <div className="mt-2 truncate font-mono text-[13px] font-semibold ink-1">
        {privacy.redactText(zone.cidr)}
      </div>
      <div className="mt-auto flex min-w-0 items-center gap-1 text-[11px] leading-4 ink-3">
        <Waypoints aria-hidden="true" className="h-3 w-3 shrink-0 text-amber-300/80" />
        <span className="truncate">
          via {privacy.redactHostName(zone.routerNodeId || zone.routerPeerId, zone.routerName)}
        </span>
      </div>
    </div>
  );
};

const TailmeshEdgeRenderer: React.FC<EdgeProps<Edge<MeshEdgeData>>> = ({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}) => {
  const privacy = usePrivacy();
  const meshEdge = data?.meshEdge;
  if (!meshEdge || !data) return null;
  const isBlocked = meshEdge.kind === 'isolation-blocked';
  const isSubnet = meshEdge.kind === 'subnet';
  const isDerp = meshEdge.connectionType === 'derp';
  const verification = resolveEdgeVerification(meshEdge);
  const label = data.label;

  let renderPath = data.path;
  let labelX = label?.x ?? 0;
  let labelY = label?.y ?? 0;
  if (data.moved) {
    const goRight = sourceX <= targetX;
    const [livePath, liveX, liveY] = getBezierPath({
      sourceX,
      sourceY,
      targetX,
      targetY,
      sourcePosition: goRight ? Position.Right : Position.Left,
      targetPosition: goRight ? Position.Left : Position.Right,
      curvature: 0.32,
    });
    renderPath = livePath;
    labelX = liveX;
    labelY = liveY;
  }

  const stroke = isBlocked
    ? '#fb7185'
    : verification === 'drift'
      ? '#f59e0b'
      : isSubnet
        ? '#e5b95c'
        : isDerp
          ? '#fbbf24'
          : '#34d399';
  const markerKey = isBlocked
    ? 'tm-arrow-blocked'
    : isSubnet
      ? 'tm-arrow-subnet'
      : isDerp || verification === 'drift'
        ? 'tm-arrow-derp'
        : 'tm-arrow-direct';
  const dash = isBlocked ? '5 4' : isDerp ? '6 4' : isSubnet ? '3 4' : undefined;
  const fullLabel = privacy.redactText(meshEdge.label);
  const chipText = label ? privacy.redactText(label.text) : '';
  const chipName = fullLabel.includes(chipText) ? fullLabel : `${chipText} (${fullLabel})`;
  const verifyLabel = verification ? VERIFICATION_META[verification]?.label : undefined;

  return (
    <>
      <BaseEdge
        id={id}
        path={renderPath}
        markerEnd={`url(#${markerKey})`}
        interactionWidth={14}
        style={{
          stroke,
          strokeWidth: data.isSelected || data.dragActive ? 3 : 2,
          strokeDasharray: dash,
          opacity: data.dimmed ? 0.14 : data.isSelected || data.dragActive ? 1 : 0.85,
          transition: 'opacity 140ms var(--ease-out)',
        }}
      />
      {label && (
        <EdgeLabelRenderer>
          <button
            type="button"
            onClick={() => data.onSelect?.(meshEdge)}
            aria-label={`${chipName}${meshEdge.conditional ? ', conditional' : ''}${verifyLabel ? `, ${verifyLabel}` : ''}. Show connection details`}
            title={`${fullLabel}${verifyLabel ? ` · ${verifyLabel}` : ''}${
              meshEdge.conditional
                ? ' — allowed only when runtime conditions are met (e.g. device posture)'
                : ''
            }`}
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: 'all',
            }}
            className={`mesh-chip nodrag nopan inline-flex h-6 items-center whitespace-nowrap rounded-full border px-2.5 font-mono text-[11px] font-medium shadow-sm cursor-pointer transition-[border-color,background-color] duration-150 ease-[var(--ease-out)] ${
              isBlocked
                ? 'pill-err'
                : isDerp || verification === 'drift'
                  ? 'pill-warn'
                  : 'edge-label-pill [@media(hover:hover)_and_(pointer:fine)]:hover:border-[var(--surface-border-strong)]'
            } ${data.isSelected ? 'ring-2 ring-[var(--focus-ring)]' : ''}`}
          >
            {isBlocked && <ShieldOff aria-hidden="true" className="mr-1 h-3 w-3" />}
            {!isBlocked && meshEdge.ruleType === 'grant' && (
              <Shield aria-hidden="true" className="mr-1 h-3 w-3 text-emerald-300" />
            )}
            {chipText}
            {meshEdge.conditional && <ShieldQuestion aria-hidden="true" className="ml-1 h-3 w-3 text-amber-300" />}
          </button>
        </EdgeLabelRenderer>
      )}
    </>
  );
};

const SpacerNode: React.FC = () => <div aria-hidden="true" className="h-px w-px pointer-events-none" />;

const CARD_SIZE = { width: CARD_W, height: CARD_H };
const HEADER_SIZE = { width: CARD_W, height: HEADER_H };
const SPACER_SIZE = { width: 1, height: 1 };

const nodeTypes = {
  tailmeshSpacer: SpacerNode,
  tailmeshZoneHeader: ZoneHeaderNode,
  tailmeshPeer: TailmeshPeerNode,
  tailmeshSubnet: TailmeshSubnetNode,
};

const edgeTypes = {
  tailmeshEdge: TailmeshEdgeRenderer,
};

interface TailmeshGraphProps {
  snapshot: TailmeshSnapshot;
  peers: TailmeshPeer[];
  showSubnetZones: boolean;
  showAclPorts: boolean;
  showBlockedBoundaries: boolean;
  selectedPeerId: string | null;
  selectedEdgeId: string | null;
  onSelectPeer: (peer: TailmeshPeer) => void;
  onSelectEdge: (edge: TailmeshEdge) => void;
  onClearSelection?: () => void;
  onToggleSubnetZones?: () => void;
  onToggleAclPorts?: () => void;
  onToggleBlockedBoundaries?: () => void;
}

const ZONE_META: Record<
  TailmeshPeer['zone'],
  { title: string; toneClass: string }
> = {
  admin: { title: 'Client & Admin', toneClass: 'text-[#8ab4e8]' },
  'cloud-edge': { title: 'Cloud & Edge', toneClass: 'text-[#a1a6e3]' },
  homeserver: { title: 'Servers & Routers', toneClass: 'text-[#dda171]' },
};

const INSPECTOR_WIDTH = 448;
const MIN_FOCUS_ZOOM = 0.8;
const FOCUS_PAD_X = 56;
const FOCUS_PAD_Y = 40;

const SpringPositionBridge: React.FC<{
  register: (fn: ((positions: Record<string, { x: number; y: number }>) => void) | null) => void;
}> = ({ register }) => {
  const { setNodes } = useReactFlow();
  useEffect(() => {
    register((positions) => {
      setNodes((cur) => {
        let changed = false;
        const nextNodes = cur.map((n) => {
          const next = positions[n.id];
          if (!next) return n;
          if (Math.abs(n.position.x - next.x) < 0.05 && Math.abs(n.position.y - next.y) < 0.05) {
            return n;
          }
          changed = true;
          return { ...n, position: next };
        });
        return changed ? nextNodes : cur;
      });
    });
    return () => register(null);
  }, [register, setNodes]);
  return null;
};

const AutoFitView: React.FC<{
  layoutKey: string;
  padding: FitViewOptions['padding'];
  focusKey: string;
  anchorId: string;
  panToFocus: boolean;
  containerRef: React.RefObject<HTMLDivElement | null>;
}> = ({ layoutKey, padding, focusKey, anchorId, panToFocus, containerRef }) => {
  const { fitView, setCenter, getZoom, getNodesBounds } = useReactFlow();
  const width = useViewportStore((s) => s.width);
  const height = useViewportStore((s) => s.height);
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const domNode = containerRef.current;
      const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      const duration = reduceMotion ? 0 : 220;
      if (focusKey && panToFocus && domNode && window.matchMedia('(min-width: 640px)').matches) {
        const rect = domNode.getBoundingClientRect();
        const panelLeft = window.innerWidth - Math.min(INSPECTOR_WIDTH, window.innerWidth);
        const covered = Math.max(0, Math.min(rect.width, rect.right - panelLeft));
        const visibleW = rect.width - covered;
        if (visibleW >= 320) {
          const ids = focusKey.split(',');
          const lit = getNodesBounds(ids);
          const fitZoom = Math.min(
            1,
            (visibleW - 2 * FOCUS_PAD_X) / Math.max(1, lit.width),
            (rect.height - 2 * FOCUS_PAD_Y) / Math.max(1, lit.height),
          );
          if (fitZoom >= MIN_FOCUS_ZOOM) {
            void fitView({
              nodes: ids.map((id) => ({ id })),
              padding: {
                top: `${FOCUS_PAD_Y}px`,
                bottom: `${FOCUS_PAD_Y}px`,
                left: `${FOCUS_PAD_X}px`,
                right: `${covered + FOCUS_PAD_X}px`,
              },
              maxZoom: 1,
              duration,
            });
          } else {
            const anchor = getNodesBounds([anchorId || ids[0]]);
            const zoom = Math.min(1, Math.max(MIN_FOCUS_ZOOM, getZoom()));
            void setCenter(anchor.x + anchor.width / 2 + covered / 2 / zoom, anchor.y + anchor.height / 2, {
              zoom,
              duration,
            });
          }
          return;
        }
      }
      void fitView({ padding, maxZoom: 1, duration });
    }, 30);
    return () => window.clearTimeout(timer);
  }, [fitView, setCenter, getZoom, getNodesBounds, layoutKey, padding, width, height, focusKey, anchorId, panToFocus, containerRef]);
  return null;
};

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
  const privacy = usePrivacy();
  const [isNarrow, setIsNarrow] = useState(() =>
    typeof window !== 'undefined' ? window.matchMedia('(max-width: 767px)').matches : false,
  );
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [springEnabled, setSpringEnabled] = useState(true);
  const flowContainerRef = useRef<HTMLDivElement | null>(null);
  const fsHistoryRef = useRef(false);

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
    for (const exp of snapshot.exposures || []) push(exp);
    for (const peer of snapshot.peers || []) {
      for (const exp of peer.exposures || []) push(exp);
    }
    return map;
  }, [snapshot.exposures, snapshot.peers]);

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
      window.history.pushState(
        { ...(window.history.state || {}), tailmeshFullscreen: 'graph' },
        '',
      );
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

  const layout = useMemo(
    () =>
      layoutMesh({
        peers,
        subnetZones: snapshot.subnetZones,
        edges: snapshot.edges,
        originId: snapshot.self?.id ?? peers.find((p) => p.connectionType === 'self')?.id,
        vertical: verticalLayout,
        showSubnetZones,
        showAclPorts,
        showBlocked: showBlockedBoundaries,
        focusPeerId: selectedPeerId,
        focusEdgeId: selectedEdgeId,
      }),
    [
      peers,
      snapshot.subnetZones,
      snapshot.edges,
      snapshot.self?.id,
      verticalLayout,
      showSubnetZones,
      showAclPorts,
      showBlockedBoundaries,
      selectedPeerId,
      selectedEdgeId,
    ],
  );
  const { bounds } = layout;
  const originId = snapshot.self?.id ?? peers.find((p) => p.connectionType === 'self')?.id;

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
  const applyPositions = useCallback(
    (positions: Record<string, { x: number; y: number }>) => {
      imperativeSetterRef.current?.(positions);
    },
    [],
  );

  const spring = useSpringGraph({
    layoutKey: springLayoutKey,
    persistKey: `mesh-${verticalLayout ? 'v' : 'h'}`,
    nodeSize: { w: CARD_W, h: CARD_H },
    basePositions,
    edges: springEdges,
    springEnabled,
    applyPositions,
  });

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
  } = spring;

  const derivedNodes = useMemo(() => {
    const rfNodes: Array<
      Node<PeerNodeData> | Node<SubnetNodeData> | Node<ZoneHeaderData> | Node<Record<string, unknown>>
    > = [];
    for (const h of layout.headers) {
      rfNodes.push({
        id: h.id,
        type: 'tailmeshZoneHeader',
        position: { x: h.x, y: h.y },
        measured: HEADER_SIZE,
        draggable: false,
        selectable: false,
        focusable: false,
        data: {
          title: ZONE_META[h.zone].title,
          online: h.online,
          total: h.total,
          toneClass: ZONE_META[h.zone].toneClass,
        },
      });
    }
    for (const c of layout.cards) {
      const dimmed = layout.dimmedCardIds.has(c.id);
      if (c.peer) {
        rfNodes.push({
          id: c.id,
          type: 'tailmeshPeer',
          position: applyOffset(c.id, { x: c.x, y: c.y }),
          measured: CARD_SIZE,
          draggable: true,
          focusable: false,
          data: {
            peer: c.peer,
            exposures: exposuresByPeerId.get(c.peer.id) ?? [],
            isOrigin: c.peer.id === originId,
            isSelected: selectedPeerId === c.peer.id,
            dimmed,
            onSelect: (peer) => {
              if (wasJustDragged()) return;
              onSelectPeer(peer);
            },
          },
        });
      } else if (c.subnet) {
        rfNodes.push({
          id: c.id,
          type: 'tailmeshSubnet',
          position: applyOffset(c.id, { x: c.x, y: c.y }),
          measured: CARD_SIZE,
          draggable: true,
          data: { zone: c.subnet, dimmed },
        });
      }
    }
    if (Number.isFinite(bounds.minX)) {
      const corners = [
        ['spacer-top-left', bounds.minX, bounds.minY],
        ['spacer-bottom-right', bounds.maxX - 1, bounds.maxY - 1],
      ] as const;
      for (const [id, x, y] of corners) {
        rfNodes.push({
          id,
          type: 'tailmeshSpacer',
          position: { x, y },
          measured: SPACER_SIZE,
          draggable: false,
          selectable: false,
          focusable: false,
          data: {},
        });
      }
    }
    return rfNodes;
  }, [layout, bounds, originId, selectedPeerId, onSelectPeer, applyOffset, wasJustDragged, exposuresByPeerId]);

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<
    Node<PeerNodeData> | Node<SubnetNodeData> | Node<ZoneHeaderData> | Node<Record<string, unknown>>
  >(derivedNodes);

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

  const edges = useMemo(() => {
    const rfEdges: Edge<MeshEdgeData>[] = layout.edges.map((e) => {
      const isDragConnected =
        Boolean(draggingId) && (e.edge.sourcePeerId === draggingId || e.edge.targetPeerId === draggingId);
      const dimmed = draggingId ? !isDragConnected : e.dimmed;
      return {
        id: e.id,
        source: e.edge.sourcePeerId,
        target: e.edge.targetPeerId,
        type: 'tailmeshEdge',
        zIndex: selectedEdgeId === e.id || isDragConnected ? 2 : dimmed ? 0 : 1,
        data: {
          meshEdge: e.edge,
          path: e.path,
          label: e.label,
          moved:
            isDragConnected ||
            movedIds.has(e.edge.sourcePeerId) ||
            movedIds.has(e.edge.targetPeerId),
          dimmed,
          dragActive: isDragConnected,
          isSelected: selectedEdgeId === e.id,
          onSelect: onSelectEdge,
        },
      };
    });
    return rfEdges.sort((a, b) => (a.zIndex ?? 0) - (b.zIndex ?? 0));
  }, [layout, selectedEdgeId, onSelectEdge, movedIds, draggingId]);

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
  const edgeCountsByPeer = useMemo(() => {
    const map = new Map<string, { direct: number; derp: number; blocked: number }>();
    const bump = (id: string, key: 'direct' | 'derp' | 'blocked') => {
      let row = map.get(id);
      if (!row) {
        row = { direct: 0, derp: 0, blocked: 0 };
        map.set(id, row);
      }
      row[key] += 1;
    };
    for (const e of snapshot.edges) {
      if (e.kind === 'subnet' || e.sourcePeerId === e.targetPeerId) continue;
      if (e.kind === 'isolation-blocked') {
        bump(e.sourcePeerId, 'blocked');
        bump(e.targetPeerId, 'blocked');
      } else if (e.connectionType === 'derp') {
        bump(e.sourcePeerId, 'derp');
      } else {
        bump(e.sourcePeerId, 'direct');
      }
    }
    return map;
  }, [snapshot.edges]);

  const mobileZones = useMemo(() => {
    const order: TailmeshPeer['zone'][] = ['admin', 'cloud-edge', 'homeserver'];
    const peerIds = new Set(peers.map((p) => p.id));
    return order
      .map((zone) => {
        const zonePeers = peers
          .filter((p) => p.zone === zone)
          .sort((a, b) => {
            if ((a.id === originId) !== (b.id === originId)) return a.id === originId ? -1 : 1;
            if (a.online !== b.online) return a.online ? -1 : 1;
            return a.hostName.localeCompare(b.hostName);
          });
        const subnets = showSubnetZones
          ? snapshot.subnetZones.filter(
              (z) => peerIds.has(z.routerPeerId) && zonePeers.some((p) => p.id === z.routerPeerId),
            )
          : [];
        return {
          zone,
          meta: ZONE_META[zone],
          peers: zonePeers,
          online: zonePeers.filter((p) => p.online).length,
          subnets,
        };
      })
      .filter((g) => g.peers.length > 0);
  }, [originId, peers, showSubnetZones, snapshot.subnetZones]);

  if (staticCanvas) {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <button
            type="button"
            onClick={() => setIsFullscreen(true)}
            className="liquid-pill inline-flex min-h-[48px] flex-1 items-center justify-center gap-2 rounded-2xl px-4 text-sm font-semibold ink-1 cursor-pointer"
          >
            <Expand className="w-5 h-5 shrink-0" />
            <span>Open Interactive Map</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 px-0.5 text-xs font-medium ink-2">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 rounded bg-emerald-400" />
            Direct
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 border-t-2 border-dashed border-amber-400" />
            DERP
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 border-t-2 border-dashed border-rose-400" />
            Blocked
          </span>
          {showSubnetZones && (
            <span className="inline-flex items-center gap-1.5">
              <span className="h-[2.5px] w-3.5 border-t-2 border-dotted border-amber-500" />
              Subnet
            </span>
          )}
        </div>

        {mobileZones.map((group) => (
          <section key={group.zone} className="space-y-2">
            <div className="flex items-center justify-between gap-2 border-b border-[var(--surface-border)] px-0.5 pb-1.5">
              <span className={`text-xs font-semibold uppercase tracking-wide ${group.meta.toneClass}`}>
                {group.meta.title}
              </span>
              <span className="inline-flex items-center gap-1.5 font-mono text-xs ink-3 tabular-nums">
                <span
                  aria-hidden="true"
                  className={`h-2 w-2 rounded-full ${group.online > 0 ? 'bg-emerald-400' : 'bg-zinc-600'}`}
                />
                {group.online}/{group.peers.length} online
              </span>
            </div>

            <div className="space-y-2">
              {group.peers.map((peer) => {
                const dispName = privacy.redactHostName(peer.nodeId || peer.id, peer.hostName);
                const dispIp = privacy.redactIp(peer.tailscaleIp);
                const isSelected = selectedPeerId === peer.id;
                const isOrigin = peer.id === originId;
                const expiringSoon = !peer.expiryDisabled && isKeyExpiringSoon(peer.keyExpiry);
                const counts = edgeCountsByPeer.get(peer.id);
                const routerSubnets = group.subnets.filter((z) => z.routerPeerId === peer.id);
                const peerExposures = exposuresByPeerId.get(peer.id) ?? [];
                const transportLabel = !peer.online
                  ? 'Offline'
                  : peer.connectionType === 'self'
                    ? 'Self'
                    : peer.connectionType === 'derp'
                      ? `DERP${peer.relay ? ` · ${privacy.redactRelay(peer.relay)}` : ''}`
                      : 'Direct';
                const transportClass = !peer.online
                  ? 'surface-chip ink-3'
                  : peer.connectionType === 'derp'
                    ? 'pill-warn'
                    : peer.connectionType === 'direct'
                      ? 'pill-ok'
                      : 'badge-sky';

                return (
                  <div key={peer.id} className="space-y-2">
                    <button
                      type="button"
                      onClick={() => onSelectPeer(peer)}
                      aria-pressed={isSelected}
                      className={`liquid-glass card-interactive flex w-full flex-col gap-2.5 rounded-2xl p-4 text-left cursor-pointer ${
                        isSelected ? 'ring-2 ring-[var(--focus-ring)] border-[var(--surface-border-strong)]' : ''
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2.5 min-w-0">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span
                            aria-hidden="true"
                            className={`h-2.5 w-2.5 shrink-0 rounded-full ${peer.online ? 'bg-emerald-400' : 'bg-zinc-600'}`}
                          />
                          <div className="min-w-0">
                            <div className="truncate text-[15px] font-semibold leading-snug ink-1">{dispName}</div>
                            <div className="mt-0.5 flex items-center gap-1.5 font-mono text-xs ink-3">
                              <span className="truncate">{dispIp}</span>
                              <span aria-hidden="true">·</span>
                              <span className="shrink-0 uppercase">{peer.os}</span>
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center gap-2 shrink-0">
                          {peer.online && peer.connectionType !== 'self' && peer.latencyMs !== undefined && (
                            <span className="font-mono text-xs font-medium tabular-nums ink-2">
                              {Math.round(peer.latencyMs)} ms
                            </span>
                          )}
                          <ChevronRight className="w-5 h-5 ink-3" aria-hidden="true" />
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`shrink-0 whitespace-nowrap rounded-full border px-2.5 py-0.5 font-mono text-xs font-medium ${transportClass}`}>
                          {transportLabel}
                        </span>
                        {peerExposures.map((exp) => {
                          const isFunnel = exp.kind === 'funnel';
                          const h = privacy.redactExposureHost(exp.hostName, exp.kind);
                          const p = exp.path ? privacy.redactExposurePath(exp.path) : '';
                          return (
                            <span
                              key={exp.id}
                              className={`inline-flex max-w-full items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-xs ${
                                isFunnel ? 'pill-funnel font-semibold' : 'badge-sky font-medium'
                              }`}
                            >
                              {isFunnel ? <Globe className="w-3.5 h-3.5 shrink-0" aria-hidden="true" /> : <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
                              <span className="truncate">
                                {isFunnel ? 'Public Funnel' : 'Tailnet Serve'} {h}:{exp.port}
                                {p && p !== '/' ? p : ''}
                              </span>
                            </span>
                          );
                        })}
                        {peer.tags.map((t) => (
                          <span key={t} className="badge-lavender shrink-0 whitespace-nowrap rounded-md border px-2 py-0.5 font-mono text-xs">
                            {t}
                          </span>
                        ))}
                        {isOrigin && (
                          <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-emerald-300">
                            <Compass className="w-4 h-4" aria-hidden="true" />
                            Origin
                          </span>
                        )}
                        {peer.approvedRoutes.length > 0 && (
                          <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-amber-300">
                            <Waypoints className="w-4 h-4" aria-hidden="true" />
                            Subnet router
                          </span>
                        )}
                        {peer.exitNodeOption && (
                          <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-sky-300">
                            <Globe className="w-4 h-4" aria-hidden="true" />
                            Exit node
                          </span>
                        )}
                        {expiringSoon && (
                          <span className="inline-flex shrink-0 items-center gap-1 text-xs font-medium text-amber-300">
                            <KeyRound className="w-4 h-4" aria-hidden="true" />
                            Key expiring
                          </span>
                        )}
                      </div>

                      {counts && (counts.direct > 0 || counts.derp > 0 || (showBlockedBoundaries && counts.blocked > 0)) && (
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-[var(--surface-border)] pt-2 font-mono text-xs ink-3 tabular-nums">
                          {counts.direct > 0 && (
                            <span className="text-emerald-300">{counts.direct} direct link{counts.direct === 1 ? '' : 's'}</span>
                          )}
                          {counts.derp > 0 && (
                            <span className="text-amber-300">{counts.derp} DERP</span>
                          )}
                          {showBlockedBoundaries && counts.blocked > 0 && (
                            <span className="text-rose-300">{counts.blocked} blocked</span>
                          )}
                        </div>
                      )}
                    </button>

                    {routerSubnets.map((zone) => (
                      <div
                        key={zone.id}
                        className="liquid-glass-subtle ml-4 flex items-center justify-between gap-2 rounded-xl border border-dashed border-amber-400/35 px-3.5 py-3"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <Network className="w-5 h-5 shrink-0 text-amber-300" aria-hidden="true" />
                          <div className="min-w-0">
                            <div className="truncate font-mono text-[13px] font-semibold ink-1">
                              {privacy.redactText(zone.cidr)}
                            </div>
                            <div className="text-xs ink-3">LAN subnet</div>
                          </div>
                        </div>
                        <span
                          className={`shrink-0 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                            zone.approved ? 'pill-ok' : 'pill-warn'
                          }`}
                        >
                          {zone.approved ? 'Approved' : 'Pending'}
                        </span>
                      </div>
                    ))}
                  </div>
                );
              })}
            </div>
          </section>
        ))}
      </div>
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
      <div
        className={`flex flex-col gap-2 border-b border-[var(--surface-border)] bg-[var(--surface-chrome)] backdrop-blur-md px-3 py-2.5 ${
          isFullscreen ? 'pt-[max(0.625rem,env(safe-area-inset-top,0px))]' : ''
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            {isFullscreen && (
              <button
                type="button"
                onClick={() => setIsFullscreen(false)}
                aria-label="Exit Fullscreen Graph"
                className="liquid-pill inline-flex min-h-[44px] items-center gap-1.5 rounded-full px-4 text-sm font-semibold ink-1 cursor-pointer shrink-0"
              >
                <ArrowLeft className="w-4 h-4 shrink-0" />
                <span>Exit Map</span>
              </button>
            )}
            <div
              aria-label="Mesh connection legend"
              className={`flex items-center gap-x-3 gap-y-1 text-xs font-medium ink-2 overflow-x-auto scrollbar-none whitespace-nowrap ${
                isFullscreen ? 'hidden sm:flex' : 'flex-wrap'
              }`}
            >
              <span className="inline-flex items-center gap-1.5">
                <span className="h-[2.5px] w-3.5 rounded bg-emerald-400" />
                Direct
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-[2.5px] w-3.5 border-t-2 border-dashed border-amber-400" />
                DERP
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-[2.5px] w-3.5 border-t-2 border-dashed border-rose-400" />
                Blocked
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-[2.5px] w-3.5 border-t-2 border-dotted border-amber-500" />
                Subnet
              </span>
              <span className="inline-flex items-center gap-1.5">
                <ShieldQuestion aria-hidden="true" className="h-3.5 w-3.5 text-amber-300" />
                Conditional
              </span>
              <span className="pill-funnel inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10.5px] font-semibold">
                <Globe aria-hidden="true" className="h-3 w-3" />
                Public Funnel
              </span>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <span className="hidden text-xs ink-3 xl:inline mr-1">
              {selectedPeerId || selectedEdgeId
                ? 'Showing selected links · click canvas or Esc for all'
                : 'Drag nodes or click to trace links'}
            </span>
            {!staticCanvas && (
              <>
                <button
                  type="button"
                  aria-pressed={springEnabled}
                  onClick={() => setSpringEnabled((v) => !v)}
                  title="Toggle springy connected node physics while dragging"
                  className={`inline-flex min-h-[40px] sm:min-h-[30px] items-center gap-1.5 rounded-full px-3.5 sm:px-3 py-1 text-xs font-medium cursor-pointer shrink-0 transition-[background-color,border-color,color,transform] duration-150 ease-[var(--ease-out)] ${
                    springEnabled ? 'liquid-pill ink-1' : 'surface-chip pressable ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                  }`}
                >
                  <Waves className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
                  <span>Spring</span>
                </button>
                {hasMoved && (
                  <button
                    type="button"
                    onClick={resetLayout}
                    title="Spring nodes back to default layout"
                    className="surface-chip pressable inline-flex min-h-[40px] sm:min-h-[30px] items-center gap-1.5 rounded-full px-3.5 sm:px-3 py-1 text-xs font-medium ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1 cursor-pointer shrink-0"
                  >
                    <RotateCcw className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
                    <span>Reset</span>
                  </button>
                )}
              </>
            )}
            {!isFullscreen && (
              <button
                type="button"
                onClick={() => setIsFullscreen(true)}
                aria-pressed={isFullscreen}
                aria-label="Open Fullscreen Graph"
                title="Open Fullscreen Graph"
                className="surface-chip pressable inline-flex min-h-[40px] sm:min-h-[34px] items-center gap-1.5 rounded-full px-3.5 sm:px-3 py-1 text-xs font-medium ink-1 cursor-pointer shrink-0"
              >
                <Expand className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
                <span>Fullscreen</span>
              </button>
            )}
          </div>
        </div>

        {isFullscreen && (onToggleSubnetZones || onToggleAclPorts || onToggleBlockedBoundaries) && (
          <div className="flex flex-wrap items-center gap-1.5 sm:hidden">
            {onToggleSubnetZones && (
              <button
                type="button"
                aria-pressed={showSubnetZones}
                onClick={onToggleSubnetZones}
                className={`pressable rounded-full border px-3.5 py-1 min-h-[40px] text-xs font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                  showSubnetZones ? 'badge-peach' : 'surface-chip ink-3'
                }`}
              >
                Zones
              </button>
            )}
            {onToggleAclPorts && (
              <button
                type="button"
                aria-pressed={showAclPorts}
                onClick={onToggleAclPorts}
                className={`pressable rounded-full border px-3.5 py-1 min-h-[40px] text-xs font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                  showAclPorts ? 'badge-sky' : 'surface-chip ink-3'
                }`}
              >
                ACL Ports
              </button>
            )}
            {onToggleBlockedBoundaries && (
              <button
                type="button"
                aria-pressed={showBlockedBoundaries}
                onClick={onToggleBlockedBoundaries}
                className={`pressable rounded-full border px-3.5 py-1 min-h-[40px] text-xs font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
                  showBlockedBoundaries ? 'pill-err' : 'surface-chip ink-3'
                }`}
              >
                Blocked
              </button>
            )}
          </div>
        )}
      </div>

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
              { id: 'tm-arrow-derp', fill: '#fbbf24' },
              { id: 'tm-arrow-blocked', fill: '#fb7185' },
              { id: 'tm-arrow-subnet', fill: '#e5b95c' },
            ].map((m) => (
              <marker
                key={m.id}
                id={m.id}
                viewBox="0 0 10 10"
                refX="8.5"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto"
              >
                <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill={m.fill} />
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
          <Background color="rgba(255,255,255,0.06)" gap={24} size={1} />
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
