import React from 'react';
import { Handle, Position, type Node, type NodeProps } from '@xyflow/react';
import { Compass, Globe, KeyRound, Lock, Network, Waypoints } from 'lucide-react';
import { usePrivacy } from '../../../utils/privacy';
import { CARD_H, CARD_W, HEADER_H } from '../meshLayout';
import {
  HIDDEN_HANDLE,
  isKeyExpiringSoon,
  summarizeExposures,
  type PeerNodeData,
  type SubnetNodeData,
  type ZoneHeaderData,
} from './types';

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

const SpacerNode: React.FC = () => <div aria-hidden="true" className="h-px w-px pointer-events-none" />;

export const CARD_SIZE = { width: CARD_W, height: CARD_H };
export const HEADER_SIZE = { width: CARD_W, height: HEADER_H };
export const SPACER_SIZE = { width: 1, height: 1 };

export const nodeTypes = {
  tailmeshSpacer: SpacerNode,
  tailmeshZoneHeader: ZoneHeaderNode,
  tailmeshPeer: TailmeshPeerNode,
  tailmeshSubnet: TailmeshSubnetNode,
};
