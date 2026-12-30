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
    style={{ width: data.width, height: HEADER_H }}
    className="pointer-events-none flex items-center justify-between gap-3 border-b border-white/[0.08] px-1 pb-1.5"
  >
    <span className={`truncate text-[11px] font-semibold uppercase tracking-[0.06em] ${data.toneClass}`}>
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
  const { peer, exposures, isOrigin, isSelected, dimmed, onSelect, onHoverChange } = data;
  const dispName = privacy.redactHostName(peer.nodeId || peer.id, peer.hostName);
  const dispIp = privacy.redactIp(peer.tailscaleIp);
  const expiringSoon = !peer.expiryDisabled && isKeyExpiringSoon(peer.keyExpiry);
  const { funnels, serves } = summarizeExposures(exposures);
  const hasFunnel = funnels.length > 0;
  const routesSubnets = peer.approvedRoutes.length > 0;

  const transportLabel = !peer.online
    ? 'Offline'
    : peer.connectionType === 'self'
      ? 'Self'
      : peer.connectionType === 'derp'
        ? `DERP${peer.relay ? ` · ${privacy.redactRelay(peer.relay)}` : ''}`
        : 'Direct';

  const transportClass = !peer.online
    ? 'text-zinc-500 border-white/[0.08] bg-white/[0.02]'
    : peer.connectionType === 'derp'
      ? 'pill-warn'
      : peer.connectionType === 'direct'
        ? 'pill-ok'
        : 'badge-sky';

  const firstFunnel = funnels[0];
  const firstServe = serves[0];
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

  const roleChip = firstFunnel ? (
    <span
      title={`Public Funnel (internet exposed):\n${funnelTitle}`}
      className="pill-funnel inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none"
    >
      <Globe aria-hidden="true" className="h-2.5 w-2.5 shrink-0" />
      <span>{funnels.length === 1 ? `:${firstFunnel.port}` : `${funnels.length} Funnel`}</span>
    </span>
  ) : firstServe ? (
    <span
      title={`Tailnet Serve (tailnet only):\n${serveTitle}`}
      className="badge-sky inline-flex shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium leading-none"
    >
      <Lock aria-hidden="true" className="h-2.5 w-2.5 shrink-0" />
      <span>{serves.length === 1 ? `:${firstServe.port}` : `${serves.length} Serve`}</span>
    </span>
  ) : peer.tags[0] ? (
    <span
      className="badge-lavender min-w-0 truncate rounded-md border px-1.5 py-0.5 font-mono text-[10px] leading-none"
      title={peer.tags.join(', ')}
    >
      {peer.tags[0]}
    </span>
  ) : null;

  return (
    <div
      role="button"
      tabIndex={0}
      aria-pressed={isSelected}
      onClick={() => onSelect(peer)}
      onMouseEnter={() => onHoverChange?.(peer.id)}
      onMouseLeave={() => onHoverChange?.(null)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect(peer);
        }
      }}
      style={{ width: CARD_W, height: CARD_H }}
      className={`liquid-glass group relative flex select-none flex-col justify-between rounded-xl px-3 py-2.5 transition-[opacity,border-color,transform] duration-150 ease-[var(--ease-out)] ${
        dragging
          ? 'cursor-grabbing'
          : 'cursor-grab [@media(hover:hover)_and_(pointer:fine)]:hover:border-[var(--surface-border-strong)]'
      } ${hasFunnel ? 'border-[var(--funnel-border)]' : ''} ${
        dimmed ? 'opacity-25' : !peer.online ? 'opacity-65' : ''
      } ${isSelected ? 'ring-2 ring-[var(--focus-ring)] border-[var(--surface-border-strong)]' : ''}`}
    >
      <Handle type="target" position={Position.Left} className={HIDDEN_HANDLE} />
      <Handle type="source" position={Position.Right} className={HIDDEN_HANDLE} />

      <div className="min-w-0">
        <div className="flex min-w-0 items-center gap-1.5">
          <span
            aria-hidden="true"
            className={`h-2 w-2 shrink-0 rounded-full ${peer.online ? 'bg-emerald-400' : 'bg-zinc-600'}`}
          />
          <span className="truncate text-[13px] font-semibold leading-[18px] ink-1" title={dispName}>
            {dispName}
          </span>
          {peer.online && peer.connectionType !== 'self' && peer.latencyMs !== undefined && (
            <span className="ml-auto shrink-0 font-mono text-[10.5px] tabular-nums ink-3">
              {Math.round(peer.latencyMs)} ms
            </span>
          )}
        </div>
        <div className="mt-0.5 flex min-w-0 items-center gap-1.5 font-mono text-[10.5px] leading-4 ink-3">
          <span className="truncate">{dispIp}</span>
          <span aria-hidden="true">·</span>
          <span className="shrink-0 uppercase">{peer.os}</span>
        </div>
      </div>

      <div className="flex min-w-0 items-center gap-1.5 overflow-hidden whitespace-nowrap">
        <span className={`shrink-0 rounded-full border px-2 py-0.5 font-mono text-[10.5px] font-medium leading-none ${transportClass}`}>
          {transportLabel}
        </span>
        {roleChip}
        <span className="ml-auto inline-flex shrink-0 items-center gap-1.5 text-[10.5px]">
          {isOrigin && (
            <span title="Local Tailscale node" className="text-emerald-300">
              <Compass aria-hidden="true" className="h-3 w-3" />
              <span className="sr-only">Origin</span>
            </span>
          )}
          {routesSubnets && (
            <span title="Approved subnet router" className="text-amber-300">
              <Waypoints aria-hidden="true" className="h-3 w-3" />
              <span className="sr-only">Subnet router</span>
            </span>
          )}
          {peer.exitNodeOption && (
            <span title="Offers exit node" className="text-sky-300">
              <Globe aria-hidden="true" className="h-3 w-3" />
              <span className="sr-only">Exit node</span>
            </span>
          )}
          {expiringSoon && (
            <span title="Key expiring within 14 days" className="text-amber-300">
              <KeyRound aria-hidden="true" className="h-3 w-3" />
              <span className="sr-only">Key expiring soon</span>
            </span>
          )}
        </span>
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
      className={`liquid-glass-subtle flex select-none flex-col justify-between rounded-xl border border-dashed border-amber-400/35 px-3 py-2.5 transition-opacity duration-150 ease-[var(--ease-out)] ${
        dragging ? 'cursor-grabbing' : 'cursor-grab'
      } ${dimmed ? 'opacity-25' : ''}`}
    >
      <Handle type="target" position={Position.Left} className={HIDDEN_HANDLE} />
      <Handle type="source" position={Position.Right} className={HIDDEN_HANDLE} />
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold leading-4 ink-2">
          <Network aria-hidden="true" className="h-3.5 w-3.5 text-amber-300" />
          LAN subnet
        </span>
        <span
          className={`rounded-full border px-2 py-0.5 text-[10px] font-medium leading-none ${
            zone.approved ? 'pill-ok' : 'pill-warn'
          }`}
        >
          {zone.approved ? 'Approved' : 'Pending'}
        </span>
      </div>
      <div className="truncate font-mono text-[12.5px] font-semibold ink-1">
        {privacy.redactText(zone.cidr)}
      </div>
      <div className="flex min-w-0 items-center gap-1 text-[10.5px] leading-4 ink-3">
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
