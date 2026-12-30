import React from 'react';
import { ChevronRight, Compass, Expand, Globe, KeyRound, Lock, Network, Waypoints } from 'lucide-react';
import type { TailmeshExposure, TailmeshPeer, TailmeshSubnetZone } from '../../../types';
import { usePrivacy } from '../../../utils/privacy';
import { isKeyExpiringSoon, ZONE_META } from './types';

export interface MobileZoneGroup {
  zone: TailmeshPeer['zone'];
  meta: (typeof ZONE_META)[TailmeshPeer['zone']];
  peers: TailmeshPeer[];
  online: number;
  subnets: TailmeshSubnetZone[];
}

interface MobilePeerCardsProps {
  groups: MobileZoneGroup[];
  originId?: string;
  selectedPeerId: string | null;
  showSubnetZones: boolean;
  showBlockedBoundaries: boolean;
  exposuresByPeerId: Map<string, TailmeshExposure[]>;
  edgeCountsByPeer: Map<string, { direct: number; derp: number; blocked: number }>;
  onSelectPeer: (peer: TailmeshPeer) => void;
  onOpenFullscreen: () => void;
}

export const MobilePeerCards: React.FC<MobilePeerCardsProps> = ({
  groups,
  originId,
  selectedPeerId,
  showSubnetZones,
  showBlockedBoundaries,
  exposuresByPeerId,
  edgeCountsByPeer,
  onSelectPeer,
  onOpenFullscreen,
}) => {
  const privacy = usePrivacy();
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <button
          type="button"
          onClick={onOpenFullscreen}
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

      {groups.map((group) => (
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
};
