import React from 'react';
import {
  AlertTriangle,
  Globe,
  RefreshCw,
  Shield,
  ShieldCheck,
  Waypoints,
} from 'lucide-react';
import type { TailmeshSnapshot } from '../../../types';
import { usePrivacy } from '../../../utils/privacy';
import { IS_STATIC_DEMO, type PeerFilter, type TailmeshViewMode } from './types';

export interface ViewTabItem {
  id: TailmeshViewMode;
  label: string;
  fullTitle: string;
  icon: React.ComponentType<{ className?: string }>;
  count?: number;
}

export interface ToolbarSummary {
  total: number;
  online: number;
  direct: number;
  derp: number;
  tagged: number;
  subnetRouters: number;
  isoTotal: number;
  isoPass: number;
  funnelCount: number;
  serveCount: number;
}

interface ToolbarProps {
  snapshot: TailmeshSnapshot | null;
  summary: ToolbarSummary;
  viewTabs: ViewTabItem[];
  viewMode: TailmeshViewMode;
  loading: boolean;
  error: string | null;
  autoRefresh: boolean;
  peerFilter: PeerFilter;
  peerFilterApplies: boolean;
  showSubnetZones: boolean;
  showAclPorts: boolean;
  showBlockedBoundaries: boolean;
  onChangeViewMode: (mode: TailmeshViewMode) => void;
  onToggleAutoRefresh: () => void;
  onRefresh: () => void;
  onPeerFilterChange: (filter: PeerFilter) => void;
  onToggleSubnetZones: () => void;
  onToggleAclPorts: () => void;
  onToggleBlockedBoundaries: () => void;
}

export const Toolbar: React.FC<ToolbarProps> = ({
  snapshot,
  summary,
  viewTabs,
  viewMode,
  loading,
  error,
  autoRefresh,
  peerFilter,
  peerFilterApplies,
  showSubnetZones,
  showAclPorts,
  showBlockedBoundaries,
  onChangeViewMode,
  onToggleAutoRefresh,
  onRefresh,
  onPeerFilterChange,
  onToggleSubnetZones,
  onToggleAclPorts,
  onToggleBlockedBoundaries,
}) => {
  const privacy = usePrivacy();

  return (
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
                onClick={onToggleAutoRefresh}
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
              onClick={onRefresh}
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
              onClick={onToggleAutoRefresh}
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
            onClick={onRefresh}
            disabled={loading}
            title="Refresh Tailmesh snapshot now"
            className="hidden lg:inline-flex surface-chip pressable rounded-full p-2 ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1 cursor-pointer"
            aria-label="Refresh Tailmesh snapshot"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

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
                  onClick={() => onPeerFilterChange(f.id)}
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
                onClick={onToggleSubnetZones}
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
                onClick={onToggleAclPorts}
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
                onClick={onToggleBlockedBoundaries}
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
  );
};
