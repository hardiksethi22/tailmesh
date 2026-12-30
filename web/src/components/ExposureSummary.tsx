import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Globe, Lock, Server } from 'lucide-react';
import type { TailmeshExposure, TailmeshPeer, TailmeshService } from '../types';
import { usePrivacy } from '../utils/privacy';

interface ExposureSummaryProps {
  exposures: TailmeshExposure[];
  services?: TailmeshService[];
  peers: TailmeshPeer[];
  onSelectPeer: (peer: TailmeshPeer) => void;
  defaultOpen?: boolean;
  alwaysOpen?: boolean;
}

export const ExposureBadge: React.FC<{
  exposure: TailmeshExposure;
  compact?: boolean;
  showHost?: boolean;
}> = ({ exposure, compact = false, showHost = false }) => {
  const privacy = usePrivacy();
  const isFunnel = exposure.kind === 'funnel';
  const host = privacy.redactExposureHost(exposure.hostName, exposure.kind);
  const path = exposure.path ? privacy.redactExposurePath(exposure.path) : '';
  const target = exposure.target ? privacy.redactExposureTarget(exposure.target) : '';
  const endpoint = showHost
    ? `${host}:${exposure.port}${path && path !== '/' ? path : ''}`
    : `${exposure.protocol.toUpperCase()} :${exposure.port}${path && path !== '/' ? path : ''}`;

  return (
    <span
      title={
        isFunnel
          ? `Public Funnel — exposed to the public internet (${host}:${exposure.port}${path})${target ? ` → ${target}` : ''}`
          : `Tailnet Serve — accessible only inside the tailnet (${host}:${exposure.port}${path})${target ? ` → ${target}` : ''}`
      }
      className={`inline-flex max-w-full items-center gap-1 rounded-md border font-mono ${
        compact ? 'px-1.5 py-0.5 text-[10.5px] leading-tight' : 'px-2 py-0.5 text-xs sm:text-[11px]'
      } ${isFunnel ? 'pill-funnel font-semibold' : 'badge-sky font-medium'}`}
    >
      {isFunnel ? (
        <Globe className="w-3 h-3 shrink-0" aria-hidden={true} />
      ) : (
        <Lock className="w-3 h-3 shrink-0" aria-hidden={true} />
      )}
      <span className="shrink-0">{isFunnel ? 'Public Funnel' : 'Tailnet Serve'}</span>
      <span className="truncate opacity-90">{endpoint}</span>
    </span>
  );
};

export const ExposureSummary: React.FC<ExposureSummaryProps> = ({
  exposures,
  services = [],
  peers,
  onSelectPeer,
  defaultOpen,
  alwaysOpen = false,
}) => {
  const privacy = usePrivacy();
  const funnelCount = useMemo(
    () => exposures.filter((e) => e.kind === 'funnel').length,
    [exposures],
  );
  const serveCount = useMemo(
    () => exposures.filter((e) => e.kind === 'serve').length,
    [exposures],
  );
  const [open, setOpen] = useState<boolean>(() =>
    alwaysOpen ? true : (defaultOpen ?? funnelCount > 0),
  );
  const [kindFilter, setKindFilter] = useState<'all' | 'funnel' | 'serve'>('all');

  const peerById = useMemo(() => new Map(peers.map((p) => [p.id, p])), [peers]);

  const sortedExposures = useMemo(() => {
    return [...exposures]
      .filter((e) => (kindFilter === 'all' ? true : e.kind === kindFilter))
      .sort((a, b) => {
        if (a.kind !== b.kind) return a.kind === 'funnel' ? -1 : 1;
        const nameCmp = a.peerName.localeCompare(b.peerName);
        if (nameCmp !== 0) return nameCmp;
        return a.port - b.port;
      });
  }, [exposures, kindFilter]);

  if (exposures.length === 0 && services.length === 0 && !alwaysOpen) {
    return null;
  }

  const expanded = alwaysOpen || open;

  return (
    <section
      aria-label="Serve and Funnel exposure summary"
      className="liquid-glass rounded-2xl overflow-hidden"
    >
      {alwaysOpen ? (
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[var(--surface-border)] px-4 py-3">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <h3 className="text-sm font-semibold ink-1">Exposures & Tailnet Services</h3>
            {funnelCount > 0 && (
              <span className="pill-funnel inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums">
                <Globe className="w-3 h-3 shrink-0" aria-hidden={true} />
                {funnelCount} Public Funnel
              </span>
            )}
            <span className="badge-sky inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums">
              <Lock className="w-3 h-3 shrink-0" aria-hidden={true} />
              {serveCount} Tailnet Serve
            </span>
          </div>

          {exposures.length > 0 && (
            <div
              role="group"
              aria-label="Filter exposures"
              className="surface-chip inline-flex items-center gap-0.5 rounded-full p-0.5"
            >
              {(
                [
                  { id: 'all', label: `All (${exposures.length})` },
                  { id: 'funnel', label: `Funnel (${funnelCount})` },
                  { id: 'serve', label: `Serve (${serveCount})` },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={kindFilter === item.id}
                  onClick={() => setKindFilter(item.id)}
                  className={`pressable rounded-full px-2.5 py-1 min-h-[34px] sm:min-h-[26px] text-xs sm:text-[11px] font-medium cursor-pointer transition-[background-color,color] duration-150 ease-[var(--ease-out)] whitespace-nowrap ${
                    kindFilter === item.id ? 'liquid-pill ink-1' : 'ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          )}
        </div>
      ) : (
        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setOpen((v) => !v)}
          className="flex w-full flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-left cursor-pointer transition-[background-color] duration-150 ease-[var(--ease-out)] [@media(hover:hover)_and_(pointer:fine)]:hover:bg-[var(--surface-chip)]"
        >
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            {expanded ? (
              <ChevronDown className="w-4 h-4 ink-3 shrink-0" aria-hidden={true} />
            ) : (
              <ChevronRight className="w-4 h-4 ink-3 shrink-0" aria-hidden={true} />
            )}
            <span className="text-xs font-semibold ink-1">Exposure Summary</span>
            {funnelCount > 0 ? (
              <span className="pill-funnel inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums">
                <Globe className="w-3 h-3 shrink-0" aria-hidden={true} />
                {funnelCount} Public Funnel
              </span>
            ) : (
              <span className="pill-ok inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium">
                0 Public Funnel
              </span>
            )}
            <span className="badge-sky inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums">
              <Lock className="w-3 h-3 shrink-0" aria-hidden={true} />
              {serveCount} Tailnet Serve
            </span>
            {services.length > 0 && (
              <span className="surface-chip inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[11px] ink-2 tabular-nums">
                <Server className="w-3 h-3 shrink-0" aria-hidden={true} />
                {services.length} Service{services.length === 1 ? '' : 's'}
              </span>
            )}
          </div>
          <span className="text-[11px] ink-3 shrink-0">
            {expanded ? 'Hide endpoints' : 'Show endpoints'}
          </span>
        </button>
      )}

      {expanded && (
        <div className={`${alwaysOpen ? '' : 'border-t border-[var(--surface-border)]'} divide-y divide-[var(--surface-border)]`}>
          {sortedExposures.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs ink-3">
              {exposures.length === 0
                ? 'No Tailscale Serve or Funnel endpoints reported by this snapshot.'
                : `No ${kindFilter} exposures in this snapshot.`}
            </div>
          ) : (
            <>
              {!alwaysOpen && exposures.length > 1 && (
                <div className="flex items-center justify-between gap-2 px-3.5 py-2 bg-[var(--surface-panel-header)]">
                  <span className="text-[11px] ink-3">
                    Public Funnel endpoints are reachable from the internet without tailnet membership.
                  </span>
                  <div
                    role="group"
                    aria-label="Filter exposures"
                    className="surface-chip inline-flex items-center gap-0.5 rounded-full p-0.5 shrink-0"
                  >
                    {(
                      [
                        { id: 'all', label: 'All' },
                        { id: 'funnel', label: 'Funnel' },
                        { id: 'serve', label: 'Serve' },
                      ] as const
                    ).map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        aria-pressed={kindFilter === item.id}
                        onClick={() => setKindFilter(item.id)}
                        className={`pressable rounded-full px-2 py-0.5 text-[11px] font-medium cursor-pointer transition-[background-color,color] duration-150 ease-[var(--ease-out)] ${
                          kindFilter === item.id ? 'liquid-pill ink-1' : 'ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                        }`}
                      >
                        {item.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Mobile card layout */}
              <div className="md:hidden divide-y divide-[var(--surface-border)]">
                {sortedExposures.map((exp) => {
                  const isFunnel = exp.kind === 'funnel';
                  const peer = peerById.get(exp.peerId);
                  const dispPeer = privacy.redactHostName(exp.peerId, exp.peerName);
                  const dispHost = privacy.redactExposureHost(exp.hostName, exp.kind);
                  const dispPath = exp.path ? privacy.redactExposurePath(exp.path) : '';
                  const dispTarget = exp.target ? privacy.redactExposureTarget(exp.target) : '';
                  return (
                    <button
                      key={exp.id}
                      type="button"
                      disabled={!peer}
                      onClick={() => peer && onSelectPeer(peer)}
                      className="flex w-full flex-col gap-2 px-4 py-3.5 text-left cursor-pointer disabled:cursor-default transition-[background-color] duration-150 ease-[var(--ease-out)]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-xs font-semibold ${
                            isFunnel ? 'pill-funnel' : 'badge-sky'
                          }`}
                        >
                          {isFunnel ? <Globe className="w-3.5 h-3.5 shrink-0" aria-hidden={true} /> : <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden={true} />}
                          {isFunnel ? 'Public Funnel' : 'Tailnet Serve'}
                        </span>
                        <span className="surface-chip rounded-md px-2 py-0.5 font-mono text-[11px] ink-3">
                          {exp.source}
                        </span>
                      </div>
                      <div className="font-mono text-[13px] font-medium ink-1 break-all">
                        {exp.protocol}://{dispHost}:{exp.port}
                        {dispPath && dispPath !== '/' ? dispPath : ''}
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs ink-2">
                        <span className="font-medium ink-1">{dispPeer}</span>
                        {dispTarget && (
                          <span className="font-mono text-[11px] ink-3 truncate max-w-full">
                            → {dispTarget}
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Desktop table layout */}
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-[var(--surface-border)] bg-[var(--surface-panel-header)] text-[10.5px] font-semibold uppercase tracking-wider ink-3">
                      <th className="px-4 py-2">Exposure</th>
                      <th className="px-3 py-2">Protocol</th>
                      <th className="px-3 py-2">Public / Tailnet Endpoint</th>
                      <th className="px-3 py-2">Target</th>
                      <th className="px-3 py-2">Node</th>
                      <th className="px-3 py-2">Source</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--surface-border)]">
                    {sortedExposures.map((exp) => {
                      const isFunnel = exp.kind === 'funnel';
                      const peer = peerById.get(exp.peerId);
                      const dispPeer = privacy.redactHostName(exp.peerId, exp.peerName);
                      const dispHost = privacy.redactExposureHost(exp.hostName, exp.kind);
                      const dispPath = exp.path ? privacy.redactExposurePath(exp.path) : '';
                      const dispTarget = exp.target ? privacy.redactExposureTarget(exp.target) : '';
                      return (
                        <tr
                          key={exp.id}
                          onClick={() => peer && onSelectPeer(peer)}
                          className={`${
                            peer ? 'cursor-pointer [@media(hover:hover)_and_(pointer:fine)]:hover:bg-[var(--surface-chip)]' : ''
                          } transition-[background-color] duration-150 ease-[var(--ease-out)]`}
                        >
                          <td className="px-4 py-2 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                                isFunnel ? 'pill-funnel' : 'badge-sky'
                              }`}
                            >
                              {isFunnel ? (
                                <Globe className="w-3 h-3 shrink-0" aria-hidden={true} />
                              ) : (
                                <Lock className="w-3 h-3 shrink-0" aria-hidden={true} />
                              )}
                              {isFunnel ? 'Public Funnel' : 'Tailnet Serve'}
                            </span>
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] uppercase ink-2 whitespace-nowrap">
                            {exp.protocol}
                          </td>
                          <td className="px-3 py-2 font-mono text-xs ink-1">
                            {dispHost}:{exp.port}
                            {dispPath && dispPath !== '/' ? dispPath : ''}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] ink-2">
                            {dispTarget || '—'}
                          </td>
                          <td className="px-3 py-2 font-medium ink-1 whitespace-nowrap">
                            {dispPeer}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <span className="surface-chip rounded-md px-1.5 py-0.5 font-mono text-[11px] ink-3">
                              {exp.source}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {services.length > 0 && (
            <div className="px-4 py-3 space-y-2">
              <div className="text-[11px] font-semibold uppercase tracking-wider ink-3">
                Tailnet Services ({services.length})
              </div>
              <div className="flex flex-wrap gap-2">
                {services.map((svc) => (
                  <div
                    key={svc.name}
                    className="surface-chip inline-flex flex-wrap items-center gap-2 rounded-xl px-2.5 py-1.5 text-xs"
                  >
                    <Server className="w-3.5 h-3.5 ink-3 shrink-0" aria-hidden={true} />
                    <span className="font-mono font-semibold ink-1">{privacy.redactText(svc.name)}</span>
                    {svc.displayName && (
                      <span className="ink-2">{privacy.redactText(svc.displayName)}</span>
                    )}
                    {svc.ports && svc.ports.length > 0 && (
                      <span className="font-mono text-[11px] ink-3">
                        {svc.ports.join(', ')}
                      </span>
                    )}
                    {svc.addrs && svc.addrs.length > 0 && (
                      <span className="font-mono text-[11px] ink-3">
                        {svc.addrs.map((a) => privacy.redactText(a)).join(', ')}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
