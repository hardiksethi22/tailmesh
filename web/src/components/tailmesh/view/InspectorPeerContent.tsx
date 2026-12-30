import React from 'react';
import { Globe, KeyRound, Lock, Waypoints } from 'lucide-react';
import {
  formatTailmeshPort,
  type TailmeshExposure,
  type TailmeshPeer,
  type TailmeshPingResult,
} from '../../../types';
import { usePrivacy } from '../../../utils/privacy';
import { formatTraffic } from './types';

interface InspectorPeerContentProps {
  peer: TailmeshPeer;
  exposures: TailmeshExposure[];
  pingResult?: TailmeshPingResult;
  rules: {
    outbound: Array<{ targetName: string; access: string; ports: string[] }>;
    inbound: Array<{ sourceName: string; access: string; ports: string[] }>;
  };
}

export const InspectorPeerContent: React.FC<InspectorPeerContentProps> = ({
  peer,
  exposures,
  pingResult,
  rules,
}) => {
  const privacy = usePrivacy();

  return (
    <div className="space-y-4">
      {exposures.length > 0 && (
        <section className="space-y-2">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Serve & Funnel Exposures
          </div>
          <div className="space-y-2">
            {exposures.map((exp) => {
              const isFunnel = exp.kind === 'funnel';
              const dispHost = privacy.redactExposureHost(exp.hostName, exp.kind);
              const dispPath = exp.path ? privacy.redactExposurePath(exp.path) : '';
              const dispTarget = exp.target ? privacy.redactExposureTarget(exp.target) : '';
              return (
                <div
                  key={exp.id}
                  className={`rounded-xl border p-3 space-y-1.5 ${isFunnel ? 'pill-funnel' : 'badge-sky'}`}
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
                    <div className="font-mono text-[11px] opacity-90 break-all">Target: {dispTarget}</div>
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
          <span className={peer.online ? 'text-emerald-300 font-semibold' : 'ink-3'}>
            {peer.online ? 'Online' : 'Offline'}
          </span>
        </div>
        <div className="flex justify-between gap-2">
          <span className="ink-3">MagicDNS</span>
          <span className="truncate ink-1">{privacy.redactText(peer.dnsName)}</span>
        </div>
        <div className="flex justify-between gap-2">
          <span className="ink-3">Transport</span>
          <span className="ink-1">
            {peer.connectionType === 'derp'
              ? `DERP:${privacy.redactRelay(peer.relay || 'rel')}`
              : peer.connectionType}
            {peer.latencyMs !== undefined ? ` · ${peer.latencyMs}ms` : ''}
          </span>
        </div>
        {peer.curAddr && (
          <div className="flex justify-between gap-2">
            <span className="ink-3">Endpoint</span>
            <span className="truncate ink-1">{privacy.redactText(peer.curAddr)}</span>
          </div>
        )}
        {peer.userLogin && (
          <div className="flex justify-between gap-2">
            <span className="ink-3">User</span>
            <span className="truncate ink-1">{privacy.redactUser(peer.userLogin)}</span>
          </div>
        )}
        <div className="flex justify-between gap-2">
          <span className="ink-3">Key Expiry</span>
          <span className="inline-flex items-center gap-1.5 ink-1">
            <KeyRound className="w-4 h-4 sm:w-3 sm:h-3 shrink-0" />
            {peer.expiryDisabled ? 'Expiry disabled' : peer.keyExpiry ? peer.keyExpiry.slice(0, 10) : 'Active'}
          </span>
        </div>
        <div className="flex justify-between gap-2">
          <span className="ink-3">Traffic RX / TX</span>
          <span className="ink-1">
            {formatTraffic(peer.rxBytes)} / {formatTraffic(peer.txBytes)}
          </span>
        </div>
      </section>

      {(peer.tags.length > 0 ||
        peer.advertisedRoutes.length > 0 ||
        peer.exposedPorts?.length ||
        peer.services?.length) && (
        <section className="space-y-2">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Tags, Routes & Services
          </div>
          <div className="flex flex-wrap gap-1.5">
            {peer.tags.map((t) => (
              <span key={t} className="badge-lavender rounded-lg border px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
                {t}
              </span>
            ))}
            {peer.advertisedRoutes.map((cidr) => (
              <span
                key={cidr}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px] ${
                  peer.approvedRoutes.includes(cidr) ? 'badge-peach' : 'pill-warn'
                }`}
              >
                <Waypoints className="w-4 h-4 sm:w-3 sm:h-3" />
                {privacy.redactText(cidr)}
                {peer.approvedRoutes.includes(cidr) ? '' : ' (unapproved)'}
              </span>
            ))}
            {peer.services?.map((svc) => (
              <span key={svc} className="badge-mint rounded-lg border px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
                {privacy.redactText(svc)}
              </span>
            ))}
            {peer.exposedPorts?.map((ep) => (
              <span key={ep} className="surface-chip rounded-lg px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px] ink-2">
                {privacy.redactText(ep)}
              </span>
            ))}
          </div>
        </section>
      )}

      {pingResult && (
        <section className="surface-chip rounded-2xl p-3.5 sm:p-3 space-y-1.5 text-[13px] sm:text-xs">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Latest Peer Ping Probe
          </div>
          <div className="font-mono text-[13px] sm:text-xs ink-1">
            {pingResult.reachable
              ? `${pingResult.connectionType.toUpperCase()} · ${pingResult.latencyMs}ms${pingResult.relay ? ` (DERP:${privacy.redactRelay(pingResult.relay)})` : ''}`
              : `Unreachable: ${privacy.redactText(pingResult.error || 'timeout')}`}
          </div>
          {pingResult.samples.length > 0 && (
            <div className="space-y-0.5 font-mono text-xs sm:text-[10.5px] ink-3">
              {pingResult.samples.map((s, i) => (
                <div key={i}>
                  sample #{i + 1}: {s.latencyMs}ms via {privacy.redactText(s.via)}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {(rules.outbound.length > 0 || rules.inbound.length > 0) && (
        <section className="space-y-2">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Policy Reachability
          </div>
          {rules.outbound.length > 0 && (
            <div className="space-y-1.5 sm:space-y-1">
              <div className="text-xs sm:text-[11px] ink-3">Outbound Allowed</div>
              {rules.outbound.map((r) => (
                <div key={`out-${r.targetName}`} className="surface-chip flex min-h-[40px] sm:min-h-0 items-center justify-between gap-2 rounded-xl px-3 py-2 sm:py-1.5 text-[13px] sm:text-xs">
                  <span className="font-medium ink-1">→ {r.targetName}</span>
                  <span className="font-mono text-xs sm:text-[11px] ink-2">
                    {r.ports.includes('*') ? '*:*' : r.ports.map(formatTailmeshPort).join(', ')}
                  </span>
                </div>
              ))}
            </div>
          )}
          {rules.inbound.length > 0 && (
            <div className="space-y-1.5 sm:space-y-1 pt-1">
              <div className="text-xs sm:text-[11px] ink-3">Inbound Allowed</div>
              {rules.inbound.map((r) => (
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
  );
};
