import React from 'react';
import { HelpCircle, Shield, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react';
import {
  formatTailmeshPort,
  resolveCellVerification,
  type TailmeshPeer,
  type TailmeshReachabilityCell,
  type TailmeshSnapshot,
} from '../../types';
import { usePrivacy } from '../../utils/privacy';
import { VerificationBadge } from '../VerificationBadge';

interface TailmeshMatrixProps {
  snapshot: TailmeshSnapshot;
  selectedCellKey: string | null;
  onSelectCell: (cell: TailmeshReachabilityCell, srcPeer: TailmeshPeer, dstPeer: TailmeshPeer) => void;
}

export const TailmeshMatrix: React.FC<TailmeshMatrixProps> = ({
  snapshot,
  selectedCellKey,
  onSelectCell,
}) => {
  const privacy = usePrivacy();
  const [mobileFilter, setMobileFilter] = React.useState<'all' | 'allowed' | 'conditional' | 'drift'>('all');
  const peerById = new Map(snapshot.peers.map((p) => [p.id, p]));
  const { peerIds, cells } = snapshot.reachabilityMatrix;
  const flatCells = cells.flat();
  const hasDrift = flatCells.some((c) => resolveCellVerification(c) === 'drift');

  const mobileEntries = React.useMemo(() => {
    const out: Array<{ key: string; cell: TailmeshReachabilityCell; srcPeer: TailmeshPeer; dstPeer: TailmeshPeer }> = [];
    peerIds.forEach((srcId, rIdx) => {
      const srcPeer = peerById.get(srcId);
      if (!srcPeer) return;
      peerIds.forEach((dstId, cIdx) => {
        const dstPeer = peerById.get(dstId);
        const cell = cells[rIdx]?.[cIdx];
        if (!dstPeer || !cell || cell.access === 'self') return;
        const ver = resolveCellVerification(cell);
        if (mobileFilter === 'allowed' && cell.access !== 'full' && cell.access !== 'scoped') return;
        if (mobileFilter === 'conditional' && !cell.conditional) return;
        if (mobileFilter === 'drift' && ver !== 'drift') return;
        out.push({ key: `${srcId}->${dstId}`, cell, srcPeer, dstPeer });
      });
    });
    return out;
  }, [cells, mobileFilter, peerById, peerIds]);

  if (peerIds.length === 0) {
    return (
      <div className="liquid-glass-subtle rounded-2xl p-8 text-center text-xs ink-3">
        No peers available to build reachability matrix.
      </div>
    );
  }

  return (
    <div className="liquid-glass-subtle rounded-2xl overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--surface-border)] px-4 py-3 sm:py-2.5 text-xs sm:text-[11px] ink-3">
        <span>
          Source (row) → Destination (column) · Evaluated policy reachability. Click any cell for matching rules, verification evidence, and drift diffs.
        </span>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="pill-ok shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px]">Full *:*</span>
          <span className="badge-sky shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px]">Scoped</span>
          <span className="pill-err shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px]">Denied</span>
          <span className="surface-chip shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-[11px]">? Conditional</span>
          <VerificationBadge verification="acl-preview" compact />
          <VerificationBadge verification="packet-filter" compact />
          <VerificationBadge verification="hujson-estimate" compact />
          <VerificationBadge verification="drift" compact />
          <VerificationBadge verification="unverified" compact />
          <span className="surface-chip shrink-0 whitespace-nowrap inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px]">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-300" aria-hidden="true" />
            Probe pass
          </span>
          <span className="surface-chip shrink-0 whitespace-nowrap inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px]">
            <ShieldAlert className="w-3.5 h-3.5 text-rose-300" aria-hidden="true" />
            Probe fail
          </span>
        </div>
      </div>

      {/* Mobile card list */}
      <div className="sm:hidden p-3.5 space-y-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {([
            { id: 'all', label: 'All' },
            { id: 'allowed', label: 'Allowed' },
            { id: 'conditional', label: 'Conditional' },
            ...(hasDrift ? [{ id: 'drift' as const, label: 'Drift' }] : []),
          ] as Array<{ id: 'all' | 'allowed' | 'conditional' | 'drift'; label: string }>).map((f) => (
            <button
              key={f.id}
              type="button"
              aria-pressed={mobileFilter === f.id}
              onClick={() => setMobileFilter(f.id)}
              className={`pressable rounded-full px-3.5 py-2 min-h-[40px] text-xs font-medium cursor-pointer transition-[background-color,color] duration-150 ease-[var(--ease-out)] ${
                mobileFilter === f.id ? 'liquid-pill ink-1' : 'surface-chip ink-3'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <div className="space-y-2">
          {mobileEntries.length === 0 ? (
            <p className="py-4 text-center text-[13px] ink-3">No matching peer pairs.</p>
          ) : (
            mobileEntries.map(({ key, cell, srcPeer, dstPeer }) => {
              const selected = selectedCellKey === key;
              const verification = resolveCellVerification(cell);
              const style =
                cell.access === 'full'
                  ? 'pill-ok'
                  : cell.access === 'scoped'
                    ? 'badge-sky'
                    : cell.access === 'denied'
                      ? 'pill-err'
                      : 'surface-chip ink-3';
              return (
                <button
                  key={`mob-${key}`}
                  type="button"
                  aria-pressed={selected}
                  onClick={() => onSelectCell(cell, srcPeer, dstPeer)}
                  className={`pressable w-full min-h-[56px] rounded-xl border px-3.5 py-3 text-left text-[13px] space-y-2 cursor-pointer transition-[border-color,background-color] duration-150 ease-[var(--ease-out)] ${style} ${
                    selected ? 'ring-2 ring-[var(--focus-ring)]' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium">
                      {privacy.redactHostName(srcPeer.nodeId || srcPeer.id, srcPeer.hostName)} →{' '}
                      {privacy.redactHostName(dstPeer.nodeId || dstPeer.id, dstPeer.hostName)}
                    </span>
                    <span className="rounded-full bg-black/20 px-2 py-0.5 font-mono text-xs shrink-0 whitespace-nowrap">
                      {cell.access === 'full'
                        ? '*:*'
                        : cell.access === 'scoped'
                          ? cell.ports.slice(0, 2).map(formatTailmeshPort).join(' ') + (cell.ports.length > 2 ? ` +${cell.ports.length - 2}` : '')
                          : cell.access === 'denied'
                            ? 'Denied'
                            : 'Unknown'}
                      {cell.conditional ? ' ?' : ''}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <VerificationBadge verification={verification} compact detail={cell.verificationDetail || cell.drift} />
                    {cell.via && cell.via.length > 0 && (
                      <span className="font-mono text-[11px] opacity-85">
                        via {cell.via.map((v) => privacy.redactText(v)).join(', ')}
                      </span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Desktop matrix table */}
      <div className="hidden sm:block overflow-x-auto scroll-pane">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[var(--surface-border)] bg-[var(--surface-panel-header)]">
              <th className="sticky left-0 z-20 bg-[var(--surface-chrome)] backdrop-blur-md px-3.5 py-2.5 text-[11px] font-semibold uppercase tracking-wider ink-3 border-r border-[var(--surface-border)]">
                Source \ Dest
              </th>
              {peerIds.map((dstId) => {
                const p = peerById.get(dstId);
                return (
                  <th
                    key={`col-${dstId}`}
                    className="px-3 py-2.5 font-semibold ink-1 whitespace-nowrap"
                  >
                    <div>{p ? privacy.redactHostName(p.nodeId || p.id, p.hostName) : dstId}</div>
                    {p && (
                      <div className="font-mono text-[11px] font-normal ink-3">
                        {privacy.redactIp(p.tailscaleIp)}
                      </div>
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--surface-border)]">
            {peerIds.map((srcId, rIdx) => {
              const srcPeer = peerById.get(srcId);
              if (!srcPeer) return null;
              return (
                <tr key={`row-${srcId}`}>
                  <th className="sticky left-0 z-10 bg-[var(--surface-chrome)] backdrop-blur-md px-3.5 py-2.5 font-semibold ink-1 whitespace-nowrap border-r border-[var(--surface-border)]">
                    <div>{privacy.redactHostName(srcPeer.nodeId || srcPeer.id, srcPeer.hostName)}</div>
                    <div className="font-mono text-[11px] font-normal ink-3">
                      {srcPeer.tags.length > 0 ? srcPeer.tags.join(', ') : privacy.redactIp(srcPeer.tailscaleIp)}
                    </div>
                  </th>
                  {peerIds.map((dstId, cIdx) => {
                    const dstPeer = peerById.get(dstId);
                    const cell = cells[rIdx]?.[cIdx];
                    if (!dstPeer || !cell) return <td key={`${srcId}-${dstId}`} />;

                    const key = `${srcId}->${dstId}`;
                    const selected = selectedCellKey === key;

                    if (cell.access === 'self') {
                      return (
                        <td key={key} className="px-3 py-2.5 text-center font-mono text-[11px] ink-3">
                          —
                        </td>
                      );
                    }

                    const verification = resolveCellVerification(cell);
                    const isoPass = cell.isolationChecks.some((c) => c.status === 'pass');
                    const isoFail = cell.isolationChecks.some((c) => c.status === 'fail');

                    const cellStyle =
                      cell.access === 'full'
                        ? 'pill-ok'
                        : cell.access === 'scoped'
                          ? 'badge-sky'
                          : cell.access === 'denied'
                            ? 'pill-err'
                            : 'surface-chip ink-3';

                    const shownPorts = cell.ports.slice(0, 4);
                    const hiddenPortCount = cell.ports.length - shownPorts.length;
                    const shownPortLabels = shownPorts.map(formatTailmeshPort);
                    const isoText = isoFail ? ', isolation check failed' : isoPass ? ', isolation probe verified' : '';
                    const srcLabel = privacy.redactHostName(srcPeer.nodeId || srcPeer.id, srcPeer.hostName);
                    const dstLabel = privacy.redactHostName(dstPeer.nodeId || dstPeer.id, dstPeer.hostName);

                    return (
                      <td key={key} className="p-2 align-top">
                        <button
                          type="button"
                          aria-pressed={selected}
                          onClick={() => onSelectCell(cell, srcPeer, dstPeer)}
                          className={`pressable w-full rounded-xl border px-2.5 py-2 text-left cursor-pointer space-y-1.5 transition-[border-color,filter] duration-150 ease-[var(--ease-out)] ${cellStyle} ${
                            selected ? 'ring-2 ring-[var(--focus-ring)]' : '[@media(hover:hover)_and_(pointer:fine)]:hover:brightness-110'
                          }`}
                        >
                          <span className="sr-only">{srcLabel} to {dstLabel}: </span>
                          <div className="flex items-center justify-between gap-1.5">
                            <span className="inline-flex items-center gap-1 font-mono text-[11px] font-semibold whitespace-nowrap">
                              {cell.access === 'full' ? (
                                <>
                                  <Shield className="w-3 h-3 shrink-0" aria-hidden="true" />
                                  <span aria-hidden="true">*:*</span>
                                  <span className="sr-only">full access</span>
                                </>
                              ) : cell.access === 'scoped' ? (
                                <>
                                  <Shield className="w-3 h-3 shrink-0" aria-hidden="true" />
                                  {cell.ports.length} port{cell.ports.length === 1 ? '' : 's'}
                                </>
                              ) : cell.access === 'denied' ? (
                                <>
                                  <ShieldOff className="w-3 h-3 shrink-0" aria-hidden="true" />
                                  Denied<span className="sr-only"> by policy</span>
                                </>
                              ) : (
                                <>
                                  <HelpCircle className="w-3 h-3 shrink-0" aria-hidden="true" />
                                  Unknown
                                </>
                              )}
                              {cell.conditional && (
                                <span title={cell.conditions?.join('\n')} aria-hidden="true">
                                  ?
                                </span>
                              )}
                            </span>

                            <span className="inline-flex items-center gap-1 shrink-0">
                              {isoFail ? (
                                <span title="Isolation check failed" aria-hidden="true">
                                  <ShieldAlert className="w-3 h-3 text-rose-300" />
                                </span>
                              ) : isoPass ? (
                                <span title="Isolation probe verified" aria-hidden="true">
                                  <ShieldCheck className="w-3 h-3 text-emerald-300" />
                                </span>
                              ) : null}
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-1">
                            <VerificationBadge
                              verification={verification}
                              compact
                              detail={cell.verificationDetail || cell.drift}
                            />
                          </div>

                          {cell.access === 'scoped' && (
                            <div className="flex flex-wrap gap-1">
                              {shownPorts.map((port, idx) => (
                                <span
                                  key={port}
                                  className="rounded bg-black/20 px-1 font-mono text-[10.5px]"
                                >
                                  {shownPortLabels[idx]}
                                </span>
                              ))}
                              {hiddenPortCount > 0 && (
                                <span className="font-mono text-[10.5px]">
                                  +{hiddenPortCount}<span className="sr-only"> more</span>
                                </span>
                              )}
                            </div>
                          )}

                          {cell.via && cell.via.length > 0 && (
                            <div className="font-mono text-[10.5px] opacity-85 truncate">
                              via {cell.via.map((v) => privacy.redactText(v)).join(', ')}
                            </div>
                          )}
                          {cell.conditional && <span className="sr-only">, conditional</span>}
                          {isoText && <span className="sr-only">{isoText}</span>}
                        </button>
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
