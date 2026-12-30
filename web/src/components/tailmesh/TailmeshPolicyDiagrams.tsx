import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { FileCode2, LayoutGrid, List, Shield } from 'lucide-react';
import { formatTailmeshPort, type TailmeshSnapshot } from '../../types';
import { usePrivacy } from '../../utils/privacy';
import { DetailSideCard } from '../DetailSideCard';
import { buildPolicyBlueprint } from './policy/buildGraph';
import { PolicyCanvas } from './policy/PolicyCanvas';
import { PrimitivesPanel } from './policy/PrimitivesPanel';
import { RulesPanel } from './policy/RulesPanel';
import type { PolicyLayerFilter, SelectedPolicyInspection } from './policy/types';

interface TailmeshPolicyDiagramsProps {
  snapshot: TailmeshSnapshot;
}

export const TailmeshPolicyDiagrams: React.FC<TailmeshPolicyDiagramsProps> = ({ snapshot }) => {
  const privacy = usePrivacy();
  const [layerFilter, setLayerFilter] = useState<PolicyLayerFilter>('all');
  const [ruleSearch, setRuleSearch] = useState('');
  const [viewStyle, setViewStyle] = useState<'auto' | 'graph' | 'pipeline'>('auto');
  const [isMobileViewport, setIsMobileViewport] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth < 640 : false,
  );
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [inspection, setInspection] = useState<SelectedPolicyInspection | null>(null);
  const fsHistoryRef = useRef(false);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(max-width: 639px)');
    const sync = () => setIsMobileViewport(mq.matches);
    sync();
    mq.addEventListener('change', sync);
    return () => mq.removeEventListener('change', sync);
  }, []);

  useEffect(() => {
    if (!isFullscreen) {
      if (fsHistoryRef.current) {
        fsHistoryRef.current = false;
        if (typeof window !== 'undefined' && window.history.state?.tailmeshFullscreen === 'policy') {
          window.history.back();
        }
      }
      return;
    }
    if (typeof window !== 'undefined' && !fsHistoryRef.current) {
      fsHistoryRef.current = true;
      window.history.pushState(
        { ...(window.history.state || {}), tailmeshFullscreen: 'policy' },
        '',
      );
    }
    const onPop = () => {
      fsHistoryRef.current = false;
      setIsFullscreen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsFullscreen(false);
    };
    window.addEventListener('popstate', onPop);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('popstate', onPop);
      window.removeEventListener('keydown', onKey);
    };
  }, [isFullscreen]);

  const onInspect = useCallback((id: string, next: SelectedPolicyInspection) => {
    setSelectedId(id);
    setInspection(next);
  }, []);

  const policy = snapshot.policySummary;
  const groups = useMemo(() => policy.groups || {}, [policy.groups]);
  const hosts = useMemo(() => policy.hosts || {}, [policy.hosts]);
  const sshRules = useMemo(() => policy.sshRules || [], [policy.sshRules]);
  const postures = useMemo(() => policy.postures || {}, [policy.postures]);
  const policyTests = useMemo(() => policy.policyTests || [], [policy.policyTests]);

  const isPipelineView = viewStyle === 'pipeline' || (viewStyle === 'auto' && isMobileViewport && !isFullscreen);
  const isoPass = snapshot.isolationChecks.filter((c) => c.status === 'pass').length;

  const { rfNodes, rfEdges, pipelineItems, extent } = useMemo(
    () =>
      buildPolicyBlueprint({
        snapshot,
        layerFilter,
        selectedId,
        redactHostName: privacy.redactHostName,
        redactText: privacy.redactText,
        onInspect,
      }),
    [snapshot, layerFilter, selectedId, privacy.redactHostName, privacy.redactText, onInspect],
  );

  const filteredPipelineItems = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    if (!q) return pipelineItems;
    return pipelineItems.filter(
      (item) =>
        item.badge.toLowerCase().includes(q) ||
        item.src.some((s) => s.toLowerCase().includes(q)) ||
        item.dst.some((d) => d.toLowerCase().includes(q)) ||
        item.meta.toLowerCase().includes(q) ||
        (item.submeta && item.submeta.toLowerCase().includes(q)),
    );
  }, [pipelineItems, ruleSearch]);

  const fitKey = `${layerFilter}-${rfNodes.length}-${rfEdges.length}-${isFullscreen ? 'fs' : 'in'}`;
  const staticDiagram = isMobileViewport && !isFullscreen;

  const canvasSection = (
    <PolicyCanvas
      rfNodes={rfNodes}
      rfEdges={rfEdges}
      extent={extent}
      fitKey={fitKey}
      isFullscreen={isFullscreen}
      staticDiagram={staticDiagram}
      onEnterFullscreen={() => setIsFullscreen(true)}
      onExitFullscreen={() => setIsFullscreen(false)}
    />
  );

  return (
    <div className="space-y-4">
      <section className="liquid-glass rounded-3xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3 sm:gap-2.5 min-w-0">
            <div className="surface-chip flex h-10 w-10 sm:h-9 sm:w-9 shrink-0 items-center justify-center rounded-xl">
              <FileCode2 className="w-5 h-5 sm:w-4 sm:h-4 ink-1" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-[15px] sm:text-base font-semibold tracking-tight ink-1">
                  Tailscale Policy & Zero-Trust Blueprint
                </h3>
                <span className="badge-sky shrink-0 whitespace-nowrap rounded-full border px-2.5 sm:px-2 py-0.5 font-mono text-xs sm:text-[10.5px]">
                  {policy.source}
                </span>
                {policy.previewVerified && (
                  <span className="pill-ok shrink-0 whitespace-nowrap rounded-full border px-2.5 sm:px-2 py-0.5 font-mono text-xs sm:text-[10.5px]">
                    /acl/preview{policy.aclPreviewCheckedCount ? ` (${policy.aclPreviewCheckedCount})` : ''}
                  </span>
                )}
                <span
                  className={`shrink-0 whitespace-nowrap rounded-full border px-2.5 sm:px-2 py-0.5 font-mono text-xs sm:text-[10.5px] ${
                    policy.warnings.length === 0 ? 'pill-ok' : 'pill-warn'
                  }`}
                >
                  {policy.warnings.length === 0 ? 'Hygiene Clean' : `${policy.warnings.length} warning${policy.warnings.length === 1 ? '' : 's'}`}
                </span>
              </div>
              <p className="mt-0.5 text-[13px] sm:text-xs ink-2">
                Tag delegation, ACLs, L7 Grants, Tailscale SSH checks, auto-approved routes & isolation probes.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div
              role="group"
              aria-label="Filter policy layers"
              className="surface-chip flex flex-wrap items-center gap-1 sm:gap-0.5 rounded-2xl p-1 max-w-full"
            >
              {(
                [
                  { id: 'all', label: 'All Layers' },
                  { id: 'acl', label: `ACLs (${policy.aclsCount})` },
                  { id: 'grant', label: `Grants (${policy.grantsCount})` },
                  { id: 'ssh', label: `SSH (${policy.sshCount ?? sshRules.length})` },
                  { id: 'blocked', label: `Blocks (${snapshot.isolationChecks.filter((c) => c.expect === 'blocked').length})` },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setLayerFilter(item.id)}
                  className={`pressable rounded-xl px-3 sm:px-2.5 py-1.5 sm:py-1 min-h-[40px] sm:min-h-[30px] text-xs sm:text-[11px] font-medium transition-[background-color,color] duration-150 ease-[var(--ease-out)] cursor-pointer shrink-0 whitespace-nowrap ${
                    layerFilter === item.id ? 'liquid-pill ink-1' : 'ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="surface-chip flex items-center gap-0.5 rounded-xl p-1 sm:p-0.5 shrink-0">
              <button
                type="button"
                onClick={() => setViewStyle('graph')}
                className={`pressable inline-flex min-h-[40px] sm:min-h-[30px] items-center gap-1.5 sm:gap-1 rounded-lg px-3 sm:px-2.5 py-1 text-xs sm:text-[11px] font-medium cursor-pointer transition-[background-color,color] duration-150 ease-[var(--ease-out)] ${
                  !isPipelineView ? 'liquid-pill ink-1' : 'ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                }`}
              >
                <LayoutGrid className="w-4 h-4 sm:w-3 sm:h-3" />
                <span>Diagram</span>
              </button>
              <button
                type="button"
                onClick={() => setViewStyle('pipeline')}
                className={`pressable inline-flex min-h-[40px] sm:min-h-[30px] items-center gap-1.5 sm:gap-1 rounded-lg px-3 sm:px-2.5 py-1 text-xs sm:text-[11px] font-medium cursor-pointer transition-[background-color,color] duration-150 ease-[var(--ease-out)] ${
                  isPipelineView ? 'liquid-pill ink-1' : 'ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
                }`}
              >
                <List className="w-4 h-4 sm:w-3 sm:h-3" />
                <span>Flows</span>
              </button>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-3 sm:grid-cols-6 gap-2">
          {[
            { label: 'Groups', value: policy.groupsCount, sub: 'RBAC' },
            { label: 'Tags', value: policy.tagOwnersCount, sub: 'Owned' },
            { label: 'ACLs/Grants', value: policy.aclsCount + policy.grantsCount, sub: `${policy.grantsCount} L7` },
            { label: 'SSH Rules', value: policy.sshCount ?? sshRules.length, sub: `${sshRules.filter((r) => r.action === 'check').length} check` },
            { label: 'Tests', value: policy.testsCount ?? policyTests.length, sub: 'HuJSON' },
            { label: 'Isolation', value: `${isoPass}/${snapshot.isolationChecks.length}`, sub: 'Probes' },
          ].map((stat) => (
            <div key={stat.label} className="surface-chip rounded-2xl px-3 sm:px-2.5 py-2.5 sm:py-2">
              <div className="text-xs sm:text-[11px] font-medium ink-3 truncate">{stat.label}</div>
              <div className="mt-0.5 text-base font-semibold font-mono ink-1 tabular-nums">{stat.value}</div>
              <div className="text-xs sm:text-[11px] ink-3 truncate">{stat.sub}</div>
            </div>
          ))}
        </div>

        {!policy.loaded && snapshot.isolationChecks.length === 0 ? (
          <div className="surface-chip rounded-2xl p-8 text-center text-[13px] sm:text-xs ink-3 space-y-2">
            <Shield className="mx-auto w-7 h-7 ink-3" />
            <p className="text-sm font-semibold ink-1">No HuJSON Policy Loaded</p>
            <p>
              Provide a local policy file or Tailscale API credentials to visualize ACLs, Grants & SSH rules.
            </p>
          </div>
        ) : isPipelineView ? (
          <div className="space-y-2.5">
            {filteredPipelineItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onInspect(item.id, item.inspection)}
                className="liquid-glass-subtle card-interactive w-full rounded-2xl p-4 text-left cursor-pointer space-y-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span
                    className={`rounded-full border px-2.5 py-0.5 font-mono text-xs sm:text-[11px] font-semibold ${
                      item.kind === 'isolation-blocked'
                        ? 'pill-err'
                        : item.kind === 'grant'
                          ? 'badge-amber'
                          : item.kind.startsWith('ssh')
                            ? 'pill-ok'
                            : 'badge-sky'
                    }`}
                  >
                    {item.badge}
                  </span>
                  <span className="font-mono text-xs sm:text-[11px] ink-2 truncate">{privacy.redactText(item.meta)}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[13px] sm:text-xs ink-1">
                  {item.src.map((s) => (
                    <span key={s} className="surface-chip rounded-lg px-2.5 py-1 sm:px-2 sm:py-0.5">
                      {privacy.redactText(s)}
                    </span>
                  ))}
                  <span className="ink-3">→</span>
                  {item.dst.map((d) => (
                    <span key={d} className="surface-chip rounded-lg px-2.5 py-1 sm:px-2 sm:py-0.5">
                      {privacy.redactText(d)}
                    </span>
                  ))}
                </div>
                {item.submeta && (
                  <p className="text-xs sm:text-[11px] ink-3 truncate">{privacy.redactText(item.submeta)}</p>
                )}
              </button>
            ))}
          </div>
        ) : isFullscreen && typeof document !== 'undefined' ? (
          createPortal(canvasSection, document.body)
        ) : (
          canvasSection
        )}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <PrimitivesPanel snapshot={snapshot} groups={groups} hosts={hosts} postures={postures} />
        <RulesPanel
          snapshot={snapshot}
          items={filteredPipelineItems}
          ruleSearch={ruleSearch}
          onRuleSearchChange={setRuleSearch}
          onSelect={onInspect}
        />
      </div>

      <DetailSideCard
        open={Boolean(inspection)}
        title={inspection ? privacy.redactText(inspection.title) : ''}
        subtitle={inspection ? privacy.redactText(inspection.subtitle) : undefined}
        onClose={() => {
          setSelectedId(null);
          setInspection(null);
        }}
      >
        {inspection && (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              <span className="badge-sky shrink-0 whitespace-nowrap rounded-full border px-2.5 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
                {inspection.kind}
              </span>
              {inspection.ports?.map((p) => (
                <span key={p} className="surface-chip rounded-full px-2.5 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px] ink-1">
                  {formatTailmeshPort(p)}
                </span>
              ))}
            </div>

            {inspection.details.length > 0 && (
              <div className="space-y-1.5">
                {inspection.details.map((d, i) => (
                  <div key={i} className="surface-chip rounded-xl px-3 py-2.5 sm:py-2 font-mono text-[13px] sm:text-xs ink-1 break-words">
                    {privacy.redactText(d)}
                  </div>
                ))}
              </div>
            )}

            {inspection.matchedPeers && inspection.matchedPeers.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
                  Matched Tailnet Nodes
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {inspection.matchedPeers.map((mp) => (
                    <span key={mp} className="badge-lavender rounded-lg border px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
                      {privacy.redactText(mp)}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </DetailSideCard>
    </div>
  );
};
