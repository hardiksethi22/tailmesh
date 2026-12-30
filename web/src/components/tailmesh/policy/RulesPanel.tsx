import React from 'react';
import { CheckCircle2, GitBranch, Search, ShieldAlert, ShieldOff, Sparkles, X } from 'lucide-react';
import type { TailmeshSnapshot } from '../../../types';
import { usePrivacy } from '../../../utils/privacy';
import type { PolicyPipelineItem, SelectedPolicyInspection } from './types';

interface RulesPanelProps {
  snapshot: TailmeshSnapshot;
  items: PolicyPipelineItem[];
  ruleSearch: string;
  onRuleSearchChange: (val: string) => void;
  onSelect: (id: string, inspection: SelectedPolicyInspection) => void;
}

export const RulesPanel: React.FC<RulesPanelProps> = ({
  snapshot,
  items,
  ruleSearch,
  onRuleSearchChange,
  onSelect,
}) => {
  const privacy = usePrivacy();
  const policy = snapshot.policySummary;
  const policyTests = policy.policyTests || [];

  return (
    <section className="liquid-glass lg:col-span-7 rounded-3xl p-4 sm:p-5 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 sm:gap-2">
        <div className="flex items-center gap-2">
          <GitBranch className="w-5 h-5 sm:w-4 sm:h-4 ink-2" />
          <h3 className="text-sm font-semibold ink-1">
            Policy Rules & Zero-Trust Assertions ({items.length})
          </h3>
        </div>
        <div className="relative w-full sm:w-52">
          <Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 sm:w-3.5 sm:h-3.5 ink-3" />
          <input
            type="text"
            value={ruleSearch}
            onChange={(e) => onRuleSearchChange(e.target.value)}
            placeholder="Filter tags, ports, SSH..."
            aria-label="Filter policy rules"
            className="surface-chip w-full min-h-[44px] sm:min-h-0 rounded-2xl pl-9 sm:pl-8 pr-10 sm:pr-7 py-2 sm:py-1.5 text-base sm:text-xs ink-1 placeholder:text-zinc-500 focus:outline-none"
          />
          {ruleSearch && (
            <button
              type="button"
              onClick={() => onRuleSearchChange('')}
              aria-label="Clear rule filter"
              className="absolute right-0.5 sm:right-2 top-1/2 -translate-y-1/2 flex h-10 w-10 sm:h-auto sm:w-auto items-center justify-center ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1 cursor-pointer"
            >
              <X className="w-4 h-4 sm:w-3 sm:h-3" />
            </button>
          )}
        </div>
      </div>

      <div className="space-y-2 lg:max-h-[420px] lg:overflow-y-auto lg:scroll-pane pr-0.5">
        {items.map((item) => (
          <div
            key={item.id}
            onClick={() => onSelect(item.id, item.inspection)}
            className="liquid-glass-subtle card-interactive rounded-2xl p-3.5 sm:p-3 cursor-pointer space-y-2"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={`rounded-full border px-2.5 sm:px-2 py-0.5 font-mono text-xs sm:text-[11px] font-semibold ${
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
              <span className="font-mono text-xs sm:text-[11px] ink-2">{privacy.redactText(item.meta)}</span>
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
              <div className="flex items-center gap-1.5 text-xs sm:text-[11px] ink-3 font-mono">
                <Sparkles className="w-4 h-4 sm:w-3 sm:h-3 shrink-0" />
                <span className="truncate">{privacy.redactText(item.submeta)}</span>
              </div>
            )}
          </div>
        ))}
      </div>

      {(policyTests.length > 0 || snapshot.isolationChecks.length > 0) && (
        <div className="space-y-2.5 border-t border-[var(--surface-border)] pt-3">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Declarative Policy Tests & Live Verification
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {policyTests.map((t) => (
              <div key={t.index} className="surface-chip rounded-2xl p-3.5 sm:p-3 space-y-2">
                <div className="flex items-center justify-between gap-2 min-w-0">
                  <span
                    className="min-w-0 truncate font-mono text-[13px] sm:text-xs font-semibold ink-1"
                    title={`Test #${t.index + 1} · ${privacy.redactText(t.src)}`}
                  >
                    Test #{t.index + 1} · {privacy.redactText(t.src)}
                  </span>
                  <span className="pill-ok shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-xs sm:text-[10.5px]">
                    HuJSON test
                  </span>
                </div>
                {t.accept && t.accept.length > 0 && (
                  <div className="flex items-start gap-1.5 text-xs sm:text-[10.5px] font-mono">
                    <CheckCircle2 className="mt-0.5 w-4 h-4 sm:mt-1 sm:w-3 sm:h-3 text-emerald-400 shrink-0" />
                    <div className="flex flex-wrap gap-1 min-w-0">
                      {t.accept.map((a) => (
                        <span key={a} className="pill-ok whitespace-nowrap rounded-md border px-2 sm:px-1.5 py-0.5">
                          {privacy.redactText(a)}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {t.deny && t.deny.length > 0 && (
                  <div className="flex items-start gap-1.5 text-xs sm:text-[10.5px] font-mono">
                    <ShieldOff className="mt-0.5 w-4 h-4 sm:mt-1 sm:w-3 sm:h-3 text-rose-400 shrink-0" />
                    <div className="flex flex-wrap gap-1 min-w-0">
                      {t.deny.map((d) => (
                        <span key={d} className="pill-err whitespace-nowrap rounded-md border px-2 sm:px-1.5 py-0.5">
                          {privacy.redactText(d)}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}

            {snapshot.isolationChecks.map((iso) => (
              <div
                key={iso.id}
                className={`rounded-2xl border p-3.5 sm:p-3 space-y-1.5 sm:space-y-1 ${
                  iso.status === 'pass' ? 'pill-ok' : iso.status === 'fail' ? 'pill-err' : 'surface-chip ink-2'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] sm:text-xs font-semibold truncate">{privacy.redactText(iso.name)}</span>
                  <span className="font-mono text-xs sm:text-[10.5px] uppercase shrink-0">{iso.status}</span>
                </div>
                {iso.detail && (
                  <p className="font-mono text-xs sm:text-[10.5px] line-clamp-2">
                    {privacy.redactText(iso.detail)}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {policy.warnings.length > 0 && (
        <div className="space-y-1.5 border-t border-[var(--surface-border)] pt-3">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Static Policy Hygiene Findings
          </div>
          {policy.warnings.map((w) => (
            <div
              key={w.id}
              className={`rounded-2xl border p-3.5 sm:p-3 text-[13px] sm:text-xs space-y-1 sm:space-y-0.5 ${
                w.severity === 'warn' ? 'pill-warn' : 'surface-chip ink-2'
              }`}
            >
              <div className="flex items-center gap-1.5 font-semibold">
                <ShieldAlert className="w-4 h-4 sm:w-3.5 sm:h-3.5 shrink-0" />
                <span>{privacy.redactText(w.title)}</span>
              </div>
              <p className="text-xs sm:text-[11px]">{privacy.redactText(w.detail)}</p>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
