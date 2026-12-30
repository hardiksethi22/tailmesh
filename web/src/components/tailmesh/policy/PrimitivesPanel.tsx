import React from 'react';
import { Globe, Layers, Route, Tag } from 'lucide-react';
import type { TailmeshSnapshot } from '../../../types';
import { usePrivacy } from '../../../utils/privacy';
import { resolveMatchingPeers } from './types';

interface PrimitivesPanelProps {
  snapshot: TailmeshSnapshot;
  groups: Record<string, string[]>;
  hosts: Record<string, string>;
  postures: Record<string, string[]>;
}

export const PrimitivesPanel: React.FC<PrimitivesPanelProps> = ({
  snapshot,
  groups,
  hosts,
  postures,
}) => {
  const privacy = usePrivacy();
  const policy = snapshot.policySummary;
  const nodeAttrs = policy.nodeAttrs || [];
  const autoApprovers = policy.autoApprovers;
  const tagEntries = Object.entries(policy.tagOwners || {});
  const groupEntries = Object.entries(groups);
  const hostEntries = Object.entries(hosts);
  const postureEntries = Object.entries(postures);

  return (
    <section className="liquid-glass lg:col-span-5 rounded-3xl p-4 sm:p-5 space-y-4">
      <div className="flex items-center gap-2">
        <Layers className="w-5 h-5 sm:w-4 sm:h-4 ink-2" />
        <h3 className="text-sm font-semibold ink-1">Identities, Tags & Topology Primitives</h3>
      </div>

      {tagEntries.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Tag Ownership Hierarchy
          </div>
          <div className="space-y-1.5">
            {tagEntries.map(([tag, owners]) => {
              const matched = resolveMatchingPeers(tag, snapshot.peers, groups, hosts);
              return (
                <div key={tag} className="surface-chip rounded-2xl p-3 sm:p-2.5 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="badge-sky inline-flex items-center gap-1.5 rounded-lg border px-2 py-0.5 font-mono text-xs sm:text-[11px] font-semibold">
                      <Tag className="w-4 h-4 sm:w-3 sm:h-3" />
                      {privacy.redactText(tag)}
                    </span>
                    <span className="font-mono text-xs sm:text-[10.5px] ink-3">
                      {matched.length} attached peer{matched.length === 1 ? '' : 's'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1 text-xs sm:text-[11px] font-mono ink-2">
                    <span className="ink-3">owned by</span>
                    {owners.map((o) => (
                      <span key={o} className="badge-lavender rounded-md border px-2 sm:px-1.5 py-0.5">
                        {privacy.redactText(o)}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {groupEntries.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Groups & RBAC Members
          </div>
          <div className="space-y-1.5">
            {groupEntries.map(([groupName, members]) => (
              <div key={groupName} className="surface-chip rounded-2xl p-3 sm:p-2.5 space-y-1.5 sm:space-y-1">
                <div className="font-mono text-[13px] sm:text-xs font-semibold ink-1">{privacy.redactText(groupName)}</div>
                <div className="flex flex-wrap gap-1.5 sm:gap-1">
                  {members.map((m) => (
                    <span key={m} className="surface-chip rounded-md px-2 py-0.5 font-mono text-xs sm:text-[10.5px] ink-2">
                      {privacy.redactText(m)}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {(hostEntries.length > 0 || autoApprovers?.routes || (autoApprovers?.exitNode?.length ?? 0) > 0) && (
        <div className="space-y-2">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Host Aliases & AutoApprovers
          </div>
          <div className="space-y-1.5">
            {hostEntries.map(([alias, target]) => (
              <div key={alias} className="surface-chip flex items-center justify-between gap-2 rounded-xl px-3 py-2 sm:py-1.5 font-mono text-xs sm:text-[11px]">
                <span className="font-semibold ink-1">{privacy.redactText(alias)}</span>
                <span className="ink-2">{privacy.redactText(target)}</span>
              </div>
            ))}
            {autoApprovers?.routes &&
              Object.entries(autoApprovers.routes).map(([cidr, approvers]) => (
                <div key={cidr} className="badge-peach flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-2 sm:py-1.5 font-mono text-xs sm:text-[11px]">
                  <span className="inline-flex items-center gap-1.5 font-semibold">
                    <Route className="w-4 h-4 sm:w-3 sm:h-3" /> Route {privacy.redactText(cidr)}
                  </span>
                  <span>by {approvers.join(', ')}</span>
                </div>
              ))}
            {autoApprovers?.exitNode && autoApprovers.exitNode.length > 0 && (
              <div className="pill-ok flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-2 sm:py-1.5 font-mono text-xs sm:text-[11px]">
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <Globe className="w-4 h-4 sm:w-3 sm:h-3" /> Exit Nodes Auto-Approved
                </span>
                <span>{autoApprovers.exitNode.join(', ')}</span>
              </div>
            )}
          </div>
        </div>
      )}

      {(postureEntries.length > 0 || nodeAttrs.length > 0) && (
        <div className="space-y-2">
          <div className="text-xs sm:text-[10.5px] font-semibold uppercase tracking-wider ink-3">
            Postures & Node Attributes
          </div>
          <div className="space-y-1.5">
            {postureEntries.map(([name, checks]) => (
              <div key={name} className="surface-chip rounded-xl p-3 sm:p-2.5 space-y-1">
                <div className="font-mono text-xs sm:text-[11px] font-semibold ink-1">{name}</div>
                <div className="font-mono text-xs sm:text-[10.5px] ink-3">{checks.join(' && ')}</div>
              </div>
            ))}
            {nodeAttrs.map((na, i) => (
              <div key={i} className="surface-chip flex flex-wrap items-center justify-between gap-2 rounded-xl px-3 py-2 sm:py-1.5 font-mono text-xs sm:text-[11px]">
                <span className="ink-1">{na.target.join(', ')}</span>
                <span className="badge-amber rounded-md border px-2 py-0.5">{na.attr.join(', ')}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
