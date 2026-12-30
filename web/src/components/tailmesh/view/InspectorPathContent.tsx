import React from 'react';
import { ShieldOff } from 'lucide-react';
import {
  formatTailmeshPort,
  type TailmeshEdge,
  type TailmeshReachabilityCell,
  type TailmeshVerification,
} from '../../../types';
import { usePrivacy } from '../../../utils/privacy';
import { VERIFICATION_META, VerificationBadge } from '../../VerificationBadge';

export const InspectorCellContent: React.FC<{
  cell: TailmeshReachabilityCell;
  verification: TailmeshVerification;
}> = ({ cell, verification }) => {
  const privacy = usePrivacy();

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-1.5">
        <span className="surface-chip rounded-full px-2.5 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px] uppercase ink-1">
          Access: {cell.access}
          {cell.conditional ? ' (conditional)' : ''}
        </span>
        <VerificationBadge verification={verification} detail={cell.verificationDetail || cell.drift} />
        {cell.ports.map((p) => (
          <span key={p} className="badge-sky shrink-0 whitespace-nowrap rounded-full border px-2.5 py-1 sm:py-0.5 font-mono text-xs sm:text-[11px]">
            {formatTailmeshPort(p)}
          </span>
        ))}
      </div>

      {cell.via && cell.via.length > 0 && (
        <div className="surface-chip rounded-xl px-3 py-2 text-xs font-mono ink-2">
          via routers: {cell.via.map((v) => privacy.redactText(v)).join(', ')}
        </div>
      )}

      {VERIFICATION_META[verification].caveat && (
        <div className="badge-sky rounded-xl border p-3 text-xs leading-relaxed">
          {VERIFICATION_META[verification].caveat}
        </div>
      )}

      {(cell.drift || (verification === 'drift' && cell.verificationDetail)) && (
        <div className="pill-warn rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs space-y-1.5">
          <div className="font-semibold">Drift Diff — Local Estimate vs Enforced Policy</div>
          <pre className="font-mono text-xs sm:text-[11px] whitespace-pre-wrap break-words m-0">
            {privacy.redactText(cell.drift || cell.verificationDetail || '')}
          </pre>
        </div>
      )}

      {verification !== 'drift' && cell.verificationDetail && (
        <div className="surface-chip rounded-xl px-3 py-2 text-xs font-mono ink-2 break-words">
          {privacy.redactText(cell.verificationDetail)}
        </div>
      )}

      {cell.matchingRules.length > 0 ? (
        <section className="space-y-2">
          <div className="text-xs sm:text-[11px] font-semibold uppercase tracking-wider ink-3">
            Matching ACL / Grant Rules
          </div>
          {cell.matchingRules.map((r) => (
            <div key={r.index} className="surface-chip rounded-xl p-3.5 sm:p-3 font-mono text-[13px] sm:text-xs ink-1 space-y-1">
              <div className="text-xs sm:text-[11px] uppercase ink-3">{r.ruleType} · accept</div>
              <div className="break-words">
                {privacy.redactText(r.src.join(', '))} → {privacy.redactText(r.dst.join(', '))}
              </div>
              {r.srcPosture && r.srcPosture.length > 0 && (
                <div className="text-xs sm:text-[11px] ink-3">srcPosture: {r.srcPosture.join(', ')}</div>
              )}
            </div>
          ))}
          {cell.conditions && cell.conditions.length > 0 && (
            <div className="pill-warn rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs space-y-1">
              <div className="font-semibold">
                {cell.conditional
                  ? 'Access depends on conditions the policy file cannot confirm'
                  : 'Some matching rules depend on runtime conditions'}
              </div>
              <ul className="list-disc pl-4 space-y-0.5">
                {cell.conditions.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
            </div>
          )}
        </section>
      ) : (
        <div className="surface-chip rounded-xl p-3.5 sm:p-3 text-[13px] sm:text-xs ink-3">
          {cell.access === 'denied'
            ? 'No ACL or grant rule permits traffic along this path (default deny).'
            : 'No ACL policy loaded; supply a policy file or Tailscale API access to evaluate exact rule paths.'}
        </div>
      )}

      {cell.isolationChecks.length > 0 && (
        <section className="space-y-2">
          <div className="text-xs sm:text-[11px] font-semibold uppercase tracking-wider ink-3">
            Latest Isolation Probe Results
          </div>
          {cell.isolationChecks.map((iso) => (
            <div
              key={iso.id}
              className={`rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs space-y-1 ${
                iso.status === 'pass' ? 'pill-ok' : iso.status === 'fail' ? 'pill-err' : 'surface-chip ink-2'
              }`}
            >
              <div className="font-semibold flex items-center justify-between gap-2">
                <span>{privacy.redactText(iso.name)}</span>
                <span className="font-mono text-xs sm:text-[11px] uppercase">{iso.status}</span>
              </div>
              {iso.detail && <div className="font-mono text-xs sm:text-[11px]">{privacy.redactText(iso.detail)}</div>}
            </div>
          ))}
        </section>
      )}
    </div>
  );
};

export const InspectorEdgeContent: React.FC<{
  edge: TailmeshEdge;
  verification?: TailmeshVerification;
}> = ({ edge, verification }) => {
  const privacy = usePrivacy();

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-1.5 font-mono text-xs">
        <span className="surface-chip rounded-full px-2.5 py-1 sm:py-0.5 ink-1">{edge.kind}</span>
        {edge.ruleType && (
          <span className="badge-sky shrink-0 whitespace-nowrap rounded-full border px-2.5 py-1 sm:py-0.5">
            {edge.ruleType}
          </span>
        )}
        {verification && <VerificationBadge verification={verification} detail={edge.drift} />}
        {edge.isolationStatus && (
          <span
            className={`rounded-full border px-2.5 py-1 sm:py-0.5 ${
              edge.isolationStatus === 'pass' ? 'pill-ok' : 'pill-err'
            }`}
          >
            probe: {edge.isolationStatus}
          </span>
        )}
      </div>
      {edge.via && edge.via.length > 0 && (
        <div className="surface-chip rounded-xl px-3 py-2 text-xs font-mono ink-2">
          via routers: {edge.via.map((v) => privacy.redactText(v)).join(', ')}
        </div>
      )}
      {verification && VERIFICATION_META[verification].caveat && (
        <div className="badge-sky rounded-xl border p-3 text-xs leading-relaxed">
          {VERIFICATION_META[verification].caveat}
        </div>
      )}
      {edge.drift && (
        <div className="pill-warn rounded-xl border p-3 text-xs space-y-1">
          <div className="font-semibold">Drift Diff</div>
          <pre className="font-mono text-[11px] whitespace-pre-wrap break-words m-0">
            {privacy.redactText(edge.drift)}
          </pre>
        </div>
      )}
      {edge.description && <p className="text-[13px] sm:text-xs ink-2 leading-relaxed">{privacy.redactText(edge.description)}</p>}
      {edge.ports.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-xs sm:text-[11px] font-semibold uppercase tracking-wider ink-3">Ports</div>
          <div className="flex flex-wrap gap-1.5">
            {edge.ports.map((p) => (
              <span key={p} className="surface-chip rounded-lg px-2.5 sm:px-2 py-1 sm:py-0.5 font-mono text-xs ink-1">
                {formatTailmeshPort(p)}
              </span>
            ))}
          </div>
        </div>
      )}
      {edge.kind === 'isolation-blocked' && (
        <div className="pill-err flex items-center gap-2 rounded-xl border p-3.5 sm:p-3 text-[13px] sm:text-xs">
          <ShieldOff className="w-4 h-4 shrink-0" />
          <span>Zero-trust boundary verified: traffic on this path is expected to be blocked.</span>
        </div>
      )}
    </div>
  );
};
