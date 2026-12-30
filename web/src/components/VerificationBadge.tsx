import React from 'react';
import { AlertTriangle, FileCode2, HelpCircle, ShieldCheck } from 'lucide-react';
import type { TailmeshVerification } from '../types';

export interface VerificationMeta {
  label: string;
  compactLabel: string;
  className: string;
  title: string;
  Icon: React.ComponentType<{ className?: string; 'aria-hidden'?: boolean }>;
  caveat?: string;
}

export const VERIFICATION_META: Record<TailmeshVerification, VerificationMeta> = {
  'acl-preview': {
    label: 'Verified via /acl/preview',
    compactLabel: '/acl/preview',
    className: 'pill-ok',
    title: 'Confirmed by Tailscale control-plane /acl/preview evaluation.',
    Icon: ShieldCheck,
  },
  'packet-filter': {
    label: 'Verified via local PacketFilter',
    compactLabel: 'PacketFilter',
    className: 'pill-ok',
    title: 'Reconciled against the destination node compiled PacketFilter.',
    Icon: ShieldCheck,
  },
  'hujson-estimate': {
    label: 'Local HuJSON estimate',
    compactLabel: 'HuJSON est.',
    className: 'badge-sky',
    title: 'Estimated locally from HuJSON rules. Grants, via routes, and device posture edge cases may differ from runtime enforcement.',
    Icon: FileCode2,
    caveat: 'Local HuJSON evaluation does not guarantee runtime Grants, via-router forwarding, or device posture checks.',
  },
  drift: {
    label: 'Drift detected',
    compactLabel: 'Drift',
    className: 'pill-warn',
    title: 'Local HuJSON evaluation disagrees with the enforced PacketFilter or /acl/preview result.',
    Icon: AlertTriangle,
  },
  unverified: {
    label: 'Unverified',
    compactLabel: 'Unverified',
    className: 'surface-chip ink-3',
    title: 'No policy verification source confirmed this path.',
    Icon: HelpCircle,
  },
};

interface VerificationBadgeProps {
  verification: TailmeshVerification;
  compact?: boolean;
  detail?: string;
  className?: string;
}

export const VerificationBadge: React.FC<VerificationBadgeProps> = ({
  verification,
  compact = false,
  detail,
  className = '',
}) => {
  const meta = VERIFICATION_META[verification] ?? VERIFICATION_META.unverified;
  const Icon = meta.Icon;

  return (
    <span
      title={detail || meta.title}
      className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border font-mono font-medium ${
        compact ? 'px-1.5 py-0.5 text-[10.5px] leading-none' : 'px-2.5 py-1 sm:py-0.5 text-xs sm:text-[11px]'
      } ${meta.className} ${className}`}
    >
      <Icon className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} aria-hidden={true} />
      <span>{compact ? meta.compactLabel : meta.label}</span>
    </span>
  );
};
