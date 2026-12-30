import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { BRAND } from '../brand';
import type { TailmeshExposure, TailmeshSnapshot } from '../types';
import { toSafeHref } from './url';

export const PRIVACY_STORAGE_KEY = `${BRAND.storagePrefix}_privacy_mode`;

function stableHash(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function classifySyntheticIp(ip: string): string {
  if (ip === '127.0.0.1' || ip === '0.0.0.0' || ip === '::1') return ip;
  const h = stableHash(ip);
  const lastOctet = 50 + (h % 180);
  if (ip.includes(':')) {
    return `2001:db8::${(h & 0xffff).toString(16)}`;
  }
  const parts = ip.split('.').map(Number);
  if (parts.length === 4 && parts.every((n) => Number.isFinite(n))) {
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) {
      return `100.64.0.${lastOctet}`;
    }
    if (parts[0] === 192 && parts[1] === 168) {
      return `192.0.2.${lastOctet}`;
    }
    if (parts[0] === 10 || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31)) {
      return `192.0.2.${lastOctet}`;
    }
  }
  return `198.51.100.${lastOctet}`;
}

export interface PrivacyLinkProps {
  href: string;
  target?: string;
  rel?: string;
  onClick?: (e: React.MouseEvent<HTMLAnchorElement>) => void;
}

export interface PrivacyContextValue {
  enabled: boolean;
  setEnabled: (v: boolean) => void;
  toggle: () => void;
  updateSnapshot: (snapshot: TailmeshSnapshot | null) => void;
  redactHostName: (peerId?: string, rawName?: string) => string;
  redactIp: (rawIp?: string) => string;
  redactUser: (rawUser?: string) => string;
  redactRelay: (rawRelay?: string) => string;
  redactExposureHost: (rawHost?: string, kind?: TailmeshExposure['kind']) => string;
  redactExposurePath: (rawPath?: string) => string;
  redactExposureTarget: (rawTarget?: string) => string;
  redactText: (rawText: string) => string;
  safeHref: (rawUrl?: string) => string;
  linkProps: (rawUrl?: string, onExtraClick?: (e: React.MouseEvent<HTMLAnchorElement>) => void) => PrivacyLinkProps;
}

const DEFAULT_VALUE: PrivacyContextValue = {
  enabled: false,
  setEnabled: () => {},
  toggle: () => {},
  updateSnapshot: () => {},
  redactHostName: (_id, name) => name || '',
  redactIp: (ip) => ip || '',
  redactUser: (u) => u || '',
  redactRelay: (r) => r || '',
  redactExposureHost: (h) => h || '',
  redactExposurePath: (p) => p || '',
  redactExposureTarget: (t) => t || '',
  redactText: (t) => t,
  safeHref: (u) => toSafeHref(u) ?? '#',
  linkProps: (u, onExtraClick) => {
    const href = toSafeHref(u);
    if (!href) {
      return {
        href: '#',
        onClick: (e) => {
          e.preventDefault();
          onExtraClick?.(e);
        },
      };
    }
    return { href, target: '_blank', rel: 'noopener noreferrer', onClick: onExtraClick };
  },
};

const PrivacyContext = createContext<PrivacyContextValue>(DEFAULT_VALUE);

export function usePrivacy(): PrivacyContextValue {
  return useContext(PrivacyContext);
}

const IPV4_OR_CIDR_RE =
  /\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(\/(?:3[0-2]|[12]?\d))?\b/g;
const IPV6_COMPRESSED_RE =
  /(^|[^0-9a-fA-F:])((?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{1,4}){0,5}|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4})(?=\/\d+|[^0-9a-fA-F:]|$)/g;
const IPV6_FULL_RE = /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b/g;
const TS_DOMAIN_RE = /\b([a-zA-Z0-9-]+)\.[a-zA-Z0-9-]+\.ts\.net\b/gi;
const TS_ZONE_RE = /\b[a-zA-Z0-9-]+\.ts\.net\b/gi;
const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b/g;
const DERP_RE = /\bDERP(:|\s*·\s*|\s+)([a-z0-9_-]{2,8})\b/gi;
const DERP_PAREN_RE = /\bDERP\(([a-z0-9_-]{2,8})\)/gi;
const LOCAL_URL_TARGET_RE = /\b(https?|tls-tcp|tcp\+insecure|tcp):\/\/([^/\s:]+)(:\d+)?(\/[^\s]*)?/gi;
const UNIX_SOCK_RE = /\bunix:(\/[^\s]+)/gi;

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (target.isContentEditable) return true;
  return Boolean(target.closest('[contenteditable="true"], [role="textbox"]'));
}

export const PrivacyProvider: React.FC<{
  snapshot?: TailmeshSnapshot | null;
  children: React.ReactNode;
}> = ({ snapshot: propSnapshot, children }) => {
  const [enabled, setEnabled] = useState<boolean>(() => {
    try {
      return localStorage.getItem(PRIVACY_STORAGE_KEY) === 'true';
    } catch {
      return false;
    }
  });
  const [internalSnapshot, setInternalSnapshot] = useState<TailmeshSnapshot | null>(null);
  const effectiveSnapshot = propSnapshot ?? internalSnapshot;

  useEffect(() => {
    try {
      localStorage.setItem(PRIVACY_STORAGE_KEY, String(enabled));
    } catch {
      // ignore storage errors
    }
  }, [enabled]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'p') return;
      const isChord = (e.metaKey || e.ctrlKey) && e.shiftKey && !e.altKey;
      const isBare = !e.metaKey && !e.ctrlKey && !e.altKey && !isEditableElement(e.target);
      if (!isChord && !isBare) return;
      e.preventDefault();
      setEnabled((cur) => !cur);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const toggle = useCallback(() => setEnabled((v) => !v), []);
  const updateSnapshot = useCallback((next: TailmeshSnapshot | null) => {
    setInternalSnapshot(next);
  }, []);

  const value = useMemo<PrivacyContextValue>(() => {
    if (!enabled) {
      return {
        ...DEFAULT_VALUE,
        enabled: false,
        setEnabled,
        toggle,
        updateSnapshot,
      };
    }
    const redactor = buildPrivacyRedactor(effectiveSnapshot);
    return {
      ...redactor,
      setEnabled,
      toggle,
      updateSnapshot,
    };
  }, [enabled, effectiveSnapshot, toggle, updateSnapshot]);

  return <PrivacyContext.Provider value={value}>{children}</PrivacyContext.Provider>;
};

export function buildPrivacyRedactor(snapshot: TailmeshSnapshot | null): PrivacyContextValue {
  const peerAliasById = new Map<string, string>();
  const tokenReplacements = new Map<string, string>();
  const ipReplacements = new Map<string, string>();
  const emailReplacements = new Map<string, string>();
  const exposureHostReplacements = new Map<string, string>();
  const exposurePathReplacements = new Map<string, string>();
  const exposureTargetReplacements = new Map<string, string>();

  let nodeSeq = 0;
  const nextNodeAlias = () => {
    nodeSeq += 1;
    return `node-${String(nodeSeq).padStart(2, '0')}`;
  };

  let emailSeq = 0;
  const allocEmail = (raw: string): string => {
    const key = raw.toLowerCase();
    const existing = emailReplacements.get(key);
    if (existing) return existing;
    emailSeq += 1;
    const alias = `user-${emailSeq}@example.test`;
    emailReplacements.set(key, alias);
    return alias;
  };

  const peers = [...(snapshot?.peers || [])].sort((a, b) => a.id.localeCompare(b.id));
  peers.forEach((peer, idx) => {
    const alias = nextNodeAlias();
    peerAliasById.set(peer.id, alias);
    if (peer.nodeId) peerAliasById.set(peer.nodeId, alias);

    const synthTsIp = `100.64.0.${10 + (idx % 200)}`;
    if (peer.tailscaleIp) {
      ipReplacements.set(peer.tailscaleIp, synthTsIp);
    }
    for (const extraIp of peer.tailscaleIps || []) {
      if (!ipReplacements.has(extraIp)) {
        ipReplacements.set(extraIp, classifySyntheticIp(extraIp));
      }
    }
    if (peer.hostName && !tokenReplacements.has(peer.hostName)) {
      tokenReplacements.set(peer.hostName, alias);
    }
    if (peer.dnsName) {
      const cleanDns = peer.dnsName.replace(/\.$/, '');
      if (cleanDns && !tokenReplacements.has(cleanDns)) {
        tokenReplacements.set(cleanDns, `${alias}.example.ts.net`);
      }
    }
    if (peer.userLogin) {
      const aliasEmail = allocEmail(peer.userLogin);
      tokenReplacements.set(peer.userLogin, aliasEmail);
    }
  });

  if (snapshot?.tailnetName) {
    tokenReplacements.set(snapshot.tailnetName, 'example.ts.net');
  }

  // Register policy emails / groups / hosts deterministically.
  for (const members of Object.values(snapshot?.policySummary.groups || {})) {
    for (const member of members) {
      if (EMAIL_RE.test(member)) {
        EMAIL_RE.lastIndex = 0;
        const aliasEmail = allocEmail(member);
        tokenReplacements.set(member, aliasEmail);
      }
    }
  }
  for (const owners of Object.values(snapshot?.policySummary.tagOwners || {})) {
    for (const owner of owners) {
      if (EMAIL_RE.test(owner)) {
        EMAIL_RE.lastIndex = 0;
        const aliasEmail = allocEmail(owner);
        tokenReplacements.set(owner, aliasEmail);
      }
    }
  }
  for (const rule of snapshot?.policySummary.rules || []) {
    for (const sel of [...rule.src, ...rule.dst]) {
      if (EMAIL_RE.test(sel)) {
        EMAIL_RE.lastIndex = 0;
        const aliasEmail = allocEmail(sel);
        tokenReplacements.set(sel, aliasEmail);
      }
    }
  }

  // Register Funnel/Serve hostnames, paths, and proxy targets deterministically.
  const allExposures: TailmeshExposure[] = [
    ...(snapshot?.exposures || []),
    ...peers.flatMap((p) => p.exposures || []),
  ];
  const sortedExposures = [...allExposures].sort((a, b) => a.id.localeCompare(b.id));
  let funnelSeq = 0;
  let serveSeq = 0;
  let pathSeq = 0;
  let targetSeq = 0;

  const allocExposureHost = (rawHost: string, kind: TailmeshExposure['kind'], peerId?: string): string => {
    const key = rawHost.toLowerCase().replace(/\.$/, '');
    const existing = exposureHostReplacements.get(key);
    if (existing) return existing;
    const peerAlias = peerId ? peerAliasById.get(peerId) : undefined;
    let alias: string;
    if (peerAlias && key.endsWith('.ts.net')) {
      alias = `${peerAlias}.example.ts.net`;
    } else if (kind === 'funnel') {
      funnelSeq += 1;
      alias = `funnel-${String(funnelSeq).padStart(2, '0')}.example.ts.net`;
    } else {
      serveSeq += 1;
      alias = `serve-${String(serveSeq).padStart(2, '0')}.example.ts.net`;
    }
    exposureHostReplacements.set(key, alias);
    tokenReplacements.set(rawHost, alias);
    return alias;
  };

  const allocExposurePath = (rawPath: string): string => {
    const clean = rawPath.trim();
    if (!clean || clean === '/') return clean;
    const existing = exposurePathReplacements.get(clean);
    if (existing) return existing;
    pathSeq += 1;
    const alias = `/app-${String(pathSeq).padStart(2, '0')}`;
    exposurePathReplacements.set(clean, alias);
    tokenReplacements.set(clean, alias);
    return alias;
  };

  const scrubTargetString = (rawTarget: string): string => {
    const clean = rawTarget.trim();
    if (!clean) return '';
    const existing = exposureTargetReplacements.get(clean);
    if (existing) return existing;

    let scrubbed = clean.replace(UNIX_SOCK_RE, () => {
      targetSeq += 1;
      return `unix:/run/svc-${String(targetSeq).padStart(2, '0')}.sock`;
    });
    scrubbed = scrubbed.replace(LOCAL_URL_TARGET_RE, (_full, scheme: string, host: string, port?: string, path?: string) => {
      const lower = host.toLowerCase();
      let safeHost: string;
      if (lower === '127.0.0.1' || lower === 'localhost' || lower === '[::1]') {
        safeHost = '127.0.0.1';
      } else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
        safeHost = classifySyntheticIp(host);
      } else {
        targetSeq += 1;
        safeHost = `backend-${String(targetSeq).padStart(2, '0')}.local`;
      }
      const safePath = path && path !== '/' ? allocExposurePath(path) : path || '';
      return `${scheme}://${safeHost}${port || ''}${safePath}`;
    });

    if (scrubbed === clean) {
      targetSeq += 1;
      scrubbed = `local-${String(targetSeq).padStart(2, '0')}`;
    }
    exposureTargetReplacements.set(clean, scrubbed);
    tokenReplacements.set(clean, scrubbed);
    return scrubbed;
  };

  for (const exp of sortedExposures) {
    if (exp.hostName) allocExposureHost(exp.hostName, exp.kind, exp.peerId);
    if (exp.path) allocExposurePath(exp.path);
    if (exp.target) scrubTargetString(exp.target);
  }

  for (const svc of snapshot?.services || []) {
    if (svc.name && !tokenReplacements.has(svc.name)) {
      serveSeq += 1;
      tokenReplacements.set(svc.name, `svc:app-${String(serveSeq).padStart(2, '0')}`);
    }
  }

  const dynamicPeerAlias = new Map<string, string>();
  const redactHostName = (peerId?: string, rawName?: string): string => {
    if (peerId && peerAliasById.has(peerId)) return peerAliasById.get(peerId)!;
    if (rawName && tokenReplacements.has(rawName)) return tokenReplacements.get(rawName)!;
    if (rawName) {
      const key = rawName.toLowerCase();
      const existing = dynamicPeerAlias.get(key);
      if (existing) return existing;
      const alias = nextNodeAlias();
      dynamicPeerAlias.set(key, alias);
      return alias;
    }
    return 'node-01';
  };

  const redactIp = (rawIp?: string): string => {
    if (!rawIp) return '';
    return ipReplacements.get(rawIp) ?? classifySyntheticIp(rawIp);
  };

  const redactUser = (rawUser?: string): string => {
    if (!rawUser) return 'user-1@example.test';
    return allocEmail(rawUser);
  };

  const redactRelay = (rawRelay?: string): string => {
    if (!rawRelay) return '';
    return 'rel';
  };

  const redactExposureHost = (rawHost?: string, kind: TailmeshExposure['kind'] = 'serve'): string => {
    if (!rawHost) return 'node-01.example.ts.net';
    const key = rawHost.toLowerCase().replace(/\.$/, '');
    return exposureHostReplacements.get(key) ?? allocExposureHost(rawHost, kind);
  };

  const redactExposurePath = (rawPath?: string): string => {
    if (!rawPath) return '';
    return allocExposurePath(rawPath);
  };

  const redactExposureTarget = (rawTarget?: string): string => {
    if (!rawTarget) return '';
    return scrubTargetString(rawTarget);
  };

  const sortedTokens = Array.from(tokenReplacements.entries())
    .filter(([k]) => k.length >= 3)
    .sort((a, b) => b[0].length - a[0].length);
  const tokenRegex =
    sortedTokens.length > 0
      ? new RegExp(sortedTokens.map(([k]) => escapeRegExp(k)).join('|'), 'g')
      : null;

  const redactText = (rawText: string): string => {
    if (!rawText) return rawText;
    let out = rawText;

    // 1. Replace exact registered tokens first (targets, hostnames, emails, peers, tailnet name).
    if (tokenRegex) {
      out = out.replace(tokenRegex, (m) => tokenReplacements.get(m) ?? m);
    }

    // 2. Replace any remaining URL targets, IPs, CIDRs, IPv6, emails, ts.net domains, and DERP codes.
    out = out.replace(UNIX_SOCK_RE, () => 'unix:/run/svc.sock');
    out = out.replace(IPV4_OR_CIDR_RE, (_full, ip: string, cidr?: string) => {
      if (cidr) {
        if (ip === '0.0.0.0' || ip === '127.0.0.1') return `${ip}${cidr}`;
        const prefix = Number(cidr.slice(1));
        const masked = redactIp(ip);
        const octets = masked.split('.');
        if (octets.length === 4 && prefix <= 24) {
          octets[3] = '0';
          return `${octets.join('.')}${cidr}`;
        }
        return `${masked}${cidr}`;
      }
      return redactIp(ip);
    });
    out = out.replace(IPV6_COMPRESSED_RE, (_full, lead: string, addr: string) => {
      if (addr === '::1' || addr === '::') return `${lead}${addr}`;
      return `${lead}${redactIp(addr)}`;
    });
    out = out.replace(IPV6_FULL_RE, (match) => redactIp(match));
    out = out.replace(TS_DOMAIN_RE, (_full, sub: string) => {
      const lower = sub.toLowerCase();
      if (lower.startsWith('node-') || lower.startsWith('funnel-') || lower.startsWith('serve-')) {
        return `${lower}.example.ts.net`;
      }
      const mapped = tokenReplacements.get(sub) || `node-${String((stableHash(sub) % 89) + 10).padStart(2, '0')}`;
      return `${mapped}.example.ts.net`;
    });
    out = out.replace(TS_ZONE_RE, (match) => {
      if (match.toLowerCase() === 'example.ts.net') return match;
      return 'example.ts.net';
    });
    out = out.replace(EMAIL_RE, (email) => {
      if (email.endsWith('@example.test')) return email;
      return allocEmail(email);
    });
    out = out.replace(DERP_RE, (_full, sep: string) => `DERP${sep}rel`);
    out = out.replace(DERP_PAREN_RE, () => 'DERP(rel)');
    return out;
  };

  return {
    enabled: true,
    setEnabled: () => {},
    toggle: () => {},
    updateSnapshot: () => {},
    redactHostName,
    redactIp,
    redactUser,
    redactRelay,
    redactExposureHost,
    redactExposurePath,
    redactExposureTarget,
    redactText,
    safeHref: () => '#redacted',
    linkProps: (_u, onExtraClick) => ({
      href: '#redacted',
      onClick: (e) => {
        e.preventDefault();
        onExtraClick?.(e);
      },
    }),
  };
}
