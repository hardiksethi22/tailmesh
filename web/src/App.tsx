import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, Lock, Moon, Sun } from 'lucide-react';
import { BRAND } from './brand';
import { ClipboardToast } from './components/ClipboardToast';
import {
  TailmeshView,
  type StreamStatus,
  type TailmeshViewMode,
} from './components/tailmesh/TailmeshView';
import type { TailmeshSnapshotSource } from './types';
import { PrivacyProvider, usePrivacy } from './utils/privacy';

type ThemeMode = 'graphite' | 'white';
const THEME_STORAGE_KEY = `${BRAND.storagePrefix}_theme`;
const IS_STATIC_DEMO = import.meta.env.VITE_STATIC_DEMO === 'true';

function formatSourceLabel(source: TailmeshSnapshotSource | null): string {
  if (!source) return 'LOADING';
  switch (source) {
    case 'demo':
      return 'DEMO';
    case 'local-api':
    case 'local-cli':
      return 'LOCAL API';
    case 'cloud-api':
    case 'tailscale-api':
      return 'CLOUD API';
    case 'local-api+cloud-api':
      return 'LOCAL + CLOUD';
    case 'ssh-cli':
      return 'SSH CLI';
    case 'config-fallback':
      return 'FALLBACK';
  }
}

function formatStreamMeta(status: StreamStatus): { label: string; dotClass: string; title: string } {
  switch (status) {
    case 'live':
      return {
        label: 'Live',
        dotClass: 'bg-emerald-400',
        title: 'Connected to SSE snapshot stream (/api/tailmesh/stream)',
      };
    case 'polling':
      return {
        label: 'Polling',
        dotClass: 'bg-sky-400',
        title: 'Refreshing via /api/tailmesh fallback poll',
      };
    case 'reconnecting':
      return {
        label: 'Reconnecting',
        dotClass: 'bg-amber-400',
        title: 'SSE stream disconnected; retrying automatically',
      };
    case 'paused':
      return {
        label: 'Paused',
        dotClass: 'bg-zinc-500',
        title: 'Auto-refresh paused',
      };
    case 'static':
      return {
        label: 'Static',
        dotClass: 'bg-amber-400',
        title: 'Zero-backend static demo using synthetic tailnet data (no live SSE stream)',
      };
    case 'connecting':
    default:
      return {
        label: 'Connecting',
        dotClass: 'bg-zinc-400',
        title: 'Connecting to SSE snapshot stream',
      };
  }
}

const Shell: React.FC = () => {
  const privacy = usePrivacy();
  const [viewMode, setViewMode] = useState<TailmeshViewMode>('graph');
  const [source, setSource] = useState<TailmeshSnapshotSource | null>(
    IS_STATIC_DEMO ? 'demo' : null,
  );
  const [streamStatus, setStreamStatus] = useState<StreamStatus>(
    IS_STATIC_DEMO ? 'static' : 'connecting',
  );
  const [theme, setTheme] = useState<ThemeMode>(() => {
    try {
      return localStorage.getItem(THEME_STORAGE_KEY) === 'white' ? 'white' : 'graphite';
    } catch {
      return 'graphite';
    }
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const streamMeta = formatStreamMeta(streamStatus);
  const sourceLabel = IS_STATIC_DEMO ? 'STATIC DEMO' : formatSourceLabel(source);
  const sourceTitle = IS_STATIC_DEMO
    ? 'Static GitHub Pages demo using synthetic tailnet data (no backend)'
    : source
      ? `Snapshot source: ${source}`
      : 'Waiting for snapshot';
  const sourceClass =
    IS_STATIC_DEMO || source === 'demo'
      ? 'pill-warn'
      : source === 'local-api' || source === 'local-api+cloud-api'
        ? 'pill-ok'
        : 'badge-sky';

  return (
    <div className="min-h-dvh flex flex-col bg-[var(--bg-canvas)] text-[var(--ink-1)]">
      {/* Compact Single-Header Command Bar */}
      <header className="sticky top-0 z-40 glass-chrome border-b border-[var(--surface-border)]">
        <div className="mx-auto flex min-h-[54px] max-w-[1600px] flex-wrap items-center justify-between gap-2 px-3 sm:px-5 py-2">
          {/* Left: Brand Mark + Name + Read-only Badge */}
          <div className="flex items-center gap-2.5 min-w-0">
            <span
              aria-hidden="true"
              className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--surface-border-strong)] bg-[var(--surface-card)]"
            >
              <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none">
                <path
                  d="M6.5 7.5h11M6.5 7.5 12 17M17.5 7.5 12 17"
                  stroke="currentColor"
                  strokeOpacity="0.65"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                />
                <circle cx="6.5" cy="7.5" r="2.1" fill="currentColor" />
                <circle cx="17.5" cy="7.5" r="2.1" fill="currentColor" />
                <circle cx="12" cy="17" r="2.2" fill="#34d399" />
              </svg>
            </span>
            <h1 className="text-[15px] font-semibold tracking-tight ink-1 whitespace-nowrap">
              {BRAND.name}
            </h1>
            <span
              title="Read-only topology and policy viewer (no tailnet or ACL mutations)"
              className="surface-chip hidden sm:inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[10.5px] font-medium ink-2 whitespace-nowrap"
            >
              <Lock className="w-3 h-3 shrink-0" aria-hidden="true" />
              Read-only
            </span>
          </div>

          {/* Right: Source Badge + Live Stream Status + Privacy Toggle (P) + Theme Toggle */}
          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <span
              title={sourceTitle}
              className={`rounded-full border px-2 py-0.5 font-mono text-[10.5px] font-semibold whitespace-nowrap ${
                source ? sourceClass : 'surface-chip ink-3'
              }`}
            >
              {sourceLabel}
            </span>

            <span
              title={streamMeta.title}
              aria-label={`Stream status: ${streamMeta.label}`}
              className="surface-chip inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 font-mono text-[10.5px] ink-2 whitespace-nowrap"
            >
              <span className={`h-2 w-2 rounded-full ${streamMeta.dotClass}`} aria-hidden="true" />
              <span className="hidden sm:inline">{streamMeta.label}</span>
            </span>

            <button
              type="button"
              aria-pressed={privacy.enabled}
              onClick={privacy.toggle}
              title="Toggle Privacy Mode (press P or Cmd/Ctrl+Shift+P)"
              className={`no-transition inline-flex min-h-[34px] sm:min-h-[30px] items-center gap-1.5 rounded-full border px-2.5 text-xs sm:text-[11px] font-medium cursor-pointer whitespace-nowrap ${
                privacy.enabled
                  ? 'pill-warn font-semibold'
                  : 'surface-chip ink-1'
              }`}
            >
              {privacy.enabled ? (
                <EyeOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <Eye className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              )}
              <span className="hidden sm:inline">{privacy.enabled ? 'Privacy On' : 'Privacy'}</span>
              <kbd className="rounded border border-current/25 px-1 font-mono text-[10px] leading-[14px] opacity-80">
                P
              </kbd>
            </button>

            <a
              href={BRAND.repoUrl}
              target="_blank"
              rel="noopener noreferrer"
              aria-label="View tailmesh on GitHub"
              title="View tailmesh on GitHub"
              className="surface-chip pressable inline-flex h-[34px] w-[34px] sm:h-[30px] sm:w-[30px] items-center justify-center rounded-full ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1"
            >
              <svg viewBox="0 0 24 24" className="w-3.5 h-3.5" fill="currentColor" aria-hidden="true">
                <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56 0-.27-.01-1.18-.02-2.14-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .97-.31 3.17 1.18a10.98 10.98 0 0 1 5.77 0c2.2-1.49 3.17-1.18 3.17-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14 0 1.54-.01 2.79-.01 3.17 0 .31.21.67.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
              </svg>
            </a>

            <button
              type="button"
              onClick={() => setTheme((t) => (t === 'graphite' ? 'white' : 'graphite'))}
              aria-label={theme === 'graphite' ? 'Switch to light theme' : 'Switch to dark theme'}
              title={theme === 'graphite' ? 'Switch to light theme' : 'Switch to dark theme'}
              className="surface-chip pressable inline-flex h-[34px] w-[34px] sm:h-[30px] sm:w-[30px] items-center justify-center rounded-full ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1 cursor-pointer"
            >
              {theme === 'graphite' ? (
                <Sun className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Moon className="w-3.5 h-3.5" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1600px] flex-1 px-3 sm:px-5 py-4 pb-[max(1.5rem,env(safe-area-inset-bottom,0px))]">
        <TailmeshView
          viewMode={viewMode}
          onChangeViewMode={setViewMode}
          onSourceChange={setSource}
          onStreamStatus={setStreamStatus}
        />
      </main>

      <ClipboardToast />
    </div>
  );
};

export const App: React.FC = () => (
  <PrivacyProvider>
    <Shell />
  </PrivacyProvider>
);
