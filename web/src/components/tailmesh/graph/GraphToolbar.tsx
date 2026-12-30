import React from 'react';
import { ArrowLeft, Expand, Globe, Network, RotateCcw, Waves } from 'lucide-react';

interface GraphToolbarProps {
  isFullscreen: boolean;
  staticCanvas: boolean;
  hasSelection: boolean;
  springEnabled: boolean;
  showAllEdges: boolean;
  hasMoved: boolean;
  showSubnetZones: boolean;
  showAclPorts: boolean;
  showBlockedBoundaries: boolean;
  onExitFullscreen: () => void;
  onEnterFullscreen: () => void;
  onToggleSpring: () => void;
  onToggleAllEdges: () => void;
  onResetLayout: () => void;
  onToggleSubnetZones?: () => void;
  onToggleAclPorts?: () => void;
  onToggleBlockedBoundaries?: () => void;
}

export const GraphToolbar: React.FC<GraphToolbarProps> = ({
  isFullscreen,
  staticCanvas,
  hasSelection,
  springEnabled,
  showAllEdges,
  hasMoved,
  showSubnetZones,
  showAclPorts,
  showBlockedBoundaries,
  onExitFullscreen,
  onEnterFullscreen,
  onToggleSpring,
  onToggleAllEdges,
  onResetLayout,
  onToggleSubnetZones,
  onToggleAclPorts,
  onToggleBlockedBoundaries,
}) => (
  <div
    className={`flex flex-col gap-2 border-b border-[var(--surface-border)] bg-[var(--surface-chrome)] backdrop-blur-md px-3 py-2.5 ${
      isFullscreen ? 'pt-[max(0.625rem,env(safe-area-inset-top,0px))]' : ''
    }`}
  >
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2 min-w-0">
        {isFullscreen && (
          <button
            type="button"
            onClick={onExitFullscreen}
            aria-label="Exit Fullscreen Graph"
            className="liquid-pill inline-flex min-h-[44px] items-center gap-1.5 rounded-full px-4 text-sm font-semibold ink-1 cursor-pointer shrink-0"
          >
            <ArrowLeft className="w-4 h-4 shrink-0" />
            <span>Exit Map</span>
          </button>
        )}
        <div
          aria-label="Mesh connection legend"
          className={`flex items-center gap-x-3 gap-y-1 text-xs font-medium ink-2 overflow-x-auto scrollbar-none whitespace-nowrap ${
            isFullscreen ? 'hidden sm:flex' : 'flex-wrap'
          }`}
        >
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2px] w-3 rounded bg-emerald-400" />
            Direct
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2px] w-3 border-t-2 border-dashed border-amber-400" />
            DERP
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2px] w-3 border-t-2 border-dashed border-rose-400" />
            Blocked
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2px] w-3 border-t-2 border-dotted border-amber-500" />
            Subnet
          </span>
          <span className="pill-funnel inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold">
            <Globe aria-hidden="true" className="h-2.5 w-2.5" />
            Funnel
          </span>
        </div>
      </div>

      <div className="flex items-center gap-1.5 shrink-0">
        <span className="hidden text-xs ink-3 xl:inline mr-1">
          {hasSelection
            ? 'Showing selected links · click canvas or Esc to reset'
            : 'Hover or click a node to trace links'}
        </span>
        {!staticCanvas && (
          <>
            <button
              type="button"
              aria-pressed={showAllEdges}
              onClick={onToggleAllEdges}
              title="Toggle between calm view (cross-zone & issues) and all peer-to-peer links"
              className={`inline-flex min-h-[40px] sm:min-h-[30px] items-center gap-1.5 rounded-full px-3.5 sm:px-3 py-1 text-xs font-medium cursor-pointer shrink-0 transition-[background-color,border-color,color,transform] duration-150 ease-[var(--ease-out)] ${
                showAllEdges ? 'liquid-pill ink-1' : 'surface-chip pressable ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
              }`}
            >
              <Network className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
              <span>{showAllEdges ? 'All links' : 'Key links'}</span>
            </button>
            <button
              type="button"
              aria-pressed={springEnabled}
              onClick={onToggleSpring}
              title="Toggle springy connected node physics while dragging"
              className={`inline-flex min-h-[40px] sm:min-h-[30px] items-center gap-1.5 rounded-full px-3.5 sm:px-3 py-1 text-xs font-medium cursor-pointer shrink-0 transition-[background-color,border-color,color,transform] duration-150 ease-[var(--ease-out)] ${
                springEnabled ? 'liquid-pill ink-1' : 'surface-chip pressable ink-3 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1'
              }`}
            >
              <Waves className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
              <span>Spring</span>
            </button>
            {hasMoved && (
              <button
                type="button"
                onClick={onResetLayout}
                title="Spring nodes back to default layout"
                className="surface-chip pressable inline-flex min-h-[40px] sm:min-h-[30px] items-center gap-1.5 rounded-full px-3.5 sm:px-3 py-1 text-xs font-medium ink-2 [@media(hover:hover)_and_(pointer:fine)]:hover:ink-1 cursor-pointer shrink-0"
              >
                <RotateCcw className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
                <span>Reset</span>
              </button>
            )}
          </>
        )}
        {!isFullscreen && (
          <button
            type="button"
            onClick={onEnterFullscreen}
            aria-pressed={isFullscreen}
            aria-label="Open Fullscreen Graph"
            title="Open Fullscreen Graph"
            className="surface-chip pressable inline-flex min-h-[40px] sm:min-h-[34px] items-center gap-1.5 rounded-full px-3.5 sm:px-3 py-1 text-xs font-medium ink-1 cursor-pointer shrink-0"
          >
            <Expand className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
            <span>Fullscreen</span>
          </button>
        )}
      </div>
    </div>

    {isFullscreen && (onToggleSubnetZones || onToggleAclPorts || onToggleBlockedBoundaries) && (
      <div className="flex flex-wrap items-center gap-1.5 sm:hidden">
        {onToggleSubnetZones && (
          <button
            type="button"
            aria-pressed={showSubnetZones}
            onClick={onToggleSubnetZones}
            className={`pressable rounded-full border px-3.5 py-1 min-h-[40px] text-xs font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
              showSubnetZones ? 'badge-peach' : 'surface-chip ink-3'
            }`}
          >
            Zones
          </button>
        )}
        {onToggleAclPorts && (
          <button
            type="button"
            aria-pressed={showAclPorts}
            onClick={onToggleAclPorts}
            className={`pressable rounded-full border px-3.5 py-1 min-h-[40px] text-xs font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
              showAclPorts ? 'badge-sky' : 'surface-chip ink-3'
            }`}
          >
            ACL Ports
          </button>
        )}
        {onToggleBlockedBoundaries && (
          <button
            type="button"
            aria-pressed={showBlockedBoundaries}
            onClick={onToggleBlockedBoundaries}
            className={`pressable rounded-full border px-3.5 py-1 min-h-[40px] text-xs font-medium cursor-pointer transition-[background-color,border-color,color] duration-150 ease-[var(--ease-out)] ${
              showBlockedBoundaries ? 'pill-err' : 'surface-chip ink-3'
            }`}
          >
            Blocked
          </button>
        )}
      </div>
    )}
  </div>
);
