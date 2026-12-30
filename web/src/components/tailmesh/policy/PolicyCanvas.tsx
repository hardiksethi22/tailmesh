import React from 'react';
import { Background, Controls, ReactFlow, type Edge, type Node } from '@xyflow/react';
import { ArrowLeft, Expand } from 'lucide-react';
import { canvasAspectRatio, type GraphBounds } from '../graphLayout';
import { AutoFitPolicyGraph, POLICY_FIT, policyEdgeTypes, policyNodeTypes } from './nodes';
import type { PolicyDiagramEdgeData } from './types';

interface PolicyCanvasProps {
  rfNodes: Node[];
  rfEdges: Edge<PolicyDiagramEdgeData>[];
  extent: GraphBounds;
  fitKey: string;
  isFullscreen: boolean;
  staticDiagram: boolean;
  onEnterFullscreen: () => void;
  onExitFullscreen: () => void;
}

export const PolicyCanvas: React.FC<PolicyCanvasProps> = ({
  rfNodes,
  rfEdges,
  extent,
  fitKey,
  isFullscreen,
  staticDiagram,
  onEnterFullscreen,
  onExitFullscreen,
}) => (
  <div
    className={
      isFullscreen
        ? 'fixed inset-0 z-[75] flex flex-col h-dvh w-screen bg-[var(--bg-canvas)] overflow-hidden'
        : 'flow-canvas relative flex flex-col overflow-hidden rounded-2xl'
    }
  >
    <div
      className={`flex flex-wrap items-center justify-between gap-2 border-b border-[var(--surface-border)] bg-[var(--surface-chrome)] backdrop-blur-md px-3 py-2.5 shrink-0 ${
        isFullscreen ? 'pt-[max(0.625rem,env(safe-area-inset-top,0px))]' : ''
      }`}
    >
      <div className="flex items-center gap-2 min-w-0">
        {isFullscreen && (
          <button
            type="button"
            onClick={onExitFullscreen}
            className="liquid-pill inline-flex min-h-[44px] items-center gap-1.5 rounded-full px-4 text-sm font-semibold ink-1 cursor-pointer shrink-0"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Exit Diagram</span>
          </button>
        )}
        <div className={`flex flex-wrap items-center gap-x-3 gap-y-1 text-xs sm:text-[11px] font-medium ink-2 ${isFullscreen ? 'hidden sm:flex' : ''}`}>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 rounded bg-sky-400" />
            ACL
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 rounded bg-amber-400" />
            Grant + L7
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 border-t-2 border-dashed border-teal-400" />
            SSH Rule
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 border-t-2 border-dashed border-rose-400" />
            Blocked
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-[2.5px] w-3.5 border-t-2 border-dotted border-violet-400" />
            Tag Owner
          </span>
        </div>
      </div>

      {!isFullscreen && (
        <button
          type="button"
          onClick={onEnterFullscreen}
          className="liquid-pill inline-flex min-h-[44px] sm:min-h-[30px] items-center gap-1.5 rounded-full px-4 sm:px-3.5 py-1.5 sm:py-1 text-sm sm:text-xs font-semibold ink-1 cursor-pointer shrink-0"
        >
          <Expand className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
          <span>{staticDiagram ? 'Open Interactive' : 'Fullscreen'}</span>
        </button>
      )}
    </div>

    <div
      className={
        isFullscreen
          ? 'relative flex-1 min-h-0'
          : staticDiagram
            ? 'relative w-full h-[300px]'
            : 'relative w-full min-h-[420px] max-h-[calc(100dvh-180px)]'
      }
      style={isFullscreen || staticDiagram ? undefined : { aspectRatio: canvasAspectRatio(extent, 640) }}
    >
      <svg className="absolute h-0 w-0 pointer-events-none" aria-hidden="true">
        <defs>
          {[
            { id: 'pol-arrow-owner', fill: '#a78bfa' },
            { id: 'pol-arrow-acl', fill: '#60a5fa' },
            { id: 'pol-arrow-grant', fill: '#fbbf24' },
            { id: 'pol-arrow-ssh', fill: '#2dd4bf' },
            { id: 'pol-arrow-blocked', fill: '#fb7185' },
          ].map((m) => (
            <marker
              key={m.id}
              id={m.id}
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="6.5"
              markerHeight="6.5"
              orient="auto"
            >
              <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill={m.fill} />
            </marker>
          ))}
        </defs>
      </svg>

      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={policyNodeTypes}
        edgeTypes={policyEdgeTypes}
        nodesConnectable={false}
        nodesDraggable={!staticDiagram}
        panOnDrag={!staticDiagram}
        zoomOnScroll={!staticDiagram}
        zoomOnPinch={!staticDiagram}
        zoomOnDoubleClick={!staticDiagram}
        className={staticDiagram ? 'flow-touch-passthrough' : undefined}
        preventScrolling={isFullscreen}
        fitView
        fitViewOptions={POLICY_FIT}
        minZoom={0.22}
        maxZoom={1.5}
        proOptions={{ hideAttribution: true }}
      >
        <AutoFitPolicyGraph fitKey={fitKey} />
        <Background color="rgba(255,255,255,0.05)" gap={24} size={1} />
        {!staticDiagram && <Controls showInteractive={false} />}
      </ReactFlow>
    </div>
  </div>
);
