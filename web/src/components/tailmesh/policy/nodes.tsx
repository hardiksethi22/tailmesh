import React, { useEffect } from 'react';
import {
  BaseEdge,
  EdgeLabelRenderer,
  Handle,
  Position,
  useReactFlow,
  useViewportStore,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import { KeyRound, Route, Server, ShieldCheck, Tag, Users } from 'lucide-react';
import { usePrivacy } from '../../../utils/privacy';
import {
  POLICY_CARD_W,
  POLICY_MAX_BADGES,
  pointOnCurve,
  policyCardHeight,
  policyEdgeCurve,
} from '../policyLayout';
import {
  POLICY_HEADER_H,
  TONE_CLASSES,
  type PolicyDiagramEdgeData,
  type PolicyDiagramNodeData,
} from './types';

const PolicyColumnHeaderNode: React.FC<NodeProps<Node<{ title: string; subtitle: string }>>> = ({ data }) => (
  <div
    className="pointer-events-none flex flex-col justify-end border-b border-[var(--surface-border)] pb-1.5 px-1"
    style={{ width: POLICY_CARD_W, height: POLICY_HEADER_H }}
  >
    <div className="text-[11px] leading-4 font-semibold uppercase tracking-widest ink-3">{data.title}</div>
    <div className="text-[11px] leading-4 ink-2 truncate">{data.subtitle}</div>
  </div>
);

const PolicyBlueprintNode: React.FC<NodeProps<Node<PolicyDiagramNodeData>>> = ({ data }) => {
  const privacy = usePrivacy();
  const Icon =
    data.kind === 'group'
      ? Users
      : data.kind === 'owner'
        ? KeyRound
        : data.kind === 'posture'
          ? ShieldCheck
          : data.kind === 'subnet'
            ? Route
            : data.kind === 'target'
              ? Server
              : Tag;

  return (
    <div
      onClick={(e) => {
        e.stopPropagation();
        data.onSelect();
      }}
      style={{
        width: POLICY_CARD_W,
        height: policyCardHeight({
          badges: data.badges.length,
          attrs: Boolean(data.attrs?.length),
          matched: data.matchedPeers.length > 0,
        }),
      }}
      className={`liquid-glass overflow-hidden rounded-2xl p-3 text-left transition-[border-color,background-color] duration-150 ease-[var(--ease-out)] cursor-pointer ${
        data.isSelected
          ? 'ring-2 ring-[var(--focus-ring)] border-[var(--surface-border-strong)] shadow-xl'
          : '[@media(hover:hover)_and_(pointer:fine)]:hover:border-[var(--surface-border-strong)]'
      }`}
    >
      <Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-white/35" />
      <Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-white/35" />

      <div className="flex h-8 items-center gap-2 min-w-0">
        <span className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-xl border ${TONE_CLASSES[data.tone]}`}>
          <Icon className="w-4 h-4 sm:w-3.5 sm:h-3.5" />
        </span>
        <div className="min-w-0">
          <div className="truncate font-mono text-xs leading-4 font-semibold ink-1">
            {privacy.redactText(data.title)}
          </div>
          {data.subtitle && (
            <div className="truncate text-[11px] leading-4 ink-3">{privacy.redactText(data.subtitle)}</div>
          )}
        </div>
      </div>

      {data.badges.length > 0 && (
        <div className="mt-2 flex flex-col items-start gap-1">
          {data.badges.slice(0, POLICY_MAX_BADGES).map((b, i) => (
            <span
              key={i}
              className="surface-chip h-5 max-w-full truncate rounded-md px-1.5 font-mono text-[11px] leading-[18px] ink-2"
            >
              {privacy.redactText(b)}
            </span>
          ))}
        </div>
      )}

      {data.attrs && data.attrs.length > 0 && (
        <div className="mt-1.5 flex h-5 gap-1 overflow-hidden">
          {data.attrs.map((attr) => (
            <span
              key={attr}
              className="badge-peach h-5 shrink-0 rounded-md border px-1.5 font-mono text-[11px] leading-[18px]"
            >
              attr:{attr}
            </span>
          ))}
        </div>
      )}

      {data.matchedPeers.length > 0 && (
        <div className="mt-2 h-6 border-t border-[var(--surface-border)] pt-1.5 text-[11px] leading-4 ink-3 truncate">
          {data.matchedPeers.length} node{data.matchedPeers.length === 1 ? '' : 's'}:{' '}
          <span className="font-mono ink-2">{data.matchedPeers.join(', ')}</span>
        </div>
      )}
    </div>
  );
};

const PolicyFlowEdge: React.FC<EdgeProps<Edge<PolicyDiagramEdgeData>>> = ({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}) => {
  if (!data) return null;

  const curve = policyEdgeCurve(sourceX, sourceY, targetX, targetY, data.laneOffset || 0);
  const { c1, c2 } = curve;
  const path = `M ${sourceX},${sourceY} C ${c1.x},${c1.y} ${c2.x},${c2.y} ${targetX},${targetY}`;
  const { x: midX, y: midY } = pointOnCurve(curve, data.labelT ?? 0.5);

  const styleMap: Record<
    PolicyDiagramEdgeData['edgeKind'],
    { stroke: string; dash?: string; pillClass: string; marker: string }
  > = {
    ownership: {
      stroke: 'rgba(167, 139, 250, 0.55)',
      dash: '4 4',
      pillClass: 'badge-lavender border',
      marker: 'url(#pol-arrow-owner)',
    },
    acl: {
      stroke: data.isSelected ? '#60a5fa' : 'rgba(96, 165, 250, 0.75)',
      pillClass: 'badge-sky border',
      marker: 'url(#pol-arrow-acl)',
    },
    grant: {
      stroke: data.isSelected ? '#fbbf24' : 'rgba(251, 191, 36, 0.85)',
      pillClass: 'badge-amber border',
      marker: 'url(#pol-arrow-grant)',
    },
    'ssh-check': {
      stroke: data.isSelected ? '#2dd4bf' : 'rgba(45, 212, 191, 0.85)',
      dash: '6 3',
      pillClass: 'pill-ok border',
      marker: 'url(#pol-arrow-ssh)',
    },
    'ssh-accept': {
      stroke: data.isSelected ? '#34d399' : 'rgba(52, 211, 153, 0.8)',
      pillClass: 'pill-ok border',
      marker: 'url(#pol-arrow-ssh)',
    },
    'isolation-blocked': {
      stroke: '#fb7185',
      dash: '5 4',
      pillClass: 'pill-err border',
      marker: 'url(#pol-arrow-blocked)',
    },
    'isolation-allowed': {
      stroke: '#34d399',
      pillClass: 'pill-ok border',
      marker: 'url(#pol-arrow-ssh)',
    },
  };

  const cfg = styleMap[data.edgeKind];

  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        markerEnd={cfg.marker}
        style={{
          stroke: cfg.stroke,
          strokeWidth: data.isSelected ? 2.6 : 1.7,
          strokeDasharray: cfg.dash,
        }}
      />
      <EdgeLabelRenderer>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            data.onSelect();
          }}
          style={{
            position: 'absolute',
            transform: `translate(-50%, -50%) translate(${midX}px, ${midY}px)`,
            pointerEvents: 'all',
          }}
          className={`nodrag nopan rounded-full px-2 py-0.5 font-mono text-[11px] font-semibold backdrop-blur-md shadow-md cursor-pointer transition-[border-color,background-color] duration-150 ease-[var(--ease-out)] whitespace-nowrap ${
            cfg.pillClass
          } ${data.isSelected ? 'ring-2 ring-[var(--focus-ring)]' : ''}`}
        >
          {data.label}
        </button>
      </EdgeLabelRenderer>
    </>
  );
};

export const policyNodeTypes = {
  policyHeader: PolicyColumnHeaderNode,
  policyNode: PolicyBlueprintNode,
};

export const policyEdgeTypes = {
  policyEdge: PolicyFlowEdge,
};

export const POLICY_FIT = { padding: 0.06, maxZoom: 1 };

export const AutoFitPolicyGraph: React.FC<{ fitKey: string }> = ({ fitKey }) => {
  const { fitView } = useReactFlow();
  const width = useViewportStore((s) => s.width);
  const height = useViewportStore((s) => s.height);
  useEffect(() => {
    const t = window.setTimeout(() => {
      const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      void fitView({ ...POLICY_FIT, duration: reduceMotion ? 0 : 180 });
    }, 40);
    return () => window.clearTimeout(t);
  }, [fitView, fitKey, width, height]);
  return null;
};
