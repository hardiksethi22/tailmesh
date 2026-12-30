import React from 'react';
import {
  BaseEdge,
  EdgeLabelRenderer,
  getBezierPath,
  Position,
  type Edge,
  type EdgeProps,
} from '@xyflow/react';
import { Shield, ShieldOff, ShieldQuestion } from 'lucide-react';
import { resolveEdgeVerification } from '../../../types';
import { usePrivacy } from '../../../utils/privacy';
import { VERIFICATION_META } from '../../VerificationBadge';
import type { MeshEdgeData } from './types';

const TailmeshEdgeRenderer: React.FC<EdgeProps<Edge<MeshEdgeData>>> = ({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}) => {
  const privacy = usePrivacy();
  const meshEdge = data?.meshEdge;
  if (!meshEdge || !data) return null;
  const isBlocked = meshEdge.kind === 'isolation-blocked';
  const isSubnet = meshEdge.kind === 'subnet';
  const isDerp = meshEdge.connectionType === 'derp';
  const verification = resolveEdgeVerification(meshEdge);
  const label = data.label;

  let renderPath = data.path;
  let labelX = label?.x ?? 0;
  let labelY = label?.y ?? 0;
  if (data.moved) {
    const goRight = sourceX <= targetX;
    const [livePath, liveX, liveY] = getBezierPath({
      sourceX,
      sourceY,
      targetX,
      targetY,
      sourcePosition: goRight ? Position.Right : Position.Left,
      targetPosition: goRight ? Position.Left : Position.Right,
      curvature: 0.32,
    });
    renderPath = livePath;
    labelX = liveX;
    labelY = liveY;
  }

  const stroke = isBlocked
    ? '#fb7185'
    : verification === 'drift'
      ? '#f59e0b'
      : isSubnet
        ? '#e5b95c'
        : isDerp
          ? '#fbbf24'
          : '#34d399';
  const markerKey = isBlocked
    ? 'tm-arrow-blocked'
    : isSubnet
      ? 'tm-arrow-subnet'
      : isDerp || verification === 'drift'
        ? 'tm-arrow-derp'
        : 'tm-arrow-direct';
  const dash = isBlocked ? '5 4' : isDerp ? '6 4' : isSubnet ? '3 4' : undefined;
  const fullLabel = privacy.redactText(meshEdge.label);
  const chipText = label ? privacy.redactText(label.text) : '';
  const chipName = fullLabel.includes(chipText) ? fullLabel : `${chipText} (${fullLabel})`;
  const verifyLabel = verification ? VERIFICATION_META[verification]?.label : undefined;

  return (
    <>
      <BaseEdge
        id={id}
        path={renderPath}
        markerEnd={`url(#${markerKey})`}
        interactionWidth={14}
        style={{
          stroke,
          strokeWidth: data.isSelected || data.dragActive ? 3 : 2,
          strokeDasharray: dash,
          opacity: data.dimmed ? 0.14 : data.isSelected || data.dragActive ? 1 : 0.85,
          transition: 'opacity 140ms var(--ease-out)',
        }}
      />
      {label && (
        <EdgeLabelRenderer>
          <button
            type="button"
            onClick={() => data.onSelect?.(meshEdge)}
            aria-label={`${chipName}${meshEdge.conditional ? ', conditional' : ''}${verifyLabel ? `, ${verifyLabel}` : ''}. Show connection details`}
            title={`${fullLabel}${verifyLabel ? ` · ${verifyLabel}` : ''}${
              meshEdge.conditional
                ? ' — allowed only when runtime conditions are met (e.g. device posture)'
                : ''
            }`}
            style={{
              position: 'absolute',
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: 'all',
            }}
            className={`mesh-chip nodrag nopan inline-flex h-6 items-center whitespace-nowrap rounded-full border px-2.5 font-mono text-[11px] font-medium shadow-sm cursor-pointer transition-[border-color,background-color] duration-150 ease-[var(--ease-out)] ${
              isBlocked
                ? 'pill-err'
                : isDerp || verification === 'drift'
                  ? 'pill-warn'
                  : 'edge-label-pill [@media(hover:hover)_and_(pointer:fine)]:hover:border-[var(--surface-border-strong)]'
            } ${data.isSelected ? 'ring-2 ring-[var(--focus-ring)]' : ''}`}
          >
            {isBlocked && <ShieldOff aria-hidden="true" className="mr-1 h-3 w-3" />}
            {!isBlocked && meshEdge.ruleType === 'grant' && (
              <Shield aria-hidden="true" className="mr-1 h-3 w-3 text-emerald-300" />
            )}
            {chipText}
            {meshEdge.conditional && <ShieldQuestion aria-hidden="true" className="ml-1 h-3 w-3 text-amber-300" />}
          </button>
        </EdgeLabelRenderer>
      )}
    </>
  );
};

export const edgeTypes = {
  tailmeshEdge: TailmeshEdgeRenderer,
};
