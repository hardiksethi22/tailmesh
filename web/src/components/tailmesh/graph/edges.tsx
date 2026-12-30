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
  const isFocused = Boolean(data.isSelected || data.dragActive || data.focused);
  const isQuiet = Boolean(data.quietMode);
  const isAmbient = Boolean(data.intraZone) && !isBlocked && !isSubnet && verification !== 'drift';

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
    ? '#f43f5e'
    : verification === 'drift'
      ? '#f59e0b'
      : isSubnet
        ? '#d4a64a'
        : isDerp
          ? '#eab308'
          : '#34d399';
  const markerKey = isBlocked
    ? 'tm-arrow-blocked'
    : isSubnet
      ? 'tm-arrow-subnet'
      : isDerp || verification === 'drift'
        ? 'tm-arrow-derp'
        : 'tm-arrow-direct';
  const dash = isBlocked ? '5 4' : isDerp ? '5 4' : isSubnet ? '3 4' : undefined;

  let opacity = 0.65;
  let strokeWidth = 1.4;
  let showArrow = true;
  if (isFocused) {
    opacity = 0.96;
    strokeWidth = 2.2;
    showArrow = true;
  } else if (data.dimmed) {
    opacity = 0.06;
    strokeWidth = 1;
    showArrow = false;
  } else if (isBlocked || verification === 'drift') {
    opacity = 0.88;
    strokeWidth = 1.8;
    showArrow = true;
  } else if (isQuiet) {
    if (isAmbient) {
      opacity = 0.07;
      strokeWidth = 1;
      showArrow = false;
    } else if (isSubnet) {
      opacity = 0.52;
      strokeWidth = 1.4;
      showArrow = false;
    } else {
      opacity = 0.28;
      strokeWidth = 1.25;
      showArrow = false;
    }
  }

  const fullLabel = privacy.redactText(meshEdge.label);
  const chipText = label ? privacy.redactText(label.text) : '';
  const chipName = fullLabel.includes(chipText) ? fullLabel : `${chipText} (${fullLabel})`;
  const verifyLabel = verification ? VERIFICATION_META[verification]?.label : undefined;

  return (
    <>
      <BaseEdge
        id={id}
        path={renderPath}
        markerEnd={showArrow ? `url(#${markerKey})` : undefined}
        interactionWidth={14}
        style={{
          stroke,
          strokeWidth,
          strokeDasharray: dash,
          opacity,
          transition: 'opacity 150ms var(--ease-out), stroke-width 150ms var(--ease-out)',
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
            className={`mesh-chip nodrag nopan inline-flex h-[22px] items-center whitespace-nowrap rounded-full border px-2 font-mono text-[10.5px] font-medium shadow-sm cursor-pointer transition-[border-color,background-color] duration-150 ease-[var(--ease-out)] ${
              isBlocked
                ? 'pill-err'
                : isDerp || verification === 'drift'
                  ? 'pill-warn'
                  : 'edge-label-pill [@media(hover:hover)_and_(pointer:fine)]:hover:border-[var(--surface-border-strong)]'
            } ${data.isSelected ? 'ring-2 ring-[var(--focus-ring)]' : ''}`}
          >
            {isBlocked && <ShieldOff aria-hidden="true" className="mr-1 h-2.5 w-2.5" />}
            {!isBlocked && meshEdge.ruleType === 'grant' && (
              <Shield aria-hidden="true" className="mr-1 h-2.5 w-2.5 text-emerald-300" />
            )}
            {chipText}
            {meshEdge.conditional && <ShieldQuestion aria-hidden="true" className="ml-1 h-2.5 w-2.5 text-amber-300" />}
          </button>
        </EdgeLabelRenderer>
      )}
    </>
  );
};

export const edgeTypes = {
  tailmeshEdge: TailmeshEdgeRenderer,
};
