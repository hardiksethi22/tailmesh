import React, { useEffect } from 'react';
import { useReactFlow, useViewportStore, type FitViewOptions } from '@xyflow/react';

const INSPECTOR_WIDTH = 448;
const MIN_FOCUS_ZOOM = 0.8;
const FOCUS_PAD_X = 56;
const FOCUS_PAD_Y = 40;

export const SpringPositionBridge: React.FC<{
  register: (fn: ((positions: Record<string, { x: number; y: number }>) => void) | null) => void;
}> = ({ register }) => {
  const { setNodes } = useReactFlow();
  useEffect(() => {
    register((positions) => {
      setNodes((cur) => {
        let changed = false;
        const nextNodes = cur.map((n) => {
          const next = positions[n.id];
          if (!next) return n;
          if (Math.abs(n.position.x - next.x) < 0.05 && Math.abs(n.position.y - next.y) < 0.05) {
            return n;
          }
          changed = true;
          return { ...n, position: next };
        });
        return changed ? nextNodes : cur;
      });
    });
    return () => register(null);
  }, [register, setNodes]);
  return null;
};

export const AutoFitView: React.FC<{
  layoutKey: string;
  padding: FitViewOptions['padding'];
  focusKey: string;
  anchorId: string;
  panToFocus: boolean;
  containerRef: React.RefObject<HTMLDivElement | null>;
}> = ({ layoutKey, padding, focusKey, anchorId, panToFocus, containerRef }) => {
  const { fitView, setCenter, getZoom, getNodesBounds } = useReactFlow();
  const width = useViewportStore((s) => s.width);
  const height = useViewportStore((s) => s.height);
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const domNode = containerRef.current;
      const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      const duration = reduceMotion ? 0 : 220;
      if (focusKey && panToFocus && domNode && window.matchMedia('(min-width: 640px)').matches) {
        const rect = domNode.getBoundingClientRect();
        const panelLeft = window.innerWidth - Math.min(INSPECTOR_WIDTH, window.innerWidth);
        const covered = Math.max(0, Math.min(rect.width, rect.right - panelLeft));
        const visibleW = rect.width - covered;
        if (visibleW >= 320) {
          const ids = focusKey.split(',');
          const lit = getNodesBounds(ids);
          const fitZoom = Math.min(
            1,
            (visibleW - 2 * FOCUS_PAD_X) / Math.max(1, lit.width),
            (rect.height - 2 * FOCUS_PAD_Y) / Math.max(1, lit.height),
          );
          if (fitZoom >= MIN_FOCUS_ZOOM) {
            void fitView({
              nodes: ids.map((id) => ({ id })),
              padding: {
                top: `${FOCUS_PAD_Y}px`,
                bottom: `${FOCUS_PAD_Y}px`,
                left: `${FOCUS_PAD_X}px`,
                right: `${covered + FOCUS_PAD_X}px`,
              },
              maxZoom: 1,
              duration,
            });
          } else {
            const anchor = getNodesBounds([anchorId || ids[0]]);
            const zoom = Math.min(1, Math.max(MIN_FOCUS_ZOOM, getZoom()));
            void setCenter(anchor.x + anchor.width / 2 + covered / 2 / zoom, anchor.y + anchor.height / 2, {
              zoom,
              duration,
            });
          }
          return;
        }
      }
      void fitView({ padding, maxZoom: 1, duration });
    }, 30);
    return () => window.clearTimeout(timer);
  }, [fitView, setCenter, getZoom, getNodesBounds, layoutKey, padding, width, height, focusKey, anchorId, panToFocus, containerRef]);
  return null;
};
