import type {
  TailmeshEdge,
  TailmeshNodeAction,
  TailmeshPeer,
  TailmeshReachabilityCell,
  TailmeshSnapshot,
  TailmeshSnapshotSource,
} from '../../../types';

export type TailmeshViewMode = 'graph' | 'exposures' | 'policies' | 'matrix' | 'table';
export type StreamStatus = 'connecting' | 'live' | 'polling' | 'reconnecting' | 'paused' | 'static';
export type PeerFilter = 'all' | 'servers' | 'direct' | 'derp';

export const IS_STATIC_DEMO = import.meta.env.VITE_STATIC_DEMO === 'true';

export interface TailmeshSelection {
  kind: 'peer' | 'cell' | 'edge';
  peer?: TailmeshPeer;
  cell?: {
    cell: TailmeshReachabilityCell;
    srcPeer: TailmeshPeer;
    dstPeer: TailmeshPeer;
  };
  edge?: TailmeshEdge;
}

export interface TailmeshViewProps {
  viewMode: TailmeshViewMode;
  onChangeViewMode: (mode: TailmeshViewMode) => void;
  nodeActions?: TailmeshNodeAction[];
  refreshIntervalMs?: number;
  onSnapshot?: (snapshot: TailmeshSnapshot) => void;
  onStreamStatus?: (status: StreamStatus) => void;
  onSourceChange?: (source: TailmeshSnapshotSource) => void;
}

export function formatTraffic(bytes?: number): string {
  if (!bytes || bytes <= 0) return '—';
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${Math.round(bytes / 1024)} KB`;
}
