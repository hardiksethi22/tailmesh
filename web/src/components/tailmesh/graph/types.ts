import type {
  TailmeshEdge,
  TailmeshExposure,
  TailmeshPeer,
  TailmeshSnapshot,
  TailmeshSubnetZone,
} from '../../../types';
import type { MeshEdgeLabel } from '../meshLayout';

export interface PeerNodeData extends Record<string, unknown> {
  peer: TailmeshPeer;
  exposures: TailmeshExposure[];
  isOrigin: boolean;
  isSelected: boolean;
  dimmed: boolean;
  onSelect: (peer: TailmeshPeer) => void;
  onHoverChange?: (peerId: string | null) => void;
}

export interface SubnetNodeData extends Record<string, unknown> {
  zone: TailmeshSubnetZone;
  dimmed: boolean;
}

export interface ZoneHeaderData extends Record<string, unknown> {
  title: string;
  width: number;
  online: number;
  total: number;
  toneClass: string;
}

export interface MeshEdgeData extends Record<string, unknown> {
  meshEdge: TailmeshEdge;
  path: string;
  label?: MeshEdgeLabel;
  intraZone?: boolean;
  focused?: boolean;
  quietMode?: boolean;
  moved?: boolean;
  dimmed: boolean;
  dragActive?: boolean;
  isSelected: boolean;
  onSelect?: (edge: TailmeshEdge) => void;
}

export interface TailmeshGraphProps {
  snapshot: TailmeshSnapshot;
  peers: TailmeshPeer[];
  showSubnetZones: boolean;
  showAclPorts: boolean;
  showBlockedBoundaries: boolean;
  selectedPeerId: string | null;
  selectedEdgeId: string | null;
  onSelectPeer: (peer: TailmeshPeer) => void;
  onSelectEdge: (edge: TailmeshEdge) => void;
  onClearSelection?: () => void;
  onToggleSubnetZones?: () => void;
  onToggleAclPorts?: () => void;
  onToggleBlockedBoundaries?: () => void;
}

export const HIDDEN_HANDLE =
  '!h-1.5 !w-1.5 !border-0 !bg-transparent !opacity-0 !pointer-events-none';

export const ZONE_META: Record<TailmeshPeer['zone'], { title: string; toneClass: string }> = {
  admin: { title: 'Client & Admin', toneClass: 'text-[#8ab4e8]' },
  'cloud-edge': { title: 'Cloud & Edge', toneClass: 'text-[#a1a6e3]' },
  homeserver: { title: 'Servers & Routers', toneClass: 'text-[#dda171]' },
};

export function isKeyExpiringSoon(keyExpiry?: string): boolean {
  if (!keyExpiry) return false;
  const ts = Date.parse(keyExpiry);
  if (Number.isNaN(ts)) return false;
  return ts - Date.now() < 14 * 86400_000;
}

export function summarizeExposures(exposures: TailmeshExposure[]) {
  const funnels = exposures.filter((e) => e.kind === 'funnel');
  const serves = exposures.filter((e) => e.kind === 'serve');
  return { funnels, serves };
}
