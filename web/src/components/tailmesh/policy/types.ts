import type { TailmeshPeer } from '../../../types';

export type PolicyLayerFilter = 'all' | 'acl' | 'grant' | 'ssh' | 'blocked';

export interface PolicyDiagramNodeData extends Record<string, unknown> {
  column: 'authority' | 'source' | 'target';
  kind: 'group' | 'owner' | 'posture' | 'principal' | 'target' | 'subnet';
  title: string;
  subtitle?: string;
  badges: string[];
  matchedPeers: string[];
  attrs?: string[];
  isSelected: boolean;
  tone: 'sky' | 'peach' | 'mint' | 'lavender' | 'rose' | 'amber';
  onSelect: () => void;
}

export interface PolicyDiagramEdgeData extends Record<string, unknown> {
  edgeKind: 'ownership' | 'acl' | 'grant' | 'ssh-check' | 'ssh-accept' | 'isolation-blocked' | 'isolation-allowed';
  label: string;
  laneOffset: number;
  labelT?: number;
  isSelected: boolean;
  onSelect: () => void;
}

export interface SelectedPolicyInspection {
  title: string;
  subtitle: string;
  kind: string;
  details: string[];
  ports?: string[];
  matchedPeers?: string[];
}

export interface PolicyPipelineItem {
  id: string;
  kind: PolicyDiagramEdgeData['edgeKind'];
  badge: string;
  src: string[];
  dst: string[];
  meta: string;
  submeta?: string;
  inspection: SelectedPolicyInspection;
}

export const POLICY_HEADER_H = 40;
export const POLICY_HEADER_SIZE = { width: 238, height: POLICY_HEADER_H };

export const TONE_CLASSES: Record<PolicyDiagramNodeData['tone'], string> = {
  sky: 'badge-sky',
  peach: 'badge-peach',
  mint: 'pill-ok',
  lavender: 'badge-lavender',
  rose: 'pill-err',
  amber: 'badge-amber',
};

export function splitTargetPort(raw: string): { target: string; ports: string } {
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    const idx = trimmed.indexOf(']:');
    if (idx > 0) return { target: trimmed.slice(0, idx + 1), ports: trimmed.slice(idx + 2) };
    return { target: trimmed, ports: '*' };
  }
  if (
    trimmed.startsWith('tag:') ||
    trimmed.startsWith('group:') ||
    trimmed.startsWith('autogroup:') ||
    trimmed.startsWith('posture:')
  ) {
    const first = trimmed.indexOf(':');
    const second = trimmed.indexOf(':', first + 1);
    if (second !== -1) {
      return { target: trimmed.slice(0, second), ports: trimmed.slice(second + 1) };
    }
    return { target: trimmed, ports: '*' };
  }
  const last = trimmed.lastIndexOf(':');
  if (last > 0 && !trimmed.includes('::')) {
    return { target: trimmed.slice(0, last), ports: trimmed.slice(last + 1) };
  }
  return { target: trimmed, ports: '*' };
}

export function resolveMatchingPeers(
  selector: string,
  peers: TailmeshPeer[],
  groups: Record<string, string[]>,
  hosts: Record<string, string>,
): TailmeshPeer[] {
  const s = selector.trim();
  if (!s) return [];
  if (s === '*' || s === '*:*') return peers;
  if (s === 'autogroup:member') return peers.filter((p) => p.tags.length === 0);
  if (s === 'autogroup:tagged') return peers.filter((p) => p.tags.length > 0);
  if (s === 'autogroup:admin') {
    const admins = groups['group:admin'] || groups['group:admins'] || [];
    return peers.filter((p) => (p.userLogin && admins.includes(p.userLogin)) || p.tags.length === 0);
  }
  if (s.startsWith('tag:')) return peers.filter((p) => p.tags.includes(s));
  if (s.startsWith('group:')) {
    const members = groups[s] || [];
    return peers.filter((p) => p.userLogin && members.includes(p.userLogin));
  }
  const resolved = hosts[s] ?? s;
  return peers.filter(
    (p) =>
      p.tailscaleIp === resolved ||
      p.hostName.toLowerCase() === s.toLowerCase() ||
      p.nodeId === s ||
      p.approvedRoutes.includes(resolved),
  );
}
