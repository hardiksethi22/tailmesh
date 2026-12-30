export type TailmeshConnectionType = 'self' | 'direct' | 'derp' | 'offline';
export type TailmeshZone = 'admin' | 'cloud-edge' | 'homeserver';

export type TailmeshVerification =
  | 'acl-preview'
  | 'packet-filter'
  | 'hujson-estimate'
  | 'drift'
  | 'unverified';

export type TailmeshSnapshotSource =
  | 'local-api'
  | 'cloud-api'
  | 'local-api+cloud-api'
  | 'demo'
  | 'local-cli'
  | 'ssh-cli'
  | 'tailscale-api'
  | 'config-fallback';

export interface TailmeshExposure {
  id: string;
  peerId: string;
  peerName: string;
  kind: 'funnel' | 'serve';
  protocol: 'https' | 'http' | 'tcp' | 'tls-tcp';
  hostName: string;
  port: number;
  path?: string;
  target?: string;
  source: 'serve-config' | 'tailnet-service';
}

export interface TailmeshService {
  name: string;
  displayName?: string;
  addrs?: string[];
  ports?: string[];
}

export interface TailmeshPeer {
  id: string;
  nodeId?: string;
  hostName: string;
  dnsName: string;
  tailscaleIp: string;
  tailscaleIps?: string[];
  os: string;
  role?: string;
  connectionType: TailmeshConnectionType;
  relay?: string;
  curAddr?: string;
  tags: string[];
  userLogin?: string;
  expiryDisabled?: boolean;
  keyExpiry?: string;
  advertisedRoutes: string[];
  approvedRoutes: string[];
  exitNode?: boolean;
  exitNodeOption?: boolean;
  txBytes?: number;
  rxBytes?: number;
  online: boolean;
  active?: boolean;
  lastSeen?: string;
  latencyMs?: number;
  zone: TailmeshZone;
  exposedPorts?: string[];
  exposures?: TailmeshExposure[];
  services?: string[];
}

export interface TailmeshSubnetZone {
  id: string;
  cidr: string;
  routerPeerId: string;
  routerNodeId?: string;
  routerName: string;
  approved: boolean;
  reachableFromPeers?: string[];
  accessByPeer?: Record<string, string[]>;
}

export interface TailmeshEdge {
  id: string;
  sourcePeerId: string;
  targetPeerId: string;
  kind: 'transport' | 'policy' | 'isolation-blocked' | 'isolation-allowed' | 'subnet';
  connectionType?: TailmeshConnectionType;
  ports: string[];
  ruleType?: 'acl' | 'grant' | 'isolation';
  fullAccess?: boolean;
  allowed: boolean;
  conditional?: boolean;
  verifiedByPacketFilter?: boolean;
  verification?: TailmeshVerification;
  via?: string[];
  drift?: string;
  latencyMs?: number;
  relay?: string;
  label: string;
  isolationRuleId?: string;
  isolationStatus?: 'pass' | 'fail' | 'unverified';
  description?: string;
}

export interface TailmeshPolicyRuleSummary {
  index: number;
  ruleType: 'acl' | 'grant';
  action: 'accept';
  src: string[];
  dst: string[];
  ports: string[];
  ipProto?: string[];
  grantApps?: Record<string, unknown>;
  srcPosture?: string[];
  description?: string;
}

export interface TailmeshSshRuleSummary {
  index: number;
  action: 'accept' | 'check';
  src: string[];
  dst: string[];
  users: string[];
  checkPeriod?: string;
  recorder?: string[];
}

export interface TailmeshPolicyTestCase {
  index: number;
  src: string;
  accept?: string[];
  deny?: string[];
  srcPosture?: string[];
}

export interface TailmeshNodeAttrSummary {
  target: string[];
  attr: string[];
  app?: Record<string, unknown>;
}

export interface TailmeshAutoApproversSummary {
  routes?: Record<string, string[]>;
  exitNode?: string[];
}

export interface TailmeshPolicyWarning {
  id: string;
  severity: 'warn' | 'info';
  title: string;
  detail: string;
}

export interface TailmeshPolicySummary {
  loaded: boolean;
  source: 'none' | 'local-file' | 'tailscale-api' | 'demo';
  groupsCount: number;
  hostsCount: number;
  tagOwnersCount: number;
  aclsCount: number;
  grantsCount: number;
  sshCount?: number;
  testsCount?: number;
  tags: string[];
  tagOwners: Record<string, string[]>;
  groups?: Record<string, string[]>;
  hosts?: Record<string, string>;
  rules: TailmeshPolicyRuleSummary[];
  sshRules?: TailmeshSshRuleSummary[];
  autoApprovers?: TailmeshAutoApproversSummary;
  nodeAttrs?: TailmeshNodeAttrSummary[];
  postures?: Record<string, string[]>;
  policyTests?: TailmeshPolicyTestCase[];
  packetFilterNodes?: string[];
  previewVerified?: boolean;
  aclPreviewCheckedCount?: number;
  warnings: TailmeshPolicyWarning[];
  error?: string;
}

export interface TailmeshIsolationSummary {
  id: string;
  name: string;
  fromNodeId: string;
  targetHost: string;
  port: number;
  expect: 'allowed' | 'blocked';
  status: 'pass' | 'fail' | 'unverified';
  detail?: string;
  checkedAt?: string;
  description?: string;
}

export interface TailmeshReachabilityCell {
  srcPeerId: string;
  dstPeerId: string;
  access: 'full' | 'scoped' | 'denied' | 'unknown' | 'self';
  ports: string[];
  ruleTypes: Array<'acl' | 'grant'>;
  matchingRules: TailmeshPolicyRuleSummary[];
  isolationChecks: TailmeshIsolationSummary[];
  conditional?: boolean;
  conditions?: string[];
  verifiedByPacketFilter?: boolean;
  verification: TailmeshVerification;
  verificationDetail?: string;
  via?: string[];
  drift?: string;
}

export interface TailmeshSnapshot {
  self?: TailmeshPeer;
  peers: TailmeshPeer[];
  subnetZones: TailmeshSubnetZone[];
  edges: TailmeshEdge[];
  exposures: TailmeshExposure[];
  services?: TailmeshService[];
  policySummary: TailmeshPolicySummary;
  reachabilityMatrix: {
    peerIds: string[];
    cells: TailmeshReachabilityCell[][];
  };
  isolationChecks: TailmeshIsolationSummary[];
  collectedAt: string;
  source: TailmeshSnapshotSource;
  tailnetName?: string;
  warnings: string[];
}

export interface TailmeshPingRequest {
  targetIp: string;
}

export interface TailmeshPingResult {
  targetIp: string;
  fromNodeId?: string;
  reachable: boolean;
  connectionType: 'direct' | 'derp' | 'local' | 'unreachable';
  latencyMs?: number;
  endpoint?: string;
  relay?: string;
  samples: Array<{ latencyMs: number; via: string }>;
  rawOutput?: string;
  error?: string;
  checkedAt: string;
}

export interface TailmeshNodeAction {
  id: string;
  label: string;
  onSelect: (peer: TailmeshPeer) => void;
}

/** Formats a Tailmesh port token cleanly without double colons (e.g. "22" -> ":22", "tcp:22" -> "tcp:22", "*" -> "*:*"). */
export function formatTailmeshPort(port: string): string {
  const clean = port.trim();
  if (!clean) return '';
  if (clean === '*' || clean === '*:*') return '*:*';
  if (clean.startsWith(':')) return clean;
  if (clean.toLowerCase() === 'icmp' || /^[a-z]+:/i.test(clean)) return clean;
  return `:${clean}`;
}

export function resolveCellVerification(cell: TailmeshReachabilityCell): TailmeshVerification {
  if (cell.verification) return cell.verification;
  if (cell.drift) return 'drift';
  if (cell.verifiedByPacketFilter) return 'packet-filter';
  return 'unverified';
}

export function resolveEdgeVerification(edge: TailmeshEdge): TailmeshVerification | undefined {
  if (edge.verification) return edge.verification;
  if (edge.drift) return 'drift';
  if (edge.verifiedByPacketFilter) return 'packet-filter';
  return undefined;
}
