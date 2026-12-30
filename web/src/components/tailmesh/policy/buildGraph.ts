import type { Edge, Node } from '@xyflow/react';
import type { TailmeshSnapshot } from '../../../types';
import {
  POLICY_CARD_W,
  POLICY_COL_X,
  POLICY_FIRST_ROW_Y,
  orderByBarycenter,
  placeEdgeLabels,
  policyCardHeight,
  policyEdgeCurve,
  stackColumn,
  type Rect,
} from '../policyLayout';
import { buildPolicyConnections } from './buildConnections';
import {
  POLICY_HEADER_H,
  POLICY_HEADER_SIZE,
  resolveMatchingPeers,
  splitTargetPort,
  type PolicyDiagramEdgeData,
  type PolicyDiagramNodeData,
  type PolicyLayerFilter,
  type SelectedPolicyInspection,
} from './types';

interface BuildPolicyInput {
  snapshot: TailmeshSnapshot;
  layerFilter: PolicyLayerFilter;
  selectedId: string | null;
  redactHostName: (peerId?: string, rawName?: string) => string;
  redactText: (raw: string) => string;
  onInspect: (id: string, inspection: SelectedPolicyInspection) => void;
}

export function buildPolicyBlueprint({
  snapshot,
  layerFilter,
  selectedId,
  redactHostName,
  redactText,
  onInspect,
}: BuildPolicyInput) {
  const policy = snapshot.policySummary;
  const groups = policy.groups || {};
  const hosts = policy.hosts || {};
  const sshRules = policy.sshRules || [];
  const nodeAttrs = policy.nodeAttrs || [];
  const postures = policy.postures || {};
  const autoApprovers = policy.autoApprovers;

  const nodes: Node[] = [];
  const edges: Edge<PolicyDiagramEdgeData>[] = [];
  const authorityIds = new Set<string>();
  const sourceSelectors = new Set<string>();
  const targetSelectors = new Set<string>();

  Object.entries(policy.tagOwners || {}).forEach(([, owners]) => owners.forEach((o) => authorityIds.add(o)));
  Object.keys(groups).forEach((g) => authorityIds.add(g));
  Object.keys(postures).forEach((p) => authorityIds.add(p));

  if (layerFilter === 'all' || layerFilter === 'acl' || layerFilter === 'grant') {
    for (const r of policy.rules) {
      if (layerFilter === 'acl' && r.ruleType !== 'acl') continue;
      if (layerFilter === 'grant' && r.ruleType !== 'grant') continue;
      r.src.forEach((s) => sourceSelectors.add(s));
      r.dst.forEach((d) => targetSelectors.add(splitTargetPort(d).target));
    }
  }
  if (layerFilter === 'all' || layerFilter === 'ssh') {
    for (const sRule of sshRules) {
      sRule.src.forEach((s) => sourceSelectors.add(s));
      sRule.dst.forEach((d) => targetSelectors.add(d));
    }
  }
  if (layerFilter === 'all' || layerFilter === 'blocked') {
    for (const iso of snapshot.isolationChecks) {
      const peer = snapshot.peers.find((p) => p.nodeId === iso.fromNodeId || p.id === iso.fromNodeId);
      sourceSelectors.add(peer?.tags[0] || peer?.hostName || iso.fromNodeId);
      const matchedHostAlias = Object.entries(hosts).find(([, val]) => val === iso.targetHost || val.includes('/'));
      const dstPeer = snapshot.peers.find((p) => p.tailscaleIp === iso.targetHost || p.nodeId === iso.targetHost);
      targetSelectors.add(dstPeer?.tags[0] || dstPeer?.hostName || matchedHostAlias?.[0] || iso.targetHost);
    }
  }

  const attrByTarget = new Map<string, string[]>();
  for (const na of nodeAttrs) {
    for (const t of na.target) attrByTarget.set(t, [...(attrByTarget.get(t) || []), ...na.attr]);
  }

  const sourceList = Array.from(sourceSelectors);
  const makePeerNames = (sel: string) =>
    resolveMatchingPeers(sel, snapshot.peers, groups, hosts).map((p) =>
      redactHostName(p.nodeId || p.id, p.hostName),
    );

  nodes.push(
    { id: 'hdr:auth', type: 'policyHeader', position: { x: POLICY_COL_X[0], y: 0 }, measured: POLICY_HEADER_SIZE, draggable: false, selectable: false, data: { title: 'Identity & Authority', subtitle: 'Groups · Tag Owners · Postures' } },
    { id: 'hdr:src', type: 'policyHeader', position: { x: POLICY_COL_X[1], y: 0 }, measured: POLICY_HEADER_SIZE, draggable: false, selectable: false, data: { title: 'Source Principals', subtitle: 'Members · Tags · Workloads' } },
    { id: 'hdr:dst', type: 'policyHeader', position: { x: POLICY_COL_X[2], y: 0 }, measured: POLICY_HEADER_SIZE, draggable: false, selectable: false, data: { title: 'Targets & Boundaries', subtitle: 'Services · Hosts · Subnets' } },
  );

  Array.from(authorityIds).forEach((auth) => {
    const id = `auth:${auth}`;
    const isGroup = auth.startsWith('group:');
    const isPosture = auth.startsWith('posture:');
    const ownedTags = Object.entries(policy.tagOwners || {}).filter(([, owners]) => owners.includes(auth)).map(([t]) => t);
    const members = groups[auth] || postures[auth] || [];
    nodes.push({
      id,
      type: 'policyNode',
      position: { x: POLICY_COL_X[0], y: 0 },
      data: {
        column: 'authority',
        kind: isGroup ? 'group' : isPosture ? 'posture' : 'owner',
        title: auth,
        subtitle: isGroup ? `${members.length} member${members.length === 1 ? '' : 's'}` : isPosture ? `${members.length} predicate${members.length === 1 ? '' : 's'}` : 'Authority Principal',
        badges: isGroup || isPosture ? members : ownedTags.map((t) => `owns ${t}`),
        matchedPeers: makePeerNames(auth),
        isSelected: selectedId === id,
        tone: isPosture ? 'amber' : 'lavender',
        onSelect: () =>
          onInspect(id, {
            title: auth,
            subtitle: isGroup ? 'Tailscale Group' : isPosture ? 'Device Posture Policy' : 'Tag / Role Authority',
            kind: 'Authority',
            details: [
              ...members.map((m) => `Member / Rule: ${m}`),
              ...(ownedTags.length > 0 ? [`Owns Tags: ${ownedTags.join(', ')}`] : []),
            ],
            matchedPeers: makePeerNames(auth),
          }),
      },
    });
  });

  sourceList.forEach((src) => {
    const id = `src:${src}`;
    const owners = policy.tagOwners?.[src];
    const matched = makePeerNames(src);
    nodes.push({
      id,
      type: 'policyNode',
      position: { x: POLICY_COL_X[1], y: 0 },
      data: {
        column: 'source',
        kind: 'principal',
        title: src,
        subtitle: owners ? `Owned by ${owners.join(', ')}` : 'Tailnet Principal',
        badges: owners ? owners.map((o) => `owner:${o}`) : [],
        matchedPeers: matched,
        attrs: attrByTarget.get(src),
        isSelected: selectedId === id,
        tone: src.startsWith('tag:') ? 'sky' : 'mint',
        onSelect: () =>
          onInspect(id, {
            title: src,
            subtitle: owners ? `Managed by ${owners.join(', ')}` : 'Source Principal Selector',
            kind: 'Source',
            details: [
              `Evaluated in ${(policy.rules || []).filter((r) => r.src.includes(src)).length} ACL/Grant rules`,
              `Evaluated in ${sshRules.filter((r) => r.src.includes(src)).length} Tailscale SSH rules`,
            ],
            matchedPeers: matched,
          }),
      },
    });
    if (owners && layerFilter === 'all') {
      owners.forEach((owner) => {
        if (!authorityIds.has(owner)) return;
        const eId = `own:auth:${owner}->${id}`;
        edges.push({
          id: eId,
          source: `auth:${owner}`,
          target: id,
          type: 'policyEdge',
          data: {
            edgeKind: 'ownership',
            label: 'owns',
            laneOffset: 0,
            isSelected: selectedId === eId,
            onSelect: () =>
              onInspect(eId, {
                title: `${owner} → ${src}`,
                subtitle: 'Tag Ownership Delegation',
                kind: 'tagOwners',
                details: [`Only ${owner} may attach ${src} onto enrolled nodes.`],
                matchedPeers: matched,
              }),
          },
        });
      });
    }
  });

  Array.from(targetSelectors).forEach((dst) => {
    const id = `dst:${dst}`;
    const matched = makePeerNames(dst);
    const isWildcard = dst === '*' || dst === '*:*';
    const isCidrOrHost = dst in hosts || dst.includes('/') || isWildcard;
    const approvedSubnets = isWildcard
      ? []
      : (snapshot.subnetZones || [])
          .filter((z) => dst === z.cidr || hosts[dst] === z.cidr || matched.some((m) => z.routerName.includes(m)))
          .map((z) => z.cidr);

    nodes.push({
      id,
      type: 'policyNode',
      position: { x: POLICY_COL_X[2], y: 0 },
      data: {
        column: 'target',
        kind: isCidrOrHost ? 'subnet' : 'target',
        title: dst,
        subtitle: isWildcard ? 'Wildcard Tailnet Scope' : hosts[dst] ? `Alias → ${hosts[dst]}` : approvedSubnets.length > 0 ? `Subnet ${approvedSubnets.join(', ')}` : 'Destination Selector',
        badges: [
          ...(hosts[dst] ? [`CIDR ${hosts[dst]}`] : []),
          ...(autoApprovers?.exitNode?.includes(dst) ? ['AutoApprove Exit Node'] : []),
        ],
        matchedPeers: matched,
        attrs: attrByTarget.get(dst),
        isSelected: selectedId === id,
        tone: dst === '*:*' ? 'peach' : isCidrOrHost ? 'amber' : 'sky',
        onSelect: () =>
          onInspect(id, {
            title: dst,
            subtitle: hosts[dst] ? `Host Alias (${hosts[dst]})` : 'Policy Destination Target',
            kind: 'Target',
            details: [
              ...(attrByTarget.get(dst)?.length ? [`NodeAttrs: ${attrByTarget.get(dst)!.join(', ')}`] : []),
              ...(autoApprovers?.exitNode?.includes(dst) ? ['Auto-approved as Tailscale Exit Node'] : []),
            ],
            matchedPeers: matched,
          }),
      },
    });
  });

  const { rawConnections, pipeline } = buildPolicyConnections({ snapshot, layerFilter, hosts, makePeerNames });

  const pairBuckets = new Map<string, typeof rawConnections>();
  for (const c of rawConnections) {
    const k = `${c.srcNode}->${c.dstNode}`;
    pairBuckets.set(k, [...(pairBuckets.get(k) || []), c]);
  }
  for (const bucket of pairBuckets.values()) {
    bucket.forEach((conn, idx) => {
      edges.push({
        id: conn.id,
        source: conn.srcNode,
        target: conn.dstNode,
        type: 'policyEdge',
        data: {
          edgeKind: conn.kind,
          label: redactText(conn.label),
          laneOffset: (idx - (bucket.length - 1) / 2) * 62,
          isSelected: selectedId === conn.id,
          onSelect: () => onInspect(conn.id, conn.inspection),
        },
      });
    });
  }

  const sourceRow = new Map(sourceList.map((src, i) => [`src:${src}`, i]));
  const reachedFrom = new Map<string, number[]>();
  for (const c of rawConnections) {
    const row = sourceRow.get(c.srcNode);
    if (row !== undefined) reachedFrom.set(c.dstNode, [...(reachedFrom.get(c.dstNode) || []), row]);
  }
  const cardsIn = (prefix: string) => nodes.filter((n) => n.id.startsWith(prefix));
  const columns = [
    cardsIn('auth:'),
    cardsIn('src:'),
    orderByBarycenter(cardsIn('dst:'), (n) => reachedFrom.get(n.id) || []),
  ];
  const rects = new Map<string, Rect>();
  columns.forEach((column, col) => {
    const heights = column.map((n) => {
      const d = n.data as PolicyDiagramNodeData;
      return policyCardHeight({ badges: d.badges.length, attrs: Boolean(d.attrs?.length), matched: d.matchedPeers.length > 0 });
    });
    const ys = stackColumn(heights, POLICY_FIRST_ROW_Y);
    column.forEach((n, i) => {
      n.position = { x: POLICY_COL_X[col], y: ys[i] };
      n.measured = { width: POLICY_CARD_W, height: heights[i] };
      rects.set(n.id, { x: n.position.x, y: ys[i], w: POLICY_CARD_W, h: heights[i] });
    });
  });

  const labelRequests = edges.flatMap((e) => {
    const s = rects.get(e.source);
    const t = rects.get(e.target);
    if (!s || !t || !e.data) return [];
    const curve = policyEdgeCurve(s.x + s.w + 4, s.y + s.h / 2, t.x - 4, t.y + t.h / 2, e.data.laneOffset);
    return [{ id: e.id, curve, text: e.data.label }];
  });
  labelRequests.sort((a, b) => b.text.length - a.text.length);
  const obstacles: Rect[] = [...rects.values(), ...POLICY_COL_X.map((x) => ({ x, y: 0, w: POLICY_CARD_W, h: POLICY_HEADER_H }))];
  const labelTs = placeEdgeLabels(labelRequests, obstacles);
  for (const e of edges) if (e.data) e.data.labelT = labelTs.get(e.id);

  const bottom = Math.max(POLICY_HEADER_H, ...[...rects.values()].map((r) => r.y + r.h));
  return {
    rfNodes: nodes,
    rfEdges: edges,
    pipelineItems: pipeline,
    extent: { minX: 0, minY: 0, maxX: POLICY_COL_X[2] + POLICY_CARD_W, maxY: bottom },
  };
}
