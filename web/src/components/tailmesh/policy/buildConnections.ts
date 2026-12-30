import { formatTailmeshPort, type TailmeshSnapshot } from '../../../types';
import {
  splitTargetPort,
  type PolicyDiagramEdgeData,
  type PolicyLayerFilter,
  type PolicyPipelineItem,
  type SelectedPolicyInspection,
} from './types';

export interface RawPolicyConnection {
  id: string;
  srcNode: string;
  dstNode: string;
  kind: PolicyDiagramEdgeData['edgeKind'];
  label: string;
  inspection: SelectedPolicyInspection;
}

export function buildPolicyConnections(params: {
  snapshot: TailmeshSnapshot;
  layerFilter: PolicyLayerFilter;
  hosts: Record<string, string>;
  makePeerNames: (sel: string) => string[];
}): { rawConnections: RawPolicyConnection[]; pipeline: PolicyPipelineItem[] } {
  const { snapshot, layerFilter, hosts, makePeerNames } = params;
  const policy = snapshot.policySummary;
  const sshRules = policy.sshRules || [];
  const rawConnections: RawPolicyConnection[] = [];
  const pipeline: PolicyPipelineItem[] = [];

  if (layerFilter === 'all' || layerFilter === 'acl' || layerFilter === 'grant') {
    for (const r of policy.rules) {
      if (layerFilter === 'acl' && r.ruleType !== 'acl') continue;
      if (layerFilter === 'grant' && r.ruleType !== 'grant') continue;
      const hasApps = Boolean(r.grantApps && Object.keys(r.grantApps).length > 0);
      const portSummary = r.ports.includes('*')
        ? '*:*'
        : r.ports.length <= 2
          ? r.ports.map(formatTailmeshPort).join(', ')
          : `${formatTailmeshPort(r.ports[0])}, ${formatTailmeshPort(r.ports[1])} +${r.ports.length - 2}`;
      const edgeLabel = r.ruleType === 'grant' ? `Grant ${portSummary}${hasApps ? ' +L7' : ''}` : `ACL ${portSummary}`;

      pipeline.push({
        id: `rule-${r.index}`,
        kind: r.ruleType === 'grant' ? 'grant' : 'acl',
        badge: r.ruleType === 'grant' ? (hasApps ? 'GRANT + L7 APP' : 'GRANT') : 'ACL ACCEPT',
        src: r.src,
        dst: r.dst,
        meta: r.ports.includes('*') ? 'All ports (*:*)' : `Ports ${r.ports.map(formatTailmeshPort).join(', ')}`,
        submeta: hasApps ? `Apps: ${Object.keys(r.grantApps!).join(', ')}` : r.ipProto ? `Proto: ${r.ipProto.join(', ')}` : undefined,
        inspection: {
          title: `${r.ruleType.toUpperCase()} Rule #${r.index + 1}`,
          subtitle: `${r.src.join(', ')} → ${r.dst.join(', ')}`,
          kind: r.ruleType === 'grant' ? 'Tailscale Grant' : 'Tailscale ACL',
          ports: r.ports,
          details: [
            ...(r.srcPosture ? [`Required Posture: ${r.srcPosture.join(', ')}`] : []),
            ...(hasApps ? [`L7 App Capabilities: ${JSON.stringify(r.grantApps)}`] : []),
          ],
        },
      });

      r.src.forEach((s) => {
        r.dst.forEach((rawD) => {
          const { target, ports } = splitTargetPort(rawD);
          const splitPorts = ports.split(',').filter(Boolean);
          const concisePorts =
            ports === '*'
              ? '*:*'
              : splitPorts.length <= 2
                ? splitPorts.map(formatTailmeshPort).join(', ')
                : `${formatTailmeshPort(splitPorts[0])}, ${formatTailmeshPort(splitPorts[1])} +${splitPorts.length - 2}`;
          rawConnections.push({
            id: `e:${r.index}:${s}->${target}`,
            srcNode: `src:${s}`,
            dstNode: `dst:${target}`,
            kind: r.ruleType === 'grant' ? 'grant' : 'acl',
            label: r.ruleType === 'acl' && ports !== '*' ? `ACL ${concisePorts}` : edgeLabel,
            inspection: {
              title: `${r.ruleType.toUpperCase()} Rule #${r.index + 1}`,
              subtitle: `${s} → ${target}`,
              kind: r.ruleType === 'grant' ? 'Grant Rule' : 'ACL Rule',
              ports: r.ports,
              details: [
                `Sources: ${r.src.join(', ')}`,
                `Targets: ${r.dst.join(', ')}`,
                ...(hasApps ? [`L7 Apps: ${JSON.stringify(r.grantApps)}`] : []),
              ],
              matchedPeers: [
                ...makePeerNames(s).map((n) => `src:${n}`),
                ...makePeerNames(target).map((n) => `dst:${n}`),
              ],
            },
          });
        });
      });
    }
  }

  if (layerFilter === 'all' || layerFilter === 'ssh') {
    for (const sRule of sshRules) {
      const edgeKind: PolicyDiagramEdgeData['edgeKind'] = sRule.action === 'check' ? 'ssh-check' : 'ssh-accept';
      const periodLabel = sRule.checkPeriod ? ` (${sRule.checkPeriod})` : '';
      pipeline.push({
        id: `ssh-${sRule.index}`,
        kind: edgeKind,
        badge: sRule.action === 'check' ? `SSH CHECK${periodLabel}` : 'SSH ACCEPT',
        src: sRule.src,
        dst: sRule.dst,
        meta: `Users: ${sRule.users.join(', ')}`,
        submeta: sRule.recorder ? `Session recorder: ${sRule.recorder.join(', ')}` : undefined,
        inspection: {
          title: `Tailscale SSH #${sRule.index + 1} (${sRule.action.toUpperCase()})`,
          subtitle: `${sRule.src.join(', ')} → ${sRule.dst.join(', ')}`,
          kind: 'Tailscale SSH',
          details: [
            `Allowed OS Users: ${sRule.users.join(', ')}`,
            ...(sRule.checkPeriod ? [`Re-auth Check Period: ${sRule.checkPeriod}`] : []),
            ...(sRule.recorder ? [`Recorder Nodes: ${sRule.recorder.join(', ')}`] : []),
          ],
        },
      });
      sRule.src.forEach((s) => {
        sRule.dst.forEach((d) => {
          rawConnections.push({
            id: `ssh:${sRule.index}:${s}->${d}`,
            srcNode: `src:${s}`,
            dstNode: `dst:${d}`,
            kind: edgeKind,
            label: `SSH ${sRule.action}${periodLabel}`,
            inspection: {
              title: `Tailscale SSH (${sRule.action.toUpperCase()})`,
              subtitle: `${s} → ${d}`,
              kind: 'Tailscale SSH Rule',
              details: [
                `Users: ${sRule.users.join(', ')}`,
                ...(sRule.checkPeriod ? [`Check Period: ${sRule.checkPeriod}`] : []),
              ],
            },
          });
        });
      });
    }
  }

  if (layerFilter === 'all' || layerFilter === 'blocked') {
    for (const iso of snapshot.isolationChecks) {
      if (iso.expect !== 'blocked') continue;
      const peer = snapshot.peers.find((p) => p.nodeId === iso.fromNodeId || p.id === iso.fromNodeId);
      const srcTag = peer?.tags[0] || peer?.hostName || iso.fromNodeId;
      const matchedHostAlias = Object.entries(hosts).find(([, val]) => val === iso.targetHost || val.includes('/'));
      const dstPeer = snapshot.peers.find((p) => p.tailscaleIp === iso.targetHost || p.nodeId === iso.targetHost);
      const dstLabel = dstPeer?.tags[0] || dstPeer?.hostName || matchedHostAlias?.[0] || iso.targetHost;
      pipeline.push({
        id: `iso-${iso.id}`,
        kind: 'isolation-blocked',
        badge: `BLOCKED ASSERTION · ${iso.status.toUpperCase()}`,
        src: [srcTag],
        dst: [`${dstLabel}:${iso.port}`],
        meta: iso.detail || `Expected blocked TCP :${iso.port}`,
        submeta: iso.description,
        inspection: {
          title: iso.name,
          subtitle: `Zero-Trust Isolation (${iso.status.toUpperCase()})`,
          kind: 'Expected Isolation',
          ports: [String(iso.port)],
          details: [
            `From: ${peer?.hostName || iso.fromNodeId} → ${iso.targetHost}:${iso.port}`,
            `Expect: ${iso.expect.toUpperCase()}`,
            ...(iso.detail ? [iso.detail] : []),
            ...(iso.description ? [iso.description] : []),
          ],
        },
      });
      rawConnections.push({
        id: `iso:${iso.id}`,
        srcNode: `src:${srcTag}`,
        dstNode: `dst:${dstLabel}`,
        kind: 'isolation-blocked',
        label: `Block :${iso.port} (${iso.status.toUpperCase()})`,
        inspection: {
          title: iso.name,
          subtitle: `Expected Blocked (${iso.status.toUpperCase()})`,
          kind: 'Isolation Boundary',
          ports: [String(iso.port)],
          details: [iso.detail || '', iso.description || ''].filter(Boolean),
        },
      });
    }
  }

  return { rawConnections, pipeline };
}
