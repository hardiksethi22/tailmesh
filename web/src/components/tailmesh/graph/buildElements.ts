import { useMemo } from 'react';
import type { Edge, Node } from '@xyflow/react';
import type { TailmeshEdge, TailmeshExposure, TailmeshPeer, TailmeshSnapshot } from '../../../types';
import type { MeshLayout } from '../meshLayout';
import type { MobileZoneGroup } from './MobilePeerCards';
import { CARD_SIZE, HEADER_SIZE, SPACER_SIZE } from './nodes';
import {
  ZONE_META,
  type MeshEdgeData,
  type PeerNodeData,
  type SubnetNodeData,
  type ZoneHeaderData,
} from './types';

export type AnyGraphNode =
  | Node<PeerNodeData>
  | Node<SubnetNodeData>
  | Node<ZoneHeaderData>
  | Node<Record<string, unknown>>;

export function useGraphDerivedData(
  snapshot: TailmeshSnapshot,
  peers: TailmeshPeer[],
  originId: string | undefined,
  showSubnetZones: boolean,
) {
  const exposuresByPeerId = useMemo(() => {
    const map = new Map<string, TailmeshExposure[]>();
    const seen = new Set<string>();
    const push = (exp: TailmeshExposure) => {
      if (seen.has(exp.id)) return;
      seen.add(exp.id);
      const list = map.get(exp.peerId) ?? [];
      list.push(exp);
      map.set(exp.peerId, list);
    };
    for (const exp of snapshot.exposures || []) push(exp);
    for (const peer of snapshot.peers || []) {
      for (const exp of peer.exposures || []) push(exp);
    }
    return map;
  }, [snapshot.exposures, snapshot.peers]);

  const edgeCountsByPeer = useMemo(() => {
    const map = new Map<string, { direct: number; derp: number; blocked: number }>();
    const bump = (id: string, key: 'direct' | 'derp' | 'blocked') => {
      let row = map.get(id);
      if (!row) {
        row = { direct: 0, derp: 0, blocked: 0 };
        map.set(id, row);
      }
      row[key] += 1;
    };
    for (const e of snapshot.edges) {
      if (e.kind === 'subnet' || e.sourcePeerId === e.targetPeerId) continue;
      if (e.kind === 'isolation-blocked') {
        bump(e.sourcePeerId, 'blocked');
        bump(e.targetPeerId, 'blocked');
      } else if (e.connectionType === 'derp') {
        bump(e.sourcePeerId, 'derp');
      } else {
        bump(e.sourcePeerId, 'direct');
      }
    }
    return map;
  }, [snapshot.edges]);

  const mobileZones = useMemo<MobileZoneGroup[]>(() => {
    const order: TailmeshPeer['zone'][] = ['admin', 'cloud-edge', 'homeserver'];
    const peerIds = new Set(peers.map((p) => p.id));
    return order
      .map((zone) => {
        const zonePeers = peers
          .filter((p) => p.zone === zone)
          .sort((a, b) => {
            if ((a.id === originId) !== (b.id === originId)) return a.id === originId ? -1 : 1;
            if (a.online !== b.online) return a.online ? -1 : 1;
            return a.hostName.localeCompare(b.hostName);
          });
        const subnets = showSubnetZones
          ? snapshot.subnetZones.filter(
              (z) => peerIds.has(z.routerPeerId) && zonePeers.some((p) => p.id === z.routerPeerId),
            )
          : [];
        return {
          zone,
          meta: ZONE_META[zone],
          peers: zonePeers,
          online: zonePeers.filter((p) => p.online).length,
          subnets,
        };
      })
      .filter((g) => g.peers.length > 0);
  }, [originId, peers, showSubnetZones, snapshot.subnetZones]);

  return { exposuresByPeerId, edgeCountsByPeer, mobileZones };
}

export function buildGraphNodes(params: {
  layout: MeshLayout;
  originId?: string;
  selectedPeerId: string | null;
  exposuresByPeerId: Map<string, TailmeshExposure[]>;
  applyOffset: (id: string, base: { x: number; y: number }) => { x: number; y: number };
  wasJustDragged: () => boolean;
  onSelectPeer: (peer: TailmeshPeer) => void;
  onHoverChange?: (peerId: string | null) => void;
}): AnyGraphNode[] {
  const { layout, originId, selectedPeerId, exposuresByPeerId, applyOffset, wasJustDragged, onSelectPeer, onHoverChange } = params;
  const rfNodes: AnyGraphNode[] = [];

  for (const h of layout.headers) {
    rfNodes.push({
      id: h.id,
      type: 'tailmeshZoneHeader',
      position: { x: h.x, y: h.y },
      measured: { width: h.width, height: HEADER_SIZE.height },
      draggable: false,
      selectable: false,
      focusable: false,
      data: {
        title: ZONE_META[h.zone].title,
        width: h.width,
        online: h.online,
        total: h.total,
        toneClass: ZONE_META[h.zone].toneClass,
      },
    });
  }
  for (const c of layout.cards) {
    const dimmed = layout.dimmedCardIds.has(c.id);
    if (c.peer) {
      rfNodes.push({
        id: c.id,
        type: 'tailmeshPeer',
        position: applyOffset(c.id, { x: c.x, y: c.y }),
        measured: CARD_SIZE,
        draggable: true,
        focusable: false,
        data: {
          peer: c.peer,
          exposures: exposuresByPeerId.get(c.peer.id) ?? [],
          isOrigin: c.peer.id === originId,
          isSelected: selectedPeerId === c.peer.id,
          dimmed,
          onSelect: (peer) => {
            if (wasJustDragged()) return;
            onSelectPeer(peer);
          },
          onHoverChange,
        },
      });
    } else if (c.subnet) {
      rfNodes.push({
        id: c.id,
        type: 'tailmeshSubnet',
        position: applyOffset(c.id, { x: c.x, y: c.y }),
        measured: CARD_SIZE,
        draggable: true,
        data: { zone: c.subnet, dimmed },
      });
    }
  }
  if (Number.isFinite(layout.bounds.minX)) {
    const corners = [
      ['spacer-top-left', layout.bounds.minX, layout.bounds.minY],
      ['spacer-bottom-right', layout.bounds.maxX - 1, layout.bounds.maxY - 1],
    ] as const;
    for (const [id, x, y] of corners) {
      rfNodes.push({
        id,
        type: 'tailmeshSpacer',
        position: { x, y },
        measured: SPACER_SIZE,
        draggable: false,
        selectable: false,
        focusable: false,
        data: {},
      });
    }
  }
  return rfNodes;
}

export function buildGraphEdges(params: {
  layout: MeshLayout;
  draggingId: string | null;
  movedIds: Set<string>;
  selectedEdgeId: string | null;
  quietMode: boolean;
  onSelectEdge: (edge: TailmeshEdge) => void;
}): Edge<MeshEdgeData>[] {
  const { layout, draggingId, movedIds, selectedEdgeId, quietMode, onSelectEdge } = params;
  const rfEdges: Edge<MeshEdgeData>[] = layout.edges.map((e) => {
    const isDragConnected =
      Boolean(draggingId) && (e.edge.sourcePeerId === draggingId || e.edge.targetPeerId === draggingId);
    const dimmed = draggingId ? !isDragConnected : e.dimmed;
    const focused = selectedEdgeId === e.id || isDragConnected || e.focused;
    return {
      id: e.id,
      source: e.edge.sourcePeerId,
      target: e.edge.targetPeerId,
      type: 'tailmeshEdge',
      zIndex: focused ? 2 : dimmed ? 0 : e.intraZone ? 0 : 1,
      data: {
        meshEdge: e.edge,
        path: e.path,
        label: e.label,
        intraZone: e.intraZone,
        focused,
        quietMode,
        moved:
          isDragConnected ||
          movedIds.has(e.edge.sourcePeerId) ||
          movedIds.has(e.edge.targetPeerId),
        dimmed,
        dragActive: isDragConnected,
        isSelected: selectedEdgeId === e.id,
        onSelect: onSelectEdge,
      },
    };
  });
  return rfEdges.sort((a, b) => (a.zIndex ?? 0) - (b.zIndex ?? 0));
}
