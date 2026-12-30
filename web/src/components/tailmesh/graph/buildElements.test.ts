import { describe, expect, it, vi } from 'vitest';
import { getStaticDemoSnapshot } from '../../../utils/staticDemo';
import { layoutMesh } from '../meshLayout';
import { buildGraphEdges, buildGraphNodes } from './buildElements';

describe('graph/buildElements', () => {
  it('builds zone headers, peer nodes, subnet nodes, and canvas spacers, honoring wasJustDragged', () => {
    const snap = getStaticDemoSnapshot();
    const layout = layoutMesh({
      peers: snap.peers,
      subnetZones: snap.subnetZones,
      edges: snap.edges,
      originId: snap.self?.id,
      vertical: false,
      showSubnetZones: true,
      showAclPorts: true,
      showBlocked: true,
      focusPeerId: null,
      focusEdgeId: null,
    });
    const onSelectPeer = vi.fn();
    let dragged = true;
    const nodes = buildGraphNodes({
      layout,
      originId: snap.self?.id,
      selectedPeerId: snap.peers[0].id,
      exposuresByPeerId: new Map(),
      applyOffset: (_id, pos) => ({ x: pos.x + 10, y: pos.y + 5 }),
      wasJustDragged: () => dragged,
      onSelectPeer,
    });

    expect(nodes.some((n) => n.type === 'tailmeshZoneHeader')).toBe(true);
    expect(nodes.some((n) => n.type === 'tailmeshSubnet')).toBe(true);
    expect(nodes.some((n) => n.id === 'spacer-top-left')).toBe(true);
    expect(nodes.some((n) => n.id === 'spacer-bottom-right')).toBe(true);

    const peerNode = nodes.find((n) => n.type === 'tailmeshPeer' && n.id === snap.peers[0].id);
    expect(peerNode).toBeDefined();
    const data = peerNode!.data as { isSelected: boolean; onSelect: (p: unknown) => void };
    expect(data.isSelected).toBe(true);

    data.onSelect(snap.peers[0]);
    expect(onSelectPeer).not.toHaveBeenCalled();

    dragged = false;
    data.onSelect(snap.peers[0]);
    expect(onSelectPeer).toHaveBeenCalledTimes(1);
  });

  it('orders focused and dragged edges on top and dims unrelated edges during drag', () => {
    const snap = getStaticDemoSnapshot();
    const layout = layoutMesh({
      peers: snap.peers,
      subnetZones: snap.subnetZones,
      edges: snap.edges,
      originId: snap.self?.id,
      vertical: false,
      showSubnetZones: true,
      showAclPorts: true,
      showBlocked: true,
      focusPeerId: null,
      focusEdgeId: null,
    });
    const draggedPeer = snap.peers[0].id;
    const edges = buildGraphEdges({
      layout,
      draggingId: draggedPeer,
      movedIds: new Set([draggedPeer]),
      selectedEdgeId: null,
      quietMode: true,
      onSelectEdge: vi.fn(),
    });

    expect(edges.length).toBeGreaterThan(0);
    for (const e of edges) {
      const connected = e.source === draggedPeer || e.target === draggedPeer;
      expect(e.data?.dimmed).toBe(!connected);
      expect(e.data?.focused).toBe(connected);
    }
    // Sorted ascending by zIndex so focused edges render on top.
    for (let i = 1; i < edges.length; i++) {
      expect((edges[i].zIndex ?? 0) >= (edges[i - 1].zIndex ?? 0)).toBe(true);
    }
  });
});
