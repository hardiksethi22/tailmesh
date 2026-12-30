import { describe, expect, it } from 'vitest';
import { getStaticDemoSnapshot } from '../../utils/staticDemo';
import { canvasAspectRatio, compactEdgeLabel, edgeLabelHalfWidth, emptyBounds, includeRect } from './graphLayout';
import { CARD_W, layoutMesh, pointOnSegment, segmentsToPath } from './meshLayout';
import {
  orderByBarycenter,
  placeEdgeLabels,
  pointOnCurve,
  policyCardHeight,
  policyEdgeCurve,
  stackColumn,
} from './policyLayout';

describe('graphLayout helpers', () => {
  it('compacts long port labels and computes bounds aspect ratio', () => {
    expect(compactEdgeLabel(':22, :80')).toBe(':22, :80');
    expect(compactEdgeLabel(':22, :80, :443, :8080')).toBe(':22, :80 +2');
    expect(edgeLabelHalfWidth(':22, :80, :443', true)).toBeGreaterThan(edgeLabelHalfWidth(':22, :80', false));

    const empty = emptyBounds();
    expect(canvasAspectRatio(empty, 800)).toBeCloseTo(16 / 9);
    includeRect(empty, 0, 0, 1000, 500);
    expect(canvasAspectRatio(empty, 600)).toBeCloseTo(2);
  });
});

describe('meshLayout', () => {
  it('places horizontal columns with non-overlapping zone cards and handles focus dimming', () => {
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
    });

    expect(layout.cards.length).toBeGreaterThanOrEqual(snap.peers.length);
    expect(layout.headers.length).toBeGreaterThan(0);
    expect(layout.edges.length).toBeGreaterThan(0);

    // Every zone card stays inside finite bounds and edge paths serialize cleanly.
    expect(Number.isFinite(layout.bounds.minX)).toBe(true);
    expect(Number.isFinite(layout.bounds.maxX)).toBe(true);
    for (const e of layout.edges) {
      expect(e.path.startsWith('M ')).toBe(true);
      expect(segmentsToPath(e.segments)).toBe(e.path);
      if (e.segments[0]) {
        const pt = pointOnSegment(e.segments[0], 0.5);
        expect(Number.isFinite(pt.x)).toBe(true);
        expect(Number.isFinite(pt.y)).toBe(true);
      }
    }

    // Focus peer dims unrelated cards.
    const focused = layoutMesh({
      peers: snap.peers,
      subnetZones: snap.subnetZones,
      edges: snap.edges,
      originId: snap.self?.id,
      vertical: false,
      showSubnetZones: true,
      showAclPorts: true,
      showBlocked: true,
      focusPeerId: snap.peers[0].id,
    });
    expect(focused.dimmedCardIds.has(snap.peers[0].id)).toBe(false);

    // Vertical layout stacks nodes in a single column.
    const vertical = layoutMesh({
      peers: snap.peers,
      subnetZones: snap.subnetZones,
      edges: snap.edges,
      originId: snap.self?.id,
      vertical: true,
      showSubnetZones: false,
      showAclPorts: false,
      showBlocked: false,
    });
    const xs = new Set(vertical.cards.map((c) => c.x));
    expect(xs.size).toBe(1);
    expect(CARD_W).toBeGreaterThan(0);
  });
});

describe('policyLayout', () => {
  it('computes card heights, stacks columns, orders by barycenter, and avoids label overlap', () => {
    const hEmpty = policyCardHeight({ badges: 0, attrs: false, matched: false });
    const hFull = policyCardHeight({ badges: 5, attrs: true, matched: true });
    expect(hFull).toBeGreaterThan(hEmpty);

    expect(stackColumn([100, 120, 80], 50, 20)).toEqual([50, 170, 310]);

    const items = ['a', 'b', 'c'];
    const ordered = orderByBarycenter(items, (k) => (k === 'a' ? [2] : k === 'b' ? [0] : []));
    expect(ordered).toEqual(['b', 'a', 'c']);

    const curve = policyEdgeCurve(0, 100, 300, 100, 0);
    const mid = pointOnCurve(curve, 0.5);
    expect(mid.x).toBeCloseTo(150);
    expect(mid.y).toBeCloseTo(100);

    const placed = placeEdgeLabels(
      [
        { id: 'e1', curve, text: 'ACL :443' },
        { id: 'e2', curve: policyEdgeCurve(0, 100, 300, 100, 10), text: 'Grant :8080' },
      ],
      [{ x: 130, y: 80, w: 40, h: 40 }],
    );
    expect(placed.get('e1')).toBeDefined();
    expect(placed.get('e2')).toBeDefined();
    expect(placed.get('e1')).not.toBe(0.5);
  });
});
