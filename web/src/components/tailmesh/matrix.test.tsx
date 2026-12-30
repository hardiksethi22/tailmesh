import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { TailmeshSnapshot } from '../../types';
import { getStaticDemoSnapshot } from '../../utils/staticDemo';
import { PrivacyProvider } from '../../utils/privacy';
import { TailmeshMatrix } from './TailmeshMatrix';

function makeCustomSnapshot(): TailmeshSnapshot {
  const base = getStaticDemoSnapshot();
  const [p1, p2, p3] = base.peers;
  return {
    ...base,
    peers: [p1, p2, p3],
    reachabilityMatrix: {
      peerIds: [p1.id, p2.id, p3.id],
      cells: [
        [
          { srcPeerId: p1.id, dstPeerId: p1.id, access: 'self', ports: [], ruleTypes: [], matchingRules: [], isolationChecks: [], verification: 'hujson-estimate' },
          {
            srcPeerId: p1.id,
            dstPeerId: p2.id,
            access: 'scoped',
            ports: ['tcp:443', 'tcp:8443', 'tcp:9090'],
            ruleTypes: ['grant'],
            matchingRules: [],
            isolationChecks: [{ id: 'iso-fail', name: 'No admin', fromNodeId: p1.id, targetHost: p2.tailscaleIp, port: 443, expect: 'blocked', status: 'fail' }],
            conditional: true,
            conditions: ['posture:managed'],
            via: ['tag:router'],
            verification: 'drift',
            drift: 'PacketFilter allows :443',
          },
          {
            srcPeerId: p1.id,
            dstPeerId: p3.id,
            access: 'unknown',
            ports: [],
            ruleTypes: [],
            matchingRules: [],
            isolationChecks: [],
            verification: 'unverified',
            verificationDetail: 'unmodeled ipset:corp',
          },
        ],
        [
          {
            srcPeerId: p2.id,
            dstPeerId: p1.id,
            access: 'full',
            ports: ['*'],
            ruleTypes: ['acl'],
            matchingRules: [],
            isolationChecks: [{ id: 'iso-ok', name: 'OK', fromNodeId: p2.id, targetHost: p1.tailscaleIp, port: 22, expect: 'allowed', status: 'pass' }],
            verification: 'acl-preview',
          },
          { srcPeerId: p2.id, dstPeerId: p2.id, access: 'self', ports: [], ruleTypes: [], matchingRules: [], isolationChecks: [], verification: 'hujson-estimate' },
          {
            srcPeerId: p2.id,
            dstPeerId: p3.id,
            access: 'denied',
            ports: [],
            ruleTypes: [],
            matchingRules: [],
            isolationChecks: [],
            verification: 'packet-filter',
          },
        ],
        [
          { srcPeerId: p3.id, dstPeerId: p1.id, access: 'denied', ports: [], ruleTypes: [], matchingRules: [], isolationChecks: [], verification: 'hujson-estimate' },
          { srcPeerId: p3.id, dstPeerId: p2.id, access: 'denied', ports: [], ruleTypes: [], matchingRules: [], isolationChecks: [], verification: 'hujson-estimate' },
          { srcPeerId: p3.id, dstPeerId: p3.id, access: 'self', ports: [], ruleTypes: [], matchingRules: [], isolationChecks: [], verification: 'hujson-estimate' },
        ],
      ],
    },
  };
}

describe('TailmeshMatrix', () => {
  it('renders empty state when no peers exist', () => {
    const base = getStaticDemoSnapshot();
    const empty: TailmeshSnapshot = { ...base, peers: [], reachabilityMatrix: { peerIds: [], cells: [] } };
    render(
      <PrivacyProvider snapshot={empty}>
        <TailmeshMatrix snapshot={empty} selectedCellKey={null} onSelectCell={vi.fn()} />
      </PrivacyProvider>,
    );
    expect(screen.getByText('No peers available to build reachability matrix.')).toBeInTheDocument();
  });

  it('renders drift, unverified, conditional, via, and isolation markers and filters mobile cards', () => {
    const snap = makeCustomSnapshot();
    const onSelectCell = vi.fn();
    render(
      <PrivacyProvider snapshot={snap}>
        <TailmeshMatrix snapshot={snap} selectedCellKey={`${snap.peers[0].id}->${snap.peers[1].id}`} onSelectCell={onSelectCell} />
      </PrivacyProvider>,
    );

    // Desktop matrix contains drift, unverified, conditional, via, and isolation status text.
    expect(screen.getAllByText(/via tag:router/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Unknown/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/isolation check failed/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/isolation probe verified/i).length).toBeGreaterThan(0);

    // Mobile filter pills appear when drift is present.
    const driftFilter = screen.getByRole('button', { name: 'Drift' });
    fireEvent.click(driftFilter);
    expect(driftFilter).toHaveAttribute('aria-pressed', 'true');

    const conditionalFilter = screen.getByRole('button', { name: 'Conditional' });
    fireEvent.click(conditionalFilter);
    expect(conditionalFilter).toHaveAttribute('aria-pressed', 'true');

    const allowedFilter = screen.getByRole('button', { name: 'Allowed' });
    fireEvent.click(allowedFilter);
    expect(allowedFilter).toHaveAttribute('aria-pressed', 'true');

    const table = screen.getByRole('table');
    const firstBtn = table.querySelector('tbody button');
    expect(firstBtn).not.toBeNull();
    fireEvent.click(firstBtn!);
    expect(onSelectCell).toHaveBeenCalledTimes(1);
    expect(onSelectCell.mock.calls[0][0].verification).toBe('drift');
  });

  it('hides Drift filter pill when no drift cell exists', () => {
    const snap = makeCustomSnapshot();
    snap.reachabilityMatrix.cells[0][1].verification = 'hujson-estimate';
    snap.reachabilityMatrix.cells[0][1].drift = undefined;
    render(
      <PrivacyProvider snapshot={snap}>
        <TailmeshMatrix snapshot={snap} selectedCellKey={null} onSelectCell={vi.fn()} />
      </PrivacyProvider>,
    );
    expect(screen.queryByRole('button', { name: 'Drift' })).toBeNull();
  });
});
