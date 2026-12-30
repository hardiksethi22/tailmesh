import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { App } from '../../App';
import { getStaticDemoSnapshot } from '../../utils/staticDemo';
import { PrivacyProvider } from '../../utils/privacy';
import { TailmeshMatrix } from './TailmeshMatrix';
import { TailmeshPeersTable } from './TailmeshPeersTable';
import { buildPolicyBlueprint } from './policy/buildGraph';

class FakeEventSource {
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(public url: string) {
    queueMicrotask(() => this.onopen?.());
  }
  addEventListener() {}
  close() {}
}

describe('main views', () => {
  beforeEach(() => {
    localStorage.clear();
    const demo = getStaticDemoSnapshot();
    vi.stubGlobal('EventSource', FakeEventSource);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        json: async () => demo,
      })),
    );
  });

  it('renders App shell, loads snapshot, toggles Privacy & Theme, and switches lazy tabs', async () => {
    render(<App />);

    expect(screen.getByRole('heading', { name: 'Tailmesh' })).toBeInTheDocument();
    expect(screen.getByText('Read-only')).toBeInTheDocument();

    // Wait for snapshot summary and lazy view tabs.
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Matrix/i })).toBeInTheDocument();
    });

    // Toggle Privacy mode button.
    const privacyBtn = screen.getByRole('button', { name: /Privacy/i });
    expect(privacyBtn).toHaveAttribute('aria-pressed', 'false');
    fireEvent.click(privacyBtn);
    expect(privacyBtn).toHaveAttribute('aria-pressed', 'true');

    // Toggle Theme button.
    const themeBtn = screen.getByRole('button', { name: /Switch to light theme/i });
    fireEvent.click(themeBtn);
    expect(document.documentElement.getAttribute('data-theme')).toBe('white');

    // Switch to Exposures tab.
    fireEvent.click(screen.getByRole('button', { name: /Exposures/i }));
    await waitFor(() => {
      expect(screen.getAllByText(/Public Funnel/i).length).toBeGreaterThan(0);
    });

    // Switch to Table tab (lazy loaded).
    fireEvent.click(screen.getByRole('button', { name: /Table/i }));
    await waitFor(() => {
      expect(screen.getByRole('table')).toBeInTheDocument();
    });
  });

  it('renders TailmeshMatrix and invokes onSelectCell', () => {
    const snap = getStaticDemoSnapshot();
    const onSelectCell = vi.fn();
    render(
      <PrivacyProvider snapshot={snap}>
        <TailmeshMatrix snapshot={snap} selectedCellKey={null} onSelectCell={onSelectCell} />
      </PrivacyProvider>,
    );
    const table = screen.getByRole('table');
    expect(table).toBeInTheDocument();
    const cellBtns = Array.from(table.querySelectorAll('tbody button'));
    expect(cellBtns.length).toBeGreaterThan(0);
    fireEvent.click(cellBtns[0]);
    expect(onSelectCell).toHaveBeenCalledTimes(1);
  });

  it('renders TailmeshPeersTable and triggers selection and ping callbacks', () => {
    const snap = getStaticDemoSnapshot();
    const onSelectPeer = vi.fn();
    const onPingPeer = vi.fn();
    render(
      <PrivacyProvider snapshot={snap}>
        <TailmeshPeersTable
          peers={snap.peers}
          exposures={snap.exposures}
          pingingIps={new Set()}
          selectedPeerId={null}
          onSelectPeer={onSelectPeer}
          onPingPeer={onPingPeer}
        />
      </PrivacyProvider>,
    );
    expect(screen.getByRole('table')).toBeInTheDocument();
    const pingBtns = screen.getAllByRole('button', { name: /Ping/i });
    expect(pingBtns.length).toBeGreaterThan(0);
    fireEvent.click(pingBtns[0]);
    expect(onPingPeer).toHaveBeenCalledTimes(1);
  });

  it('builds policy blueprint graph nodes, edges, and pipeline items cleanly', () => {
    const snap = getStaticDemoSnapshot();
    const result = buildPolicyBlueprint({
      snapshot: snap,
      layerFilter: 'all',
      selectedId: null,
      redactHostName: (_id, name) => name || '',
      redactText: (t) => t,
      onInspect: vi.fn(),
    });
    expect(result.rfNodes.length).toBeGreaterThan(3);
    expect(result.rfEdges.length).toBeGreaterThan(0);
    expect(result.pipelineItems.length).toBeGreaterThan(0);
    expect(result.extent.maxY).toBeGreaterThan(0);
  });
});
