import { describe, expect, it } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { buildPrivacyRedactor, classifySyntheticIp, PrivacyProvider, usePrivacy } from './privacy';
import type { TailmeshSnapshot } from '../types';

function makeSecretSnapshot(): TailmeshSnapshot {
  return {
    tailnetName: 'secret-corp.ts.net',
    collectedAt: '2026-12-30T00:00:00Z',
    source: 'local-api',
    warnings: [],
    peers: [
      {
        id: 'mac-alice',
        nodeId: 'nAlice',
        hostName: 'macbook-alice',
        dnsName: 'macbook-alice.secret-corp.ts.net',
        tailscaleIp: '100.71.22.33',
        tailscaleIps: ['100.71.22.33', 'fd7a:115c:a1e0::abcd'],
        os: 'macOS',
        connectionType: 'self',
        userLogin: 'alice.secret@acme.io',
        tags: [],
        advertisedRoutes: [],
        approvedRoutes: [],
        online: true,
        zone: 'admin',
      },
      {
        id: 'prod-nas',
        nodeId: 'nNas',
        hostName: 'prod-nas',
        dnsName: 'prod-nas.secret-corp.ts.net',
        tailscaleIp: '100.88.44.55',
        tailscaleIps: ['100.88.44.55'],
        os: 'linux',
        connectionType: 'derp',
        relay: 'sin',
        curAddr: '8.8.4.4:41641',
        tags: ['tag:storage'],
        advertisedRoutes: ['192.168.42.0/24'],
        approvedRoutes: ['192.168.42.0/24'],
        online: true,
        zone: 'homeserver',
      },
    ],
    subnetZones: [
      {
        id: 'subnet:prod-nas:192.168.42.0/24',
        cidr: '192.168.42.0/24',
        routerPeerId: 'prod-nas',
        routerName: 'prod-nas',
        approved: true,
      },
    ],
    edges: [],
    exposures: [
      {
        id: 'exp-1',
        peerId: 'prod-nas',
        peerName: 'prod-nas',
        kind: 'funnel',
        protocol: 'https',
        hostName: 'public-hook.secret-corp.ts.net',
        port: 443,
        path: '/secret-admin',
        target: 'http://internal-backend.corp.local:8080/private?token=xyz',
        source: 'serve-config',
      },
    ],
    services: [{ name: 'svc:internal-media', addrs: ['100.64.0.200'], ports: ['tcp:443'] }],
    policySummary: {
      loaded: true,
      source: 'local-file',
      groupsCount: 1,
      hostsCount: 0,
      tagOwnersCount: 1,
      aclsCount: 1,
      grantsCount: 0,
      tags: ['tag:storage'],
      tagOwners: { 'tag:storage': ['bob.owner@acme.io'] },
      groups: { 'group:admins': ['alice.secret@acme.io'] },
      rules: [
        {
          index: 0,
          ruleType: 'acl',
          action: 'accept',
          src: ['alice.secret@acme.io'],
          dst: ['tag:storage:443'],
          ports: ['443'],
        },
      ],
      warnings: [],
    },
    reachabilityMatrix: { peerIds: ['mac-alice', 'prod-nas'], cells: [[], []] },
    isolationChecks: [],
  };
}

describe('privacy redaction', () => {
  it('classifies synthetic IPs deterministically and preserves loopback', () => {
    expect(classifySyntheticIp('127.0.0.1')).toBe('127.0.0.1');
    expect(classifySyntheticIp('::1')).toBe('::1');
    expect(classifySyntheticIp('100.71.22.33')).toMatch(/^100\.64\.0\.\d+$/);
    expect(classifySyntheticIp('192.168.10.5')).toMatch(/^192\.0\.2\.\d+$/);
    expect(classifySyntheticIp('8.8.8.8')).toMatch(/^198\.51\.100\.\d+$/);
    expect(classifySyntheticIp('fd7a:115c:a1e0::1234')).toMatch(/^2001:db8::[0-9a-f]+$/);
    expect(classifySyntheticIp('100.71.22.33')).toBe(classifySyntheticIp('100.71.22.33'));
  });

  it('deterministically redacts hostnames, emails, IPs, DERP codes, exposures, and services without leaking originals', () => {
    const snap = makeSecretSnapshot();
    const r1 = buildPrivacyRedactor(snap);
    const r2 = buildPrivacyRedactor(snap);

    const sample = [
      'macbook-alice (macbook-alice.secret-corp.ts.net)',
      'alice.secret@acme.io bob.owner@acme.io',
      '100.71.22.33 100.88.44.55 192.168.42.0/24 8.8.4.4 fd7a:115c:a1e0::abcd',
      'DERP(sin) DERP:sin',
      'public-hook.secret-corp.ts.net /secret-admin',
      'http://internal-backend.corp.local:8080/private?token=xyz',
      'svc:internal-media',
    ].join(' | ');

    const out1 = r1.redactText(sample);
    const out2 = r2.redactText(sample);
    expect(out1).toBe(out2);

    for (const secret of [
      'macbook-alice',
      'prod-nas',
      'secret-corp.ts.net',
      'alice.secret@acme.io',
      'bob.owner@acme.io',
      '100.71.22.33',
      '100.88.44.55',
      '192.168.42.',
      '8.8.4.4',
      'fd7a:115c:a1e0::abcd',
      'DERP(sin)',
      'DERP:sin',
      'public-hook',
      'internal-backend.corp.local',
      '/secret-admin',
      'token=xyz',
      'svc:internal-media',
    ]) {
      expect(out1).not.toContain(secret);
    }

    expect(out1).toContain('example.ts.net');
    expect(out1).toContain('@example.test');
    expect(out1).toContain('DERP(rel)');
    expect(r1.safeHref('https://public-hook.secret-corp.ts.net')).toBe('#redacted');
    expect(r1.redactExposureHost('public-hook.secret-corp.ts.net', 'funnel')).toContain('example.ts.net');
    expect(r1.redactExposurePath('/secret-admin')).toMatch(/^\/app-\d+$/);
    expect(r1.redactExposureTarget('unix:/var/run/secret.sock')).toContain('unix:/run/svc-');

    // Does not mutate input snapshot.
    expect(snap.tailnetName).toBe('secret-corp.ts.net');
    expect(snap.peers[0].hostName).toBe('macbook-alice');
  });

  it('toggles privacy mode via P key shortcut inside PrivacyProvider', () => {
    localStorage.clear();
    const Probe = () => {
      const p = usePrivacy();
      return <span data-testid="state">{p.enabled ? 'on' : 'off'}</span>;
    };
    render(
      <PrivacyProvider snapshot={makeSecretSnapshot()}>
        <Probe />
        <input aria-label="search" />
      </PrivacyProvider>,
    );
    expect(screen.getByTestId('state')).toHaveTextContent('off');
    fireEvent.keyDown(window, { key: 'p' });
    expect(screen.getByTestId('state')).toHaveTextContent('on');
    // Typing 'p' inside an input must NOT toggle privacy mode.
    fireEvent.keyDown(screen.getByLabelText('search'), { key: 'p' });
    expect(screen.getByTestId('state')).toHaveTextContent('on');
    fireEvent.keyDown(window, { key: 'p' });
    expect(screen.getByTestId('state')).toHaveTextContent('off');
  });
});
