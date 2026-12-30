import { describe, expect, it } from 'vitest';
import { getStaticDemoSnapshot } from '../../../utils/staticDemo';
import { buildPolicyConnections } from './buildConnections';

describe('policy/buildConnections', () => {
  it('filters rules accurately across acl, grant, ssh, blocked, and all layers', () => {
    const snap = getStaticDemoSnapshot();
    snap.policySummary.sshRules = [
      { index: 0, action: 'check', src: ['autogroup:member'], dst: ['tag:server'], users: ['root'], checkPeriod: '12h' },
    ];
    snap.policySummary.rules.push({
      index: 99,
      ruleType: 'grant',
      action: 'accept',
      src: ['alice@example.com'],
      dst: ['tag:server'],
      ports: ['tcp:443'],
      grantApps: { 'example.com/cap/admin': [{}] },
    });

    const opts = {
      snapshot: snap,
      hosts: snap.policySummary.hosts ?? {},
      makePeerNames: (sel: string) => [sel],
    };

    const aclOnly = buildPolicyConnections({ ...opts, layerFilter: 'acl' });
    expect(aclOnly.pipeline.length).toBeGreaterThan(0);
    expect(aclOnly.pipeline.every((p) => p.kind === 'acl')).toBe(true);

    const grantOnly = buildPolicyConnections({ ...opts, layerFilter: 'grant' });
    expect(grantOnly.pipeline.some((p) => p.badge === 'GRANT + L7 APP')).toBe(true);
    expect(grantOnly.pipeline.every((p) => p.kind === 'grant')).toBe(true);

    const sshOnly = buildPolicyConnections({ ...opts, layerFilter: 'ssh' });
    expect(sshOnly.pipeline).toHaveLength(1);
    expect(sshOnly.pipeline[0].badge).toContain('SSH CHECK');

    const blockedOnly = buildPolicyConnections({ ...opts, layerFilter: 'blocked' });
    expect(blockedOnly.pipeline.length).toBeGreaterThan(0);
    expect(blockedOnly.pipeline.every((p) => p.kind === 'isolation-blocked')).toBe(true);
  });
});
