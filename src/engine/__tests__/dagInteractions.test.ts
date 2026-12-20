import { describe, expect, it } from 'vitest';
import {
  buildAttackReplayFrames,
  computeBlastRadiusFocus,
  evaluateWhatIfReachability,
  traceTaintFlow,
  WHAT_IF_SCENARIOS,
} from '../dagInteractions';

describe('dagInteractions (replay, taint flow, blast-radius focus & what-if)', () => {
  it('buildAttackReplayFrames pulses red when vulnerable and blocks green when hardened', () => {
    const steps = [
      { id: 's1', label: 'Trigger', detail: 'PR opened', severity: 'high' },
      { id: 's2', label: 'Exec', detail: 'Code runs', severity: 'critical' },
      { id: 's3', label: 'Exfil', detail: 'Secret stolen', severity: 'critical' },
    ];

    const vuln = buildAttackReplayFrames(steps, false);
    expect(vuln.hardened).toBe(false);
    expect(vuln.blockedAtIndex).toBeNull();
    expect(vuln.frames.every((f) => f.visualState === 'pulse-red')).toBe(true);
    expect(vuln.frames[2].activeStepIds).toEqual(['s1', 's2', 's3']);

    const safe = buildAttackReplayFrames(steps, true);
    expect(safe.hardened).toBe(true);
    expect(safe.blockedAtIndex).toBe(0);
    expect(safe.frames[0].visualState).toBe('blocked-green');
    expect(safe.frames[1].visualState).toBe('skipped');
    expect(safe.frames[2].visualState).toBe('skipped');
  });

  it('traceTaintFlow finds reachable nodes and edge indices from untrusted input', () => {
    const nodes = [
      { id: 'n1', label: 'pr.title input', line: 3 },
      { id: 'n2', label: 'build step', line: 8 },
      { id: 'n3', label: 'shell sink', line: 12 },
      { id: 'n4', label: 'unrelated job', line: 20 },
    ];
    const edges = [
      { from: 'n1', to: 'n2' },
      { from: 'n2', to: 'n3' },
      { from: 'n4', to: 'n4' },
    ];

    const traced = traceTaintFlow('echo pr.title', nodes, edges, 'pr.title');
    expect(traced.seedNodeIds).toEqual(['n1']);
    expect(traced.reachableNodeIds).toEqual(['n1', 'n2', 'n3']);
    expect(traced.edgeIndices).toEqual([0, 1]);
  });

  it('computeBlastRadiusFocus isolates upstream + downstream and dims unrelated nodes', () => {
    const edges = [
      { from: 'trigger', to: 'job-a' },
      { from: 'job-a', to: 'sink-a' },
      { from: 'other-trigger', to: 'other-job' },
    ];

    const focus = computeBlastRadiusFocus('job-a', edges);
    expect(focus.upstreamNodeIds).toEqual(['trigger']);
    expect(focus.downstreamNodeIds).toEqual(['sink-a']);
    expect(focus.activeNodeIds).toEqual(
      expect.arrayContaining(['trigger', 'job-a', 'sink-a']),
    );
    expect(focus.dimmedNodeIds).toEqual(
      expect.arrayContaining(['other-trigger', 'other-job']),
    );
  });

  it('evaluateWhatIfReachability computes reachable targets for active attacker toggles', () => {
    expect(WHAT_IF_SCENARIOS).toHaveLength(4);

    const active = evaluateWhatIfReachability(
      ['stranger-pr', 'stolen-pat'],
      ['BY-017', 'BY-044'],
    );
    expect(active.matchedRuleIds).toEqual(
      expect.arrayContaining(['BY-017', 'BY-044']),
    );
    expect(active.reachableTargets).toEqual(
      expect.arrayContaining(['secrets', 'caches', 'branches', 'deploys']),
    );

    const none = evaluateWhatIfReachability(['stranger-comment'], ['BY-044']);
    expect(none.matchedRuleIds).toHaveLength(0);
    expect(none.reachableTargets).toHaveLength(0);
  });
});
