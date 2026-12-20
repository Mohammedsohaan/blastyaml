import { describe, expect, it } from 'vitest';
import {
  buildParallelStepsGantt,
  computePrSecurityDelta,
  evaluateGateBreaker,
  generateActionsRulesetPolicy,
} from '../polishPackCore';

describe('polishPackCore (Wave 6 Step 6.1)', () => {
  it('evaluateGateBreaker simulates expansion and detects shell markers & always-true gates', () => {
    const res = evaluateGateBreaker(
      '${{ a }} && ${{ b }}',
      'foo"; $(whoami) | cat `id`',
    );
    expect(res.shellInjectionRisk).toBe(true);
    expect(res.alwaysTrueWarning).toBe(true);
    expect(res.detectedMarkers.length).toBeGreaterThanOrEqual(4);
    expect(res.expanded).toContain('$(whoami)');
  });

  it('generateActionsRulesetPolicy builds Ruleset JSON and gh api command', () => {
    const out = generateActionsRulesetPolicy({
      repoFindings: ['BY-001', 'BY-036'],
      mode: 'active',
    });
    expect(out.ruleset.enforcement).toBe('active');
    expect(out.ghApiCommand).toContain('gh api --method POST');
    expect(out.enabledControls).toContain('require-sha-pinning');
    expect(out.enabledControls).toContain('actions-lockfile-enforcement');
  });

  it('computePrSecurityDelta reports net-new rules and added/removed edges', () => {
    const base = `name: CI
on: push
permissions:
  contents: read
concurrency:
  group: ci
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
`;
    const head = `name: CI
on: issue_comment
permissions:
  contents: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "\${{ github.event.comment.body }}"
`;
    const delta = computePrSecurityDelta(base, head);
    expect(delta.netNewRuleIds.length).toBeGreaterThan(0);
    expect(delta.addedEdgeLabels.length).toBeGreaterThan(0);
    expect(delta.removedEdgeLabels.length).toBeGreaterThan(0);
  });

  it('buildParallelStepsGantt flags overlapping secret + untrusted step windows', () => {
    const gantt = buildParallelStepsGantt([
      { id: 's1', name: 'Untrusted PR', startMs: 0, durationMs: 5000, untrusted: true },
      { id: 's2', name: 'Deploy Secret', startMs: 2000, durationMs: 4000, hasSecrets: true },
      { id: 's3', name: 'Clean Lint', startMs: 6500, durationMs: 2000 },
    ]);
    expect(gantt.hasOverlapRisk).toBe(true);
    expect(gantt.totalDurationMs).toBe(8500);
    expect(gantt.lanes.find((l) => l.id === 's1')?.status).toBe('overlap-risk');
    expect(gantt.lanes.find((l) => l.id === 's2')?.status).toBe('overlap-risk');
    expect(gantt.lanes.find((l) => l.id === 's3')?.status).toBe('normal');
  });
});
