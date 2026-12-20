import { describe, expect, it } from 'vitest';
import {
  check2026Deprecations,
  checkActionsLockDrift,
  detectParallelSteps,
  evaluateCacheMode,
  isSelfRepoDollarSyntax,
  MODERN_PERMISSION_SCOPES,
  parseActionsLock,
  validatePermissionScope,
} from '../platform2026';

describe('platform2026 (2025-2026 GitHub Actions platform shifts)', () => {
  it('exposes modern permission scopes and rejects models: write', () => {
    expect(MODERN_PERMISSION_SCOPES.length).toBeGreaterThanOrEqual(16);
    expect(MODERN_PERMISSION_SCOPES).toContain('copilot-requests');
    expect(MODERN_PERMISSION_SCOPES).toContain('artifact-metadata');
    expect(MODERN_PERMISSION_SCOPES).toContain('code-quality');
    expect(validatePermissionScope('contents', 'read')).toBe(true);
    expect(validatePermissionScope('models', 'read')).toBe(true);
    expect(validatePermissionScope('models', 'write')).toBe(false);
    expect(validatePermissionScope('invalid-scope', 'read')).toBe(false);
  });

  it('parses actions.lock safely and identifies drift + all 3 blind spots', () => {
    expect(parseActionsLock('{broken json')).toEqual({});
    const lockMap = parseActionsLock(
      JSON.stringify({
        actions: {
          'actions/checkout': { ref: 'v4', sha: '11bd71901bbe5b1630ceea73d27597364c9af683' },
        },
      }),
    );

    expect(
      checkActionsLockDrift(
        'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
        lockMap,
      ),
    ).toEqual({ locked: true, drift: false });

    expect(
      checkActionsLockDrift('actions/checkout@v3', lockMap),
    ).toEqual({ locked: true, drift: true });

    expect(
      checkActionsLockDrift('docker://alpine:3.19', lockMap).blindSpot,
    ).toBe('docker-image');
    expect(
      checkActionsLockDrift('org/repo/.github/workflows/ci.yml@main', lockMap).blindSpot,
    ).toBe('reusable-workflow');
    expect(
      checkActionsLockDrift('./local-action', lockMap).blindSpot,
    ).toBe('composite-action');
  });

  it('evaluateCacheMode flags write/write-only on privileged triggers as critical', () => {
    expect(evaluateCacheMode('write', 'none', ['pull_request_target'])).toMatchObject({
      effective: 'none',
      risk: 'none',
    });
    expect(evaluateCacheMode('write', undefined, ['pull_request_target'])).toMatchObject({
      effective: 'write',
      risk: 'critical',
    });
    expect(evaluateCacheMode('read', 'write-only', ['workflow_run'])).toMatchObject({
      effective: 'write-only',
      risk: 'critical',
    });
    expect(evaluateCacheMode('read', undefined, ['pull_request'])).toMatchObject({
      effective: 'read',
      risk: 'low',
    });
  });

  it('detects GA July 2026 $/ self-repository syntax', () => {
    expect(isSelfRepoDollarSyntax('$/actions/build')).toBe(true);
    expect(isSelfRepoDollarSyntax('actions/checkout@v4')).toBe(false);
  });

  it('detects parallel step keywords and copilot-setup-steps.yml conflict', () => {
    const res = detectParallelSteps(
      [{ name: 'Run A', parallel: true }, { name: 'Wait', 'wait-all': true }],
      '.github/workflows/copilot-setup-steps.yml',
    );
    expect(res.hasParallel).toBe(true);
    expect(res.parallelKeywordsFound).toEqual(
      expect.arrayContaining(['parallel', 'wait-all']),
    );
    expect(res.copilotSetupConflict).toBe(true);
  });

  it('flags Node 20 runtime, retired runners, dead env flags, legacy majors, and legacy commands', () => {
    const source = [
      'runs:',
      '  using: node20',
      'env:',
      '  ACTIONS_ALLOW_USE_UNSECURE_NODE_VERSION: true',
      'jobs:',
      '  old:',
      '    runs-on: macos-13',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - run: echo "::set-output name=a::1"',
      '      - run: echo "::save-state name=b::2"',
    ].join('\n');

    const codes = new Set(check2026Deprecations(source).map((f) => f.code));
    expect(codes.has('DEP-NODE-RUNTIME')).toBe(true);
    expect(codes.has('DEP-UNSECURE-NODE-FLAG')).toBe(true);
    expect(codes.has('DEP-RUNNER')).toBe(true);
    expect(codes.has('DEP-ACTION-MAJOR')).toBe(true);
    expect(codes.has('DEP-SET-OUTPUT')).toBe(true);
    expect(codes.has('DEP-SAVE-STATE')).toBe(true);
  });
});
