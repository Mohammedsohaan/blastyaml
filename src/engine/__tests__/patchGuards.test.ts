import { describe, expect, it } from 'vitest';
import {
  formatEnvVarForShell,
  guardPersistCredentials,
  inferMinimumJobPermissions,
  isIllegalEnvContext,
  preflightValidateYaml,
  resolveEffectiveShell,
} from '../patchGuards';

describe('patchGuards (context-aware guards & preflight validator)', () => {
  it('guardPersistCredentials returns SAFE for read-only jobs and REVIEW for git/claude/write jobs', () => {
    expect(
      guardPersistCredentials(
        [{ uses: 'actions/checkout@v4' }, { run: 'npm test' }],
        { contents: 'read' },
      ),
    ).toBe('SAFE');

    expect(
      guardPersistCredentials([{ run: 'git push origin main' }]),
    ).toBe('REVIEW');
    expect(
      guardPersistCredentials([{ run: 'git submodule update --init' }]),
    ).toBe('REVIEW');
    expect(
      guardPersistCredentials([{ run: 'npx semantic-release' }]),
    ).toBe('REVIEW');
    expect(
      guardPersistCredentials([
        { uses: 'anthropics/claude-code-action@v1' },
      ]),
    ).toBe('REVIEW');
    expect(
      guardPersistCredentials(
        [{ uses: 'actions/checkout@v4' }],
        { contents: 'write' },
      ),
    ).toBe('REVIEW');
  });

  it('resolveEffectiveShell honors precedence, OS defaults, and matrix/unknown handling', () => {
    expect(resolveEffectiveShell('sh', 'bash', 'pwsh', 'windows-latest')).toBe('sh');
    expect(resolveEffectiveShell(undefined, 'PWSH', 'bash', 'ubuntu-latest')).toBe('pwsh');
    expect(resolveEffectiveShell(undefined, undefined, 'bash', 'windows-latest')).toBe('bash');
    expect(resolveEffectiveShell(undefined, undefined, undefined, 'windows-2022')).toBe('pwsh');
    expect(resolveEffectiveShell(undefined, undefined, undefined, 'ubuntu-latest')).toBe('bash');
    expect(resolveEffectiveShell(undefined, undefined, undefined, 'macos-14')).toBe('bash');
    expect(resolveEffectiveShell('${{ matrix.shell }}', 'bash')).toBe('unknown');
    expect(resolveEffectiveShell('fish')).toBe('unknown');
    expect(resolveEffectiveShell(undefined, undefined, undefined, 'self-hosted')).toBe('unknown');
  });

  it('formatEnvVarForShell formats bash, pwsh, cmd, and flags risky bash syntax', () => {
    expect(formatEnvVarForShell('TITLE', 'bash', 'echo "$TITLE"')).toEqual({
      expr: '"${TITLE}"',
      tier: 'SAFE',
    });
    expect(formatEnvVarForShell('TITLE', 'pwsh')).toEqual({
      expr: '$env:TITLE',
      tier: 'SAFE',
    });
    expect(formatEnvVarForShell('TITLE', 'bash', "echo '${{ github.event.issue.title }}'").tier).toBe('REVIEW');
    expect(formatEnvVarForShell('TITLE', 'sh', 'echo {a,b}').tier).toBe('REVIEW');
    expect(formatEnvVarForShell('TITLE', 'cmd')).toEqual({
      expr: '',
      tier: 'REVIEW',
      reason: 'Ambiguous or unsupported shell dialect',
    });
    expect(formatEnvVarForShell('TITLE', 'unknown').tier).toBe('REVIEW');
  });

  it('isIllegalEnvContext flags reusable workflow caller jobs.<id>.with.* paths', () => {
    expect(isIllegalEnvContext('jobs.foo.with.bar')).toBe(true);
    expect(isIllegalEnvContext('jobs.call-build.with.token')).toBe(true);
    expect(isIllegalEnvContext('jobs.build.steps.0.with.ref')).toBe(false);
    expect(isIllegalEnvContext('jobs.build.env.FOO')).toBe(false);
  });

  it('inferMinimumJobPermissions infers minimal scopes and downgrades unknown/reusable jobs', () => {
    expect(
      inferMinimumJobPermissions({
        steps: [
          { uses: 'actions/checkout@v4' },
          { uses: 'github/codeql-action/upload-sarif@v3' },
          { run: 'gh pr comment 1 --body "hi"' },
          { uses: 'aws-actions/configure-aws-credentials@v4' },
        ],
      }),
    ).toEqual({
      permissions: {
        contents: 'read',
        'security-events': 'write',
        'pull-requests': 'write',
        'id-token': 'write',
      },
      tier: 'SAFE',
    });

    expect(
      inferMinimumJobPermissions({
        uses: 'acme/reusable/.github/workflows/build.yml@main',
      }).tier,
    ).toBe('REVIEW');

    expect(
      inferMinimumJobPermissions({
        steps: [{ uses: 'some-vendor/custom-action@v1' }],
      }).tier,
    ).toBe('REVIEW');
  });

  it('preflightValidateYaml catches syntax errors, duplicate case-insensitive job IDs, and checkout typos', () => {
    const valid = preflightValidateYaml(
      'name: OK\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 1\n          persist-credentials: false\n',
    );
    expect(valid.valid).toBe(true);
    expect(valid.errors).toHaveLength(0);

    const dupJobs = preflightValidateYaml(
      'name: Dup\non: push\njobs:\n  Build:\n    runs-on: ubuntu-latest\n  build:\n    runs-on: ubuntu-latest\n',
    );
    expect(dupJobs.valid).toBe(false);
    expect(dupJobs.errors.some((e) => /duplicate case-insensitive/i.test(e))).toBe(true);

    const typos = preflightValidateYaml(
      'name: Typo\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          fetch-depht: 1\n          persist-credential: false\n',
    );
    expect(typos.valid).toBe(false);
    expect(typos.errors.some((e) => e.includes('fetch-depht'))).toBe(true);
    expect(typos.errors.some((e) => e.includes('persist-credential'))).toBe(true);

    const syntaxErr = preflightValidateYaml('on: [\n  broken');
    expect(syntaxErr.valid).toBe(false);
    expect(syntaxErr.errors.length).toBeGreaterThan(0);
  });
});
