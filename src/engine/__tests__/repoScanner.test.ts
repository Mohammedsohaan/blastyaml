import { describe, expect, it } from 'vitest';
import {
  buildActionSupplyChainXray,
  buildPublicRepoFetchPlan,
  computeRepoSecurityGrade,
  detectCrossWorkflowChains,
  scanRepositoryFiles,
} from '../repoScanner';

describe('repoScanner (whole-repo scan, grading, chains & X-ray)', () => {
  it('computes A+-F security grading boundaries accurately', () => {
    expect(computeRepoSecurityGrade(0, 0, 0)).toEqual({
      grade: 'A+',
      score: 100,
    });
    expect(computeRepoSecurityGrade(2, 0, 0)).toEqual({
      grade: 'A',
      score: 92,
    });
    expect(computeRepoSecurityGrade(2, 0, 1)).toEqual({
      grade: 'B',
      score: 84,
    });
    expect(computeRepoSecurityGrade(2, 1, 1)).toEqual({
      grade: 'C',
      score: 63,
    });
    expect(computeRepoSecurityGrade(3, 2, 0)).toEqual({
      grade: 'D',
      score: 46,
    });
    expect(computeRepoSecurityGrade(5, 4, 1).grade).toBe('F');
  });

  it('detects cross-workflow artifact, cache, and reusable secret inheritance chains', () => {
    const prYaml = `name: PR Build
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
      - uses: actions/upload-artifact@v4
`;
    const releaseYaml = `name: Release Deploy
on:
  workflow_run:
    workflows: [PR Build]
    types: [completed]
jobs:
  ship:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
      - uses: actions/download-artifact@v4
`;
    const callerYaml = `name: Caller
on: push
jobs:
  reuse:
    uses: ./.github/workflows/shared.yml
    secrets: inherit
`;
    const sharedYaml = `name: Shared
on: workflow_call
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`;

    const chains = detectCrossWorkflowChains([
      { path: '.github/workflows/pr.yml', content: prYaml, kind: 'workflow' },
      { path: '.github/workflows/release.yml', content: releaseYaml, kind: 'workflow' },
      { path: '.github/workflows/caller.yml', content: callerYaml, kind: 'workflow' },
      { path: '.github/workflows/shared.yml', content: sharedYaml, kind: 'workflow' },
    ]);

    const kinds = new Set(chains.map((c) => c.kind));
    expect(kinds.has('artifact-poisoning')).toBe(true);
    expect(kinds.has('cache-poisoning')).toBe(true);
    expect(kinds.has('reusable-secret-inheritance')).toBe(true);
  });

  it('builds supply-chain X-ray detecting unpinned actions, local/composite refs, and Docker FROM', () => {
    const wf = `name: XRay
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: docker/login-action@v3
      - uses: $/actions/local-helper
      - uses: docker://alpine:3.19
`;
    const dockerfile = 'FROM node:22-alpine\nRUN echo hi\n';
    const xray = buildActionSupplyChainXray([
      { path: '.github/workflows/ci.yml', content: wf },
      { path: 'Dockerfile', content: dockerfile },
    ]);

    expect(xray.directActions.some((a) => a.ref === 'docker/login-action@v3' && !a.pinned)).toBe(true);
    expect(xray.localAndComposite.some((l) => l.ref === '$/actions/local-helper')).toBe(true);
    expect(xray.dockerFromRefs.some((d) => d.ref === 'node:22-alpine' && !d.pinned)).toBe(true);
    expect(xray.unpinnedRefs.length).toBeGreaterThanOrEqual(3);
  });

  it('scanRepositoryFiles returns aggregated grade, chains, xray, hardened file map, and valid fetch plan', () => {
    const vulnWf = `name: Vuln
on:
  issue_comment:
    types: [created]
permissions:
  contents: write
jobs:
  bot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "\${{ github.event.comment.body }}"
`;
    const scan = scanRepositoryFiles([
      { path: '.github/workflows/bot.yml', content: vulnWf },
      { path: '.vscode/tasks.json', content: '{"runOptions":{"runOn":"folderOpen"}}' },
    ]);

    expect(scan.files).toHaveLength(2);
    expect(scan.totalFindings).toBeGreaterThan(0);
    expect(scan.grade).not.toBe('A+');
    expect(scan.hardenedFiles['.github/workflows/bot.yml']).toContain('contents: read');
    expect(scan.xray.unpinnedRefs.length).toBeGreaterThan(0);

    const plan = buildPublicRepoFetchPlan('acme', 'demo', 'main');
    expect(plan.map((p) => p.path)).toEqual([
      '.github/workflows',
      '.github/dependabot.yml',
      '.github/workflows/actions.lock',
      '.claude/settings.json',
      '.vscode/tasks.json',
      '.cursorrules',
      '.mcp.json',
    ]);
    expect(() => buildPublicRepoFetchPlan('../bad', 'repo')).toThrow();
  });
});
