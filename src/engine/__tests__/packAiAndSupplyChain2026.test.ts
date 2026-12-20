import { describe, expect, it } from 'vitest';
import { parseWorkflowCst } from '../cstPatcher';
import { runPackAiAndSupplyChain2026 } from '../rules/packAiAndSupplyChain2026';

describe('packAiAndSupplyChain2026 (rules BY-029..BY-039)', () => {
  it('triggers every rule BY-029 through BY-039 at least once', () => {
    const yaml = [
      'name: Release AI Pipeline',
      'on:',
      '  issue_comment:',
      '    types: [created]',
      '  pull_request:',
      '    types: [opened]',
      '  push:',
      '    tags: ["v*"]',
      'jobs:',
      '  deploy:',
      '    if: github.actor == \'dependabot[bot]\'',
      '    runs-on: ubuntu-latest',
      '    cache-mode: write',
      '    steps:',
      '      - uses: actions/create-release@deadbee',
      '      - uses: org/repo/sub-action@v1',
      '      - uses: anthropics/claude-code-action@v1',
      '        env:',
      '          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}',
      '          PR_BODY: ${{ github.event.pull_request.body }}',
      '        with:',
      '          prompt: "Fix: ${{ github.event.comment.body }}"',
      '      - run: |',
      '          eval "$PR_BODY"',
      '          npm install',
      '          echo "post-agent"',
    ].join('\n');

    const { doc } = parseWorkflowCst(yaml);
    const findings = runPackAiAndSupplyChain2026(yaml, doc, {
      filePath: '.github/workflows/release.yml',
    });
    const ruleIds = new Set(findings.map((f) => f.ruleId));

    // BY-034 fires when concurrency is absent; verify BY-039 separately too
    for (const id of [
      'BY-029',
      'BY-030',
      'BY-031',
      'BY-032',
      'BY-033',
      'BY-034',
      'BY-035',
      'BY-036',
      'BY-037',
      'BY-038',
    ] as const) {
      expect(ruleIds.has(id), `Expected ${id}`).toBe(true);
    }

    const cancelYaml = [
      'name: Prod Deploy',
      'on:',
      '  push:',
      '    tags: ["v*"]',
      'concurrency:',
      '  group: deploy',
      '  cancel-in-progress: true',
      'jobs:',
      '  ship:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: echo "deploy"',
    ].join('\n');
    const cancelRes = runPackAiAndSupplyChain2026(
      cancelYaml,
      parseWorkflowCst(cancelYaml).doc,
      { filePath: '.github/workflows/deploy.yml' },
    );
    expect(cancelRes.some((f) => f.ruleId === 'BY-039')).toBe(true);
    expect(cancelRes.some((f) => f.ruleId === 'BY-034')).toBe(false);
  });

  it('suppresses BY-034 when concurrency: is present', () => {
    const yaml = [
      'name: With Concurrency',
      'on: push',
      'concurrency:',
      '  group: ci-${{ github.ref }}',
      '  cancel-in-progress: true',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: npm ci',
    ].join('\n');

    const findings = runPackAiAndSupplyChain2026(yaml, parseWorkflowCst(yaml).doc);
    expect(findings.filter((f) => f.ruleId === 'BY-034')).toHaveLength(0);
  });

  it('suppresses BY-038 when npm ci is used', () => {
    const yaml = [
      'name: Locked Install',
      'on: push',
      'concurrency:',
      '  group: ci',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: npm ci',
    ].join('\n');

    const findings = runPackAiAndSupplyChain2026(yaml, parseWorkflowCst(yaml).doc);
    expect(findings.filter((f) => f.ruleId === 'BY-038')).toHaveLength(0);
  });
});
