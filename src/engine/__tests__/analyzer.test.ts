import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { PRESETS_BY_ID, WORKFLOW_PRESETS } from '../../presets';
import { analyzeWorkflow } from '../analyzer';
import { parseWorkflow } from '../parser';

describe('BlastYAML pure engine (M1)', () => {
  describe('Preset detection matrix', () => {
    it('catches Comment2Shell (BY-002, BY-003, BY-004, BY-005)', () => {
      const preset = PRESETS_BY_ID['comment2shell'];
      const result = analyzeWorkflow(preset.yaml);

      const ruleIds = new Set(result.findings.map((f) => f.ruleId));
      for (const expected of preset.expectedRules) {
        expect(ruleIds.has(expected as never)).toBe(true);
      }

      expect(result.summary.blastRadius).toBe('critical');
      expect(result.summary.passed).toBe(false);
      expect(result.attackPaths.length).toBeGreaterThan(0);

      // Re-analyzing the hardened patch should eliminate all findings for Comment2Shell
      const recheck = analyzeWorkflow(result.patch.patchedYaml);
      expect(recheck.workflow.parseErrors).toHaveLength(0);
      expect(recheck.findings).toHaveLength(0);
      expect(recheck.summary.passed).toBe(true);
    });

    it('catches Trivy-Style Tag Hijack (BY-001, BY-003, BY-004, BY-005)', () => {
      const preset = PRESETS_BY_ID['trivy-tag-hijack'];
      const result = analyzeWorkflow(preset.yaml);

      const ruleIds = new Set(result.findings.map((f) => f.ruleId));
      for (const expected of preset.expectedRules) {
        expect(ruleIds.has(expected as never)).toBe(true);
      }

      // Unknown third-party action SHA must NOT be fabricated
      expect(result.patch.skippedFindingIds).toContain('BY-003:scan:1');
      // Known actions/checkout@v4, BY-001, BY-004, BY-005 are patched cleanly
      expect(result.patch.appliedFindingIds).toContain('BY-001:scan:0');
      expect(result.patch.appliedFindingIds).toContain('BY-003:scan:0');
      expect(result.patch.appliedFindingIds).toContain('BY-004:workflow:unset');
      expect(result.patch.appliedFindingIds).toContain('BY-005:scan:0');

      const recheck = analyzeWorkflow(result.patch.patchedYaml);
      expect(recheck.workflow.parseErrors).toHaveLength(0);
      // Only the unknown third-party action SHA remains for manual verification
      expect(recheck.findings.map((f) => f.id)).toEqual(['BY-003:scan:1']);
    });

    it('catches Mutable Tag Drift (BY-003, BY-004, BY-005)', () => {
      const preset = PRESETS_BY_ID['mutable-tag-drift'];
      const result = analyzeWorkflow(preset.yaml);

      const ruleIds = new Set(result.findings.map((f) => f.ruleId));
      for (const expected of preset.expectedRules) {
        expect(ruleIds.has(expected as never)).toBe(true);
      }

      const by003Findings = result.findings.filter((f) => f.ruleId === 'BY-003');
      expect(by003Findings).toHaveLength(3);
      expect(
        by003Findings.some((f) => f.evidence.includes('tj-actions/changed-files@v44')),
      ).toBe(true);
      expect(
        by003Findings.some((f) => f.evidence.includes('actions/setup-node@main')),
      ).toBe(true);
    });

    it('catches AI Triage Agent Prompt-to-Shell Hijack (BY-002..BY-006)', () => {
      const preset = PRESETS_BY_ID['ai-triage-hijack'];
      const result = analyzeWorkflow(preset.yaml);

      const ruleIds = new Set(result.findings.map((f) => f.ruleId));
      for (const expected of preset.expectedRules) {
        expect(ruleIds.has(expected as never)).toBe(true);
      }

      const recheck = analyzeWorkflow(result.patch.patchedYaml);
      expect(recheck.workflow.parseErrors).toHaveLength(0);
      expect(recheck.findings).toHaveLength(0);
      expect(recheck.summary.passed).toBe(true);
    });

    it('reports 0 findings on Hardened Baseline', () => {
      const preset = PRESETS_BY_ID['hardened-baseline'];
      const result = analyzeWorkflow(preset.yaml);

      expect(result.workflow.parseErrors).toHaveLength(0);
      expect(result.findings).toHaveLength(0);
      expect(result.attackPaths).toHaveLength(0);
      expect(result.summary.totalFindings).toBe(0);
      expect(result.summary.riskScore).toBe(0);
      expect(result.summary.blastRadius).toBe('none');
      expect(result.summary.passed).toBe(true);
      expect(result.patch.unifiedDiff).toBe('');
      expect(result.sarif.runs[0].results).toHaveLength(0);
    });

    it('passes Self-Audit This Repo CI preset with multi-job DAG and 0 findings', () => {
      const preset = PRESETS_BY_ID['self-audit-ci'];
      const result = analyzeWorkflow(preset.yaml);

      expect(result.workflow.parseErrors).toHaveLength(0);
      expect(result.findings).toHaveLength(0);
      expect(result.summary.passed).toBe(true);
      expect(result.summary.blastRadius).toBe('none');
      expect(
        result.dag.edges.some(
          (e) =>
            e.type === 'depends_on' &&
            e.source === 'job:quality-and-boundaries' &&
            e.target === 'job:static-export-build',
        ),
      ).toBe(true);
    });

    it('exposes exactly 6 presets', () => {
      expect(WORKFLOW_PRESETS).toHaveLength(6);
    });
  });

  describe('Parser & AST line/column accuracy', () => {
    it('tracks 1-indexed line/col positions for nested ${{ ... }} expressions', () => {
      const yaml = [
        'name: Expr Range Test',
        'on: issue_comment',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  echo:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - name: Print comment',
        '        run: |',
        '          echo "${{ github.event.comment.body }}"',
      ].join('\n');

      const result = analyzeWorkflow(yaml);
      const by002 = result.findings.find((f) => f.ruleId === 'BY-002');
      expect(by002).toBeDefined();
      expect(by002?.range.start.line).toBe(11);
      expect(by002?.range.start.col).toBe(17);
      expect(by002?.evidence).toBe('${{ github.event.comment.body }}');
    });

    it('handles malformed YAML gracefully without throwing', () => {
      const broken = 'name: broken\non: [\n  unclosed: {';
      const parsed = parseWorkflow(broken);
      expect(parsed.parseErrors.length).toBeGreaterThan(0);
      const result = analyzeWorkflow(broken);
      expect(result.workflow.parseErrors.length).toBeGreaterThan(0);
      expect(result.sarif.version).toBe('2.1.0');
    });
  });

  describe('Rule precision & edge cases', () => {
    it('does not trigger BY-001 when pull_request_target checks out default branch', () => {
      const yaml = `name: Safe PRT
on:
  pull_request_target:
    types: [labeled]
permissions:
  contents: read
jobs:
  labeler:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - run: echo "Label updated on base branch"
`;
      const result = analyzeWorkflow(yaml);
      expect(result.findings).toHaveLength(0);
    });

    it('detects BY-006 even when untrusted input is routed via env: into an AI action', () => {
      const yaml = `name: Indirect AI Prompt Injection
on:
  issue_comment:
    types: [created]
permissions:
  contents: read
jobs:
  ai-helper:
    runs-on: ubuntu-latest
    steps:
      - name: Claude Code Action
        uses: anthropics/claude-code-action@1111111111111111111111111111111111111111
        env:
          COMMENT_TEXT: \${{ github.event.comment.body }}
        with:
          direct_prompt: "Resolve request: \${{ env.COMMENT_TEXT }}"
          allowed_tools: "Bash,Edit"
`;
      const result = analyzeWorkflow(yaml);
      const by002 = result.findings.filter((f) => f.ruleId === 'BY-002');
      const by006 = result.findings.filter((f) => f.ruleId === 'BY-006');
      expect(by002).toHaveLength(0);
      expect(by006).toHaveLength(1);
      expect(by006[0].severity).toBe('critical');
    });

    it('does not trigger BY-006 on normal non-AI steps mentioning bash/write in text', () => {
      const yaml = `name: Docs Check
on: pull_request
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - name: Print PR title
        env:
          TITLE: \${{ github.event.pull_request.title }}
        run: echo "Write check for bash docs: $TITLE"
`;
      const result = analyzeWorkflow(yaml);
      expect(result.findings).toHaveLength(0);
    });

    it('detects BY-005 when persist-credentials is true', () => {
      const yaml = `name: Explicit True Persist
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: true
`;
      const result = analyzeWorkflow(yaml);
      expect(result.findings.map((f) => f.ruleId)).toEqual(['BY-005']);

      const recheck = analyzeWorkflow(result.patch.patchedYaml);
      expect(recheck.findings).toHaveLength(0);
    });
  });

  describe('DAG topology, unified diff, and SARIF 2.1.0 output', () => {
    it('builds job dependency edges and taint-marked attack paths', () => {
      const yaml = `name: Multi Job Flow
on: pull_request
permissions:
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo "lint"
  build:
    needs: lint
    runs-on: ubuntu-latest
    steps:
      - run: echo \${{ github.head_ref }}
`;
      const result = analyzeWorkflow(yaml);
      const depEdge = result.dag.edges.find(
        (e) =>
          e.type === 'depends_on' &&
          e.source === 'job:lint' &&
          e.target === 'job:build',
      );
      expect(depEdge).toBeDefined();
      expect(result.attackPaths.length).toBe(1);
      expect(result.attackPaths[0].nodes[0].role).toBe('source');
      expect(
        result.attackPaths[0].nodes[result.attackPaths[0].nodes.length - 1]
          .role,
      ).toBe('sink');
    });

    it('emits valid unified diff and OASIS SARIF 2.1.0 output', () => {
      const preset = PRESETS_BY_ID['comment2shell'];
      const result = analyzeWorkflow(preset.yaml, {
        filename: '.github/workflows/comment2shell.yml',
      });

      expect(result.patch.unifiedDiff).toContain(
        '--- a/.github/workflows/comment2shell.yml',
      );
      expect(result.patch.unifiedDiff).toContain(
        '+++ b/.github/workflows/comment2shell.yml',
      );
      expect(result.patch.unifiedDiff).toContain('@@');

      expect(result.sarif.version).toBe('2.1.0');
      expect(result.sarif.$schema).toContain('sarif-schema-2.1.0.json');
      expect(result.sarif.runs[0].tool.driver.name).toBe('BlastYAML');
      expect(result.sarif.runs[0].tool.driver.rules).toHaveLength(16);
      expect(result.sarif.runs[0].results.length).toBe(result.findings.length);

      for (const res of result.sarif.runs[0].results) {
        const region = res.locations[0].physicalLocation.region;
        expect(region.startLine).toBeGreaterThanOrEqual(1);
        expect(region.startColumn).toBeGreaterThanOrEqual(1);
        expect(
          res.locations[0].physicalLocation.artifactLocation.uri,
        ).toBe('.github/workflows/comment2shell.yml');
      }
    });
  });

  describe('Patcher edge cases & pure TypeScript boundary', () => {
    it('indents - uses: steps cleanly when inserting with: persist-credentials: false', () => {
      const yaml = `name: Dash Line Step
on: push
permissions:
  contents: read
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "ok"
`;
      const result = analyzeWorkflow(yaml);
      const recheck = analyzeWorkflow(result.patch.patchedYaml);
      expect(recheck.workflow.parseErrors).toHaveLength(0);
      expect(recheck.findings).toHaveLength(0);
    });

    it('patches inline flow-style with: and env: maps without producing invalid YAML', () => {
      const yaml = `name: Flow Map Patch Test
on: ['pull_request_target']
permissions:
  contents: read
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with: { ref: '\${{ github.event.pull_request.head.sha }}' }
      - env: { SAFE: '1' }
        run: echo \${{ github.event.pull_request.title }}
`;
      const result = analyzeWorkflow(yaml);
      expect(result.findings.map((f) => f.ruleId)).toEqual(
        expect.arrayContaining(['BY-001', 'BY-002', 'BY-005']),
      );

      const recheck = analyzeWorkflow(result.patch.patchedYaml);
      expect(recheck.workflow.parseErrors).toHaveLength(0);
      expect(recheck.findings).toHaveLength(0);
    });

    it('keeps src/engine/ free of React, Next.js, GSAP, and DOM globals', () => {
      const engineDir = path.resolve(__dirname, '..');
      const engineFiles = fs
        .readdirSync(engineDir)
        .filter((f) => f.endsWith('.ts'));

      for (const file of engineFiles) {
        const content = fs.readFileSync(path.join(engineDir, file), 'utf8');
        expect(content).not.toMatch(/from\s+['"](?:react|next|gsap|@gsap)/);
        expect(content).not.toMatch(/\b(?:window|document)\./);
      }
    });

    it('passes the repository .github/workflows/ci.yml with 0 BlastYAML findings', () => {
      const ciPath = path.resolve(__dirname, '../../../.github/workflows/ci.yml');
      const ciYaml = fs.readFileSync(ciPath, 'utf8');
      const result = analyzeWorkflow(ciYaml, {
        filename: '.github/workflows/ci.yml',
      });

      expect(result.workflow.parseErrors).toHaveLength(0);
      expect(result.findings).toHaveLength(0);
      expect(result.summary.passed).toBe(true);
    });

    it('preserves newline after permissions block when no blank line precedes jobs:', () => {
      const yaml = [
        'name: NoBlankLine',
        'on: issue_comment',
        'permissions:',
        '  contents: write',
        'jobs:',
        '  bot:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
        '      - run: |',
        '          echo "${{ github.event.comment.body }}"',
      ].join('\n');

      const result = analyzeWorkflow(yaml);
      expect(result.findings.map((f) => f.ruleId)).toEqual(
        expect.arrayContaining(['BY-002', 'BY-003', 'BY-004', 'BY-005']),
      );
      expect(result.patch.appliedFindingIds.length).toBeGreaterThanOrEqual(4);
      expect(result.patch.unifiedDiff).not.toBe('');
      expect(result.patch.patchedYaml).toMatch(/contents: read\r?\njobs:/);

      const recheck = analyzeWorkflow(result.patch.patchedYaml);
      expect(recheck.workflow.parseErrors).toHaveLength(0);
      expect(recheck.findings).toHaveLength(0);
    });
  });
});
