import { describe, expect, it } from 'vitest';
import {
  handleMcpToolCall,
  inferStdinFileType,
  isPathAllowed,
  MCP_TOOLS,
} from '../mcpServer';

describe('mcpServer (pure TS stdio MCP handler & stdin inference)', () => {
  it('exposes all 4 MCP tool definitions', () => {
    expect(MCP_TOOLS.map((t) => t.name)).toEqual([
      'audit_workflow',
      'audit_repo',
      'explain_rule',
      'preview_patch',
    ]);
  });

  it('inferStdinFileType detects workflow, action, dependabot, and unknown', () => {
    expect(
      inferStdinFileType('name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n'),
    ).toBe('workflow');
    expect(
      inferStdinFileType('name: My Action\ndescription: demo\nruns:\n  using: node24\n  main: index.js\n'),
    ).toBe('action');
    expect(
      inferStdinFileType('version: 2\nupdates:\n  - package-ecosystem: npm\n'),
    ).toBe('dependabot');
    expect(inferStdinFileType('hello: world\n')).toBe('unknown');
    expect(inferStdinFileType('')).toBe('unknown');
  });

  it('isPathAllowed blocks ../ traversal and permits paths inside allowedRoots', () => {
    expect(
      isPathAllowed('M:\\repo\\.github\\workflows\\ci.yml', ['M:\\repo']),
    ).toBe(true);
    expect(
      isPathAllowed('/workspace/.github/workflows/ci.yml', ['/workspace']),
    ).toBe(true);
    expect(
      isPathAllowed('/workspace/../etc/passwd', ['/workspace']),
    ).toBe(false);
    expect(
      isPathAllowed('/other/file.yml', ['/workspace']),
    ).toBe(false);
  });

  it('dispatches all 4 MCP tools cleanly and rejects unknown tools', () => {
    const wf = `name: Demo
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

    const auditWf = handleMcpToolCall('audit_workflow', { yaml: wf });
    expect(auditWf.ok).toBe(true);
    expect((auditWf.data as { totalFindings: number }).totalFindings).toBeGreaterThan(0);

    const blockedRepo = handleMcpToolCall(
      'audit_repo',
      { files: [{ path: '/workspace/../secret.yml', content: wf }] },
      { allowedRoots: ['/workspace'] },
    );
    expect(blockedRepo.ok).toBe(false);
    expect(blockedRepo.error).toMatch(/outside allowedRoots/i);

    const allowedRepo = handleMcpToolCall(
      'audit_repo',
      { files: [{ path: '/workspace/.github/workflows/bot.yml', content: wf }] },
      { allowedRoots: ['/workspace'] },
    );
    expect(allowedRepo.ok).toBe(true);

    const explained = handleMcpToolCall('explain_rule', { ruleId: 'BY-017' });
    expect(explained.ok).toBe(true);
    expect(explained.data).toMatchObject({
      id: 'BY-017',
      severity: 'critical',
    });

    const preview = handleMcpToolCall('preview_patch', {
      yaml: wf,
      filePath: '.github/workflows/bot.yml',
    });
    expect(preview.ok).toBe(true);
    expect((preview.data as { readOnly: boolean }).readOnly).toBe(false);
    expect((preview.data as { unifiedDiff: string }).unifiedDiff).toContain('--- a/');

    const unknown = handleMcpToolCall('nonexistent_tool', {});
    expect(unknown.ok).toBe(false);
    expect(unknown.error).toMatch(/Unknown MCP tool/i);
  });
});
