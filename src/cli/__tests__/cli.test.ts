import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { V2_FIXTURES_BY_ID } from '../../presets/fixtures';
import { analyzeWorkflow } from '../../engine/analyzer';
import {
  computeExitCode,
  formatScanOutput,
  mergeSarifLogs,
  parseCliArgs,
  shouldFailOnFindings,
} from '../core';
import { handleMcpJsonRpcRequest, runCli } from '../index';

const tmpDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blastyaml-cli-test-'));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('BlastYAML CLI (Wave 3)', () => {
  it('parses scan flags, defaults, help, and rejects unknown flags', () => {
    expect(parseCliArgs([]).command).toBe('help');
    expect(parseCliArgs(['--version']).command).toBe('version');

    const scan = parseCliArgs([
      'scan',
      'a.yml',
      '--format',
      'sarif',
      '--fail-on',
      'medium',
      '--policy',
      'pol.json',
      '--output',
      'out.sarif',
    ]);
    expect(scan.command).toBe('scan');
    expect(scan.targets).toEqual(['a.yml']);
    expect(scan.format).toBe('sarif');
    expect(scan.failOn).toBe('medium');
    expect(scan.policyPath).toBe('pol.json');
    expect(scan.outputPath).toBe('out.sarif');
    expect(scan.error).toBeUndefined();

    expect(parseCliArgs(['scan', '--format', 'xml']).error).toMatch(/Invalid --format/i);
    expect(parseCliArgs(['scan', '--fail-on', 'severe']).error).toMatch(/Invalid --fail-on/i);
    expect(parseCliArgs(['scan', '--nope']).error).toMatch(/Unknown flag/i);
  });

  it('computes thresholds and exit codes accurately', () => {
    const vuln = analyzeWorkflow(V2_FIXTURES_BY_ID['pwn-request-pr-bot'].yaml);
    const clean = analyzeWorkflow(V2_FIXTURES_BY_ID['hardened-gold-standard'].yaml);

    expect(shouldFailOnFindings(vuln.findings, 'critical')).toBe(true);
    expect(shouldFailOnFindings(vuln.findings, 'none')).toBe(false);
    expect(shouldFailOnFindings(clean.findings, 'low')).toBe(false);

    expect(
      computeExitCode([{ filePath: 'v.yml', result: vuln }], 'high'),
    ).toBe(1);
    expect(
      computeExitCode([{ filePath: 'c.yml', result: clean }], 'low'),
    ).toBe(0);

    const broken = analyzeWorkflow('on: [\n  unclosed: {');
    expect(
      computeExitCode([{ filePath: 'broken.yml', result: broken }], 'none'),
    ).toBe(2);
  });

  it('formats SARIF 2.1.0, Markdown PR comments, and merges multi-file SARIF', () => {
    const vuln = analyzeWorkflow(V2_FIXTURES_BY_ID['legacy-cloud-deploy'].yaml);
    const clean = analyzeWorkflow(V2_FIXTURES_BY_ID['hardened-gold-standard'].yaml);

    const merged = mergeSarifLogs([
      { filePath: 'vuln.yml', result: vuln },
      { filePath: 'clean.yml', result: clean },
    ]);
    expect(merged.version).toBe('2.1.0');
    expect(merged.runs[0].results.length).toBe(vuln.findings.length);

    const md = formatScanOutput([{ filePath: 'vuln.yml', result: vuln }], 'markdown');
    expect(md).toContain('### BlastYAML Security Review');
    expect(md).toContain('| File | Rule | Severity | Location | Finding |');
    expect(md).toContain('BY-016');
  });

  it('runs end-to-end via runCli returning 1 on vulnerable fixture and 0 on hardened fixture', () => {
    const dir = makeTempDir();
    const vulnPath = path.join(dir, 'vuln.yml');
    const cleanPath = path.join(dir, 'clean.yml');
    const sarifOut = path.join(dir, 'report.sarif.json');
    const mdOut = path.join(dir, 'report.md');

    fs.writeFileSync(vulnPath, V2_FIXTURES_BY_ID['pwn-request-pr-bot'].yaml, 'utf8');
    fs.writeFileSync(cleanPath, V2_FIXTURES_BY_ID['hardened-gold-standard'].yaml, 'utf8');

    const vulnExit = runCli([
      'scan',
      vulnPath,
      '--format',
      'sarif',
      '--fail-on',
      'high',
      '--output',
      sarifOut,
    ]);
    expect(vulnExit).toBe(1);
    const sarif = JSON.parse(fs.readFileSync(sarifOut, 'utf8')) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);

    const mdExit = runCli([
      'scan',
      vulnPath,
      '--format',
      'markdown',
      '--fail-on',
      'none',
      '--output',
      mdOut,
    ]);
    expect(mdExit).toBe(0);
    expect(fs.readFileSync(mdOut, 'utf8')).toContain('BY-008');

    const cleanExit = runCli([
      'scan',
      cleanPath,
      '--format',
      'text',
      '--fail-on',
      'low',
      '--output',
      path.join(dir, 'clean.txt'),
    ]);
    expect(cleanExit).toBe(0);

    expect(runCli(['scan', path.join(dir, 'does-not-exist.yml')])).toBe(2);
  });

  it('supports --diff, --no-ignores, stdin - pipe mode, and mcp JSON-RPC dispatch', () => {
    const parsed = parseCliArgs(['scan', '-', '--diff', '--no-ignores']);
    expect(parsed.command).toBe('scan');
    expect(parsed.targets).toEqual(['-']);
    expect(parsed.diff).toBe(true);
    expect(parsed.noIgnores).toBe(true);
    expect(parsed.error).toBeUndefined();

    expect(parseCliArgs(['mcp']).command).toBe('mcp');

    const dir = makeTempDir();
    const diffOut = path.join(dir, 'preview.diff');
    const exit = runCli(
      ['scan', '-', '--diff', '--no-ignores', '--fail-on', 'none', '--output', diffOut],
      V2_FIXTURES_BY_ID['pwn-request-pr-bot'].yaml,
    );
    expect(exit).toBe(0);
    expect(fs.readFileSync(diffOut, 'utf8')).toContain('<stdin:workflow>');

    const listResp = handleMcpJsonRpcRequest({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/list',
    });
    const tools = (listResp.result as { tools: Array<{ name: string }> }).tools;
    expect(tools.map((t) => t.name)).toContain('audit_workflow');
    expect(tools.map((t) => t.name)).toContain('explain_rule');

    const explainResp = handleMcpJsonRpcRequest({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'explain_rule', arguments: { ruleId: 'BY-001' } },
    });
    expect(explainResp.error).toBeUndefined();
    const contentText = (
      explainResp.result as { content: Array<{ text: string }> }
    ).content[0].text;
    expect(contentText).toContain('BY-001');
  });
});
