import { describe, expect, it } from 'vitest';
import { parseWorkflowCst } from '../cstPatcher';
import {
  buildSecretPermissionMatrix,
  buildSplitDagComparison,
  renderShareCardSvg,
} from '../visualExports';

describe('visualExports (split DAG diff, secret/permission matrix & share card SVG)', () => {
  it('buildSplitDagComparison computes resolved, remaining, introduced rules and score delta', () => {
    const cmp = buildSplitDagComparison(
      ['BY-017', 'BY-025', 'BY-022'],
      ['BY-022', 'BY-038'],
    );

    expect(cmp.resolvedRuleIds).toEqual(['BY-017', 'BY-025']);
    expect(cmp.remainingRuleIds).toEqual(['BY-022']);
    expect(cmp.introducedRuleIds).toEqual(['BY-038']);
    expect(cmp.scoreBefore).toBeGreaterThan(cmp.scoreAfter);
    expect(cmp.riskDeltaPercent).toBeLessThan(0);

    const clean = buildSplitDagComparison([], []);
    expect(clean.scoreBefore).toBe(0);
    expect(clean.scoreAfter).toBe(0);
    expect(clean.riskDeltaPercent).toBe(0);
  });

  it('buildSecretPermissionMatrix extracts job rows, secrets, cache-mode, and permission scopes across files', () => {
    const wf1 = [
      'name: CI',
      'on: pull_request_target',
      'permissions:',
      '  contents: write',
      '  id-token: write',
      'cache-mode: write',
      'jobs:',
      '  deploy:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - env:',
      '          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}',
      '        run: echo ok',
    ].join('\n');

    const wf2 = [
      'name: Reusable Caller',
      'on: push',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  call-shared:',
      '    uses: acme/shared/.github/workflows/ci.yml@main',
      '    secrets: inherit',
    ].join('\n');

    const matrix = buildSecretPermissionMatrix([
      {
        filePath: '.github/workflows/ci.yml',
        source: wf1,
        doc: parseWorkflowCst(wf1).doc,
      },
      {
        filePath: '.github/workflows/caller.yml',
        source: wf2,
        doc: parseWorkflowCst(wf2).doc,
      },
    ]);

    expect(matrix.rows).toHaveLength(2);
    expect(matrix.columns).toContain('secret:NPM_TOKEN');
    expect(matrix.columns).toContain('oidc:id-token');
    expect(matrix.columns).toContain('cache-mode');
    expect(matrix.columns).toContain('contents');
    expect(matrix.columns).toContain('copilot-requests');

    const deployRow = matrix.rows.find((r) => r.jobId === 'deploy')!;
    expect(deployRow.cells['secret:NPM_TOKEN']).toBe('write');
    expect(deployRow.cells['contents']).toBe('critical');
    expect(deployRow.cells['oidc:id-token']).toBe('critical');
    expect(deployRow.cells['cache-mode']).toBe('critical');

    const callerRow = matrix.rows.find((r) => r.jobId === 'call-shared')!;
    expect(callerRow.cells['secret:* (inherit)']).toBe('critical');
    expect(callerRow.cells['contents']).toBe('read');
  });

  it('renderShareCardSvg emits self-contained 1200x630 SVG with title, scores, and resolved count', () => {
    const svg = renderShareCardSvg({
      title: 'TanStack <Cache> & OIDC',
      scoreBefore: 92,
      scoreAfter: 12,
      findingsResolved: 7,
      presetName: 'tanstack-cache-oidc',
    });

    expect(svg.startsWith('<svg ')).toBe(true);
    expect(svg.endsWith('</svg>')).toBe(true);
    expect(svg).toContain('width="1200"');
    expect(svg).toContain('height="630"');
    expect(svg).toContain('TanStack &lt;Cache&gt; &amp; OIDC');
    expect(svg).toContain('>92<');
    expect(svg).toContain('>12<');
    expect(svg).toContain('>7<');
    expect(svg).toContain('tanstack-cache-oidc');
    expect(svg).not.toMatch(/https?:\/\/fonts/i);
  });
});
