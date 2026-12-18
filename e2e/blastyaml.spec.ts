import fs from 'node:fs';
import { expect, test } from '@playwright/test';

test.describe('BlastYAML Static Export E2E', () => {
  test('renders / workbench, executes off-thread Web Worker analysis, and pulses DAG', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/');

    await expect(page).toHaveTitle(/BlastYAML/);
    await expect(page.getByText('BLASTYAML').first()).toBeVisible();

    // Wait for initial Comment2Shell Web Worker analysis to finish
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 15_000,
    });

    const summary = page.getByLabel('Finding severity summary');
    await expect(summary).toContainText('CRIT');
    await expect(page.getByText('BY-002').first()).toBeVisible();
    await expect(page.getByText('BY-004').first()).toBeVisible();

    // Verify SVG DAG rendered nodes & tainted pulse edges
    const dagSection = page.getByLabel('Attack path DAG visualization');
    await expect(dagSection.locator('[data-dag-node="true"]').first()).toBeVisible();
    await expect(dagSection.locator('.by-pulse-edge').first()).toBeAttached();

    expect(pageErrors).toEqual([]);
  });

  test('switches presets, applies deterministic hardening patch, and clears findings', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 15_000,
    });

    const presetSelect = page.getByLabel('Select workflow preset');
    await presetSelect.selectOption('trivy-tag-hijack');
    await expect(page.getByText('BY-001').first()).toBeVisible({
      timeout: 10_000,
    });

    await presetSelect.selectOption('comment2shell');
    await expect(page.getByText('BY-002').first()).toBeVisible({
      timeout: 10_000,
    });

    // Inspect deterministic diff in Hardening Drawer
    await page.getByRole('button', { name: /Hardening Diff/i }).click();
    await expect(
      page.getByText('--- a/.github/workflows/workflow.yml'),
    ).toBeVisible();

    await page.getByRole('button', { name: 'Side-by-Side' }).click();
    await expect(page.getByText('Original YAML')).toBeVisible();

    // Apply patch and confirm Web Worker re-analysis passes with 0 findings
    await page.getByRole('button', { name: 'Apply Patch' }).click();
    await expect(page.getByText('HARDENED · 0')).toBeVisible({
      timeout: 10_000,
    });
    await expect(
      page.getByText('0 findings detected. Workflow meets BlastYAML baseline security checks.'),
    ).toBeVisible();
  });

  test('auto-hardens from header and exports valid SARIF 2.1.0 JSON', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 15_000,
    });

    const [download] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: 'Export SARIF' }).click(),
    ]);

    expect(download.suggestedFilename()).toBe('blastyaml-report.sarif.json');
    const downloadPath = await download.path();
    expect(downloadPath).toBeTruthy();

    const sarif = JSON.parse(fs.readFileSync(downloadPath!, 'utf8')) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string } };
        results: unknown[];
      }>;
    };
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('BlastYAML');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);

    await page.getByRole('button', { name: 'Auto-Harden' }).click();
    await expect(page.getByText('HARDENED · 0')).toBeVisible({
      timeout: 10_000,
    });
  });

  test('navigates to /workflow, filters defect ledger, and deep-links to Self-Audit CI', async ({
    page,
  }) => {
    await page.goto('/');
    await page.getByRole('link', { name: '/workflow' }).click();

    await expect(page).toHaveURL(/\/workflow\/?$/);
    await expect(
      page.getByRole('heading', {
        name: /Zero-Backend Static Analysis & Multi-Model Pre-Merge Pipeline/i,
      }),
    ).toBeVisible();

    await expect(page.getByText('1. Multi-Lane AI Routing Architecture')).toBeVisible();
    await expect(page.getByText('2. Enforced Verification Gates')).toBeVisible();
    await expect(page.getByText('4. Real Pre-Merge Defect Ledger')).toBeVisible();

    // Filter verified fixes by milestone
    await page.getByRole('button', { name: 'M2', exact: true }).click();
    await expect(page.getByText('DEF-05')).toBeVisible();
    await expect(page.getByText('DEF-01')).not.toBeVisible();

    // Switch to Rejected Claims view
    await page.getByRole('button', { name: 'ALL', exact: true }).click();
    await page.getByRole('button', { name: /Rejected Claims/i }).click();
    await expect(page.getByText('REJ-01')).toBeVisible();

    // Deep-link into Self-Audit CI preset on /
    await page.getByRole('link', { name: 'Self-Audit CI in Workbench' }).click();
    await expect(page).toHaveURL(/\?preset=self-audit-ci/);
    await expect(page.getByText('HARDENED · 0')).toBeVisible({
      timeout: 15_000,
    });
    await expect(
      page.getByLabel('Select workflow preset'),
    ).toHaveValue('self-audit-ci');
  });

  test('enables HARDENING DIFF and APPLY PATCH immediately after pasting custom YAML without refresh', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 15_000,
    });

    const customYaml = [
      'name: Custom Pasted Workflow',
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

    const editor = page.locator('.cm-content');
    await editor.click();
    await page.keyboard.press('Control+a');
    await page.keyboard.insertText(customYaml);

    await expect(page.getByLabel('Select workflow preset')).toHaveValue(
      'custom',
    );
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 10_000,
    });

    const applyButton = page.getByRole('button', { name: 'Apply Patch' });
    await expect(applyButton).toBeEnabled({ timeout: 10_000 });

    await page.getByRole('button', { name: /Hardening Diff/i }).click();
    await expect(
      page.getByText('--- a/.github/workflows/workflow.yml'),
    ).toBeVisible();
    await expect(page.getByText('+  contents: read')).toBeVisible();

    await applyButton.click();
    await expect(page.getByText('HARDENED · 0')).toBeVisible({
      timeout: 10_000,
    });
  });

  test('shows YAML syntax error state instead of HARDENED · 0 on malformed YAML', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 15_000,
    });

    const editor = page.locator('.cm-content');
    await editor.click();
    await page.keyboard.press('Control+a');
    await page.keyboard.insertText('name: broken\non: [\n  unclosed: {');

    await expect(page.getByText(/YAML ERROR/i).first()).toBeVisible({
      timeout: 10_000,
    });
    await expect(
      page.getByText('Cannot analyze workflow — fix YAML syntax errors first.'),
    ).toBeVisible();
    await expect(page.getByText('HARDENED · 0')).toHaveCount(0);
    await expect(
      page.getByRole('button', { name: 'Apply Patch' }),
    ).toBeDisabled();
  });
});
