import { expect, test } from '@playwright/test';

const SCREENSHOT_DIR = 'screenshots';

test.describe('BlastYAML v3.0 Button-by-Button QA & Visual Audit', () => {
  test('audits / controls, v3 UI panels, offline lock, Ctrl+K, and /workflow benchmarks', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.setViewportSize({ width: 1440, height: 900 });

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const failedResponses: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });
    page.on('response', (res) => {
      if (res.status() >= 400) {
        failedResponses.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. Load / workbench
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(
      page.getByRole('region', { name: 'Defense-in-Depth and Attack Replay' }),
    ).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(600);
    await page.screenshot({ path: `${SCREENSHOT_DIR}/v3-01-workbench.png` });

    // 2. Personas toggle (standard | strict | auditor)
    for (const persona of ['strict', 'auditor', 'standard'] as const) {
      const btn = page.getByRole('button', {
        name: new RegExp(`^${persona}$`, 'i'),
      });
      await expect(btn).toBeVisible();
      await btn.click();
    }

    // 3. 2026 Breach Preset switcher
    const presetSelect = page.getByLabel('Select workflow preset');
    await presetSelect.selectOption('tanstack-cache-oidc');
    await page.waitForTimeout(500);
    await expect(page.getByRole('button', { name: /Play Attack/i })).toBeEnabled();

    // 4. Defense-in-Depth control toggles & Play Attack replay
    const defenseBar = page.getByRole('region', {
      name: 'Defense-in-Depth and Attack Replay',
    });
    await defenseBar.getByRole('button', { name: /YAML Hardening/i }).click();
    await defenseBar.getByRole('button', { name: /Play Attack/i }).click();
    await page.waitForTimeout(500);
    await page.screenshot({ path: `${SCREENSHOT_DIR}/v3-02-breach-replay.png` });
    const resetBtn = defenseBar.getByRole('button', { name: /^Reset$/i });
    if (await resetBtn.isVisible()) {
      await resetBtn.click();
    }

    // 5. What-If attacker toggles
    for (const label of [
      'Stranger Comment',
      'Compromised Action',
      'Stolen PAT',
      'Stranger PR',
    ]) {
      await defenseBar.getByRole('button', { name: new RegExp(label, 'i') }).click();
    }

    // 6. Offline Lock toggle blocks GitHub loader
    const offlineBtn = page.getByRole('button', { name: /offline|locked/i }).first();
    await offlineBtn.click();
    const githubBtn = page.getByRole('button', { name: /github/i }).first();
    if (await githubBtn.isVisible()) {
      await githubBtn.click();
      await expect(page.getByRole('status')).toBeVisible({ timeout: 5_000 });
    }
    await offlineBtn.click();

    // 7. Ctrl+K Command Palette
    await page.keyboard.press('Control+k');
    const paletteInput = page.getByPlaceholder(/Jump to rule/i);
    await expect(paletteInput).toBeVisible({ timeout: 5_000 });
    await paletteInput.fill('BY-001');
    await page.keyboard.press('Escape');
    await expect(paletteInput).not.toBeVisible({ timeout: 5_000 });

    // 8. Visual Exports panel tabs (Split Diff, Heatmap, Share Card)
    await page.getByRole('button', { name: /Insights & Exports/i }).click();
    await page.getByRole('button', { name: /^Split Diff$/i }).click();
    await page.getByRole('button', { name: /^Heatmap$/i }).click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${SCREENSHOT_DIR}/v3-03-exports-heatmap.png` });
    await page.getByRole('button', { name: /^Share Card$/i }).click();
    const [svgDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.SVG Card/i }).click(),
    ]);
    expect(svgDownload.suggestedFilename()).toMatch(/\.svg$/i);

    // 9. v3.0 Toolkit drawer tabs (Repo & SHA, Gate Breaker, SBOM & Ruleset, Dev Toolkit)
    await page.getByRole('button', { name: /v3\.0 Toolkit/i }).click();
    await page.getByRole('button', { name: /^Repo & SHA$/i }).click();
    await page.getByRole('button', { name: /^Gate Breaker$/i }).click();
    await page.getByRole('button', { name: /PoC Preset/i }).click();
    await expect(page.getByText(/SHELL INJECTION RISK/i)).toBeVisible();
    await page.screenshot({ path: `${SCREENSHOT_DIR}/v3-04-toolkit-gate.png` });
    await page.getByRole('button', { name: /^SBOM & Ruleset$/i }).click();
    await expect(page.getByRole('button', { name: /Export CycloneDX/i })).toBeVisible();
    await page.getByRole('button', { name: /^Dev Toolkit$/i }).click();
    await expect(
      page.getByRole('button', { name: /Executive HTML Report/i }),
    ).toBeVisible();

    // 10. /workflow blueprint + Benchmark Table
    await page.goto('/workflow', { waitUntil: 'domcontentloaded' });
    await expect(
      page.getByRole('heading', { name: /v3\.0 Engine Benchmarks/i }),
    ).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(400);
    await page.screenshot({
      path: `${SCREENSHOT_DIR}/v3-05-workflow-benchmarks.png`,
      fullPage: true,
    });

    expect(failedResponses, `Failed HTTP responses: ${failedResponses.join('; ')}`).toEqual([]);
    expect(consoleErrors, `Console errors: ${consoleErrors.join('; ')}`).toEqual([]);
    expect(pageErrors, `Page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });
});
