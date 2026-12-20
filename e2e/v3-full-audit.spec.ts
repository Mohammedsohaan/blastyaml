import { expect, test } from '@playwright/test';

const SCREENSHOT_DIR = 'screenshots';

const BREACH_PRESET_IDS = [
  'tanstack-cache-oidc',
  'hackerbot-claw',
  'asyncapi-pwn-request',
  'clinejection',
  'ghostaction-ai-hulud',
] as const;

test.describe('BlastYAML v3.0.1 Full A-to-Z Pre-Launch QA Audit', () => {
  test('desktop 1440x900: full button-by-button audit + overflow + /workflow', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.setViewportSize({ width: 1440, height: 900 });

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const failedResponses: string[] = [];

    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('pageerror', (e) => pageErrors.push(e.message));
    page.on('response', (r) => {
      if (r.status() >= 400) failedResponses.push(`${r.status()} ${r.url()}`);
    });

    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(
      page.getByRole('region', { name: 'Defense-in-Depth and Attack Replay' }),
    ).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(400);

    const desktopOverflow = await page.evaluate(
      () => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }),
    );
    await page.screenshot({ path: `${SCREENSHOT_DIR}/audit-desktop-home.png` });

    // Personas
    for (const p of ['strict', 'auditor', 'standard'] as const) {
      await page.getByRole('button', { name: new RegExp(`^${p}$`, 'i') }).click();
    }

    // All 5 2026 Breach Presets
    const presetSelect = page.getByLabel('Select workflow preset');
    for (const id of BREACH_PRESET_IDS) {
      await presetSelect.selectOption(id);
      await page.waitForTimeout(150);
    }

    // Offline Lock blocks GitHub Loader
    const offlineBtn = page.getByRole('button', { name: /offline|locked/i }).first();
    await offlineBtn.click();
    await page.getByRole('button', { name: /github/i }).first().click();
    await expect(page.getByRole('status')).toBeVisible({ timeout: 5_000 });
    await offlineBtn.click();

    // Ctrl+K Command Palette (filter BY-065, click, Escape)
    await page.keyboard.press('Control+k');
    const paletteInput = page.getByPlaceholder(/Jump to rule/i);
    await expect(paletteInput).toBeVisible({ timeout: 5_000 });
    await paletteInput.fill('BY-065');
    const by065 = page.getByRole('button', { name: /BY-065/i }).first();
    if (await by065.isVisible()) {
      await by065.click();
    }
    await page.keyboard.press('Escape');
    await expect(paletteInput).not.toBeVisible({ timeout: 5_000 });

    // Defense-in-Depth bar + Play Attack + all 4 What-If toggles
    const defenseBar = page.getByRole('region', {
      name: 'Defense-in-Depth and Attack Replay',
    });
    for (const ctrl of [
      'YAML Hardening',
      'Org Rulesets',
      'Actions Lockfile',
      'OIDC',
      'Egress Firewall',
    ]) {
      await defenseBar.getByRole('button', { name: new RegExp(ctrl, 'i') }).click();
    }
    await defenseBar.getByRole('button', { name: /Play Attack/i }).click();
    await page.waitForTimeout(300);
    const resetBtn = defenseBar.getByRole('button', { name: /^Reset$/i });
    if (await resetBtn.isVisible()) await resetBtn.click();

    for (const w of [
      'Stranger Comment',
      'Compromised Action',
      'Stolen PAT',
      'Stranger PR',
    ]) {
      await defenseBar.getByRole('button', { name: new RegExp(w, 'i') }).click();
    }

    // VisualExportsPanel tabs + SVG download
    await page.getByRole('button', { name: /Insights & Exports/i }).click();
    await page.getByRole('button', { name: /^Split Diff$/i }).click();
    await page.getByRole('button', { name: /^Heatmap$/i }).click();
    await page.getByRole('button', { name: /^Share Card$/i }).click();
    const [svgDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.SVG Card/i }).click(),
    ]);
    expect(svgDownload.suggestedFilename()).toMatch(/\.svg$/i);
    await page.screenshot({ path: `${SCREENSHOT_DIR}/audit-desktop-exports.png` });

    // ToolkitAndPolishDrawer all 4 tabs + downloads
    await page.getByRole('button', { name: /v3\.0 Toolkit/i }).click();
    await page.getByRole('button', { name: /^Repo & SHA$/i }).click();
    await page.getByRole('button', { name: /^Gate Breaker$/i }).click();
    await page.getByRole('button', { name: /PoC Preset/i }).click();
    await expect(page.getByText(/SHELL INJECTION RISK/i)).toBeVisible();
    await page.getByRole('button', { name: /^SBOM & Ruleset$/i }).click();
    await expect(page.getByRole('button', { name: /Export CycloneDX/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /Export SPDX/i })).toBeVisible();
    await page.getByRole('button', { name: /^Dev Toolkit$/i }).click();
    await expect(page.getByRole('button', { name: /Download SKILL\.md/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /Executive HTML Report/i })).toBeVisible();
    await page.screenshot({ path: `${SCREENSHOT_DIR}/audit-desktop-toolkit.png` });

    // HardeningDrawer attack proof details
    const attackProofSummary = page.locator('details summary', { hasText: /Attack Proof/i }).first();
    if (await attackProofSummary.isVisible()) {
      await attackProofSummary.click();
    }

    // /workflow benchmark table + overflow
    await page.goto('/workflow', { waitUntil: 'domcontentloaded' });
    await expect(
      page.getByRole('heading', { name: /v3\.0 Engine Benchmarks/i }),
    ).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(300);
    const wfOverflow = await page.evaluate(
      () => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }),
    );
    await page.screenshot({
      path: `${SCREENSHOT_DIR}/audit-desktop-workflow.png`,
      fullPage: true,
    });

    expect(
      desktopOverflow.scrollWidth,
      `Desktop / horizontal overflow: scrollWidth=${desktopOverflow.scrollWidth} > innerWidth=${desktopOverflow.innerWidth}`,
    ).toBeLessThanOrEqual(desktopOverflow.innerWidth);
    expect(
      wfOverflow.scrollWidth,
      `Desktop /workflow horizontal overflow: scrollWidth=${wfOverflow.scrollWidth} > innerWidth=${wfOverflow.innerWidth}`,
    ).toBeLessThanOrEqual(wfOverflow.innerWidth);
    expect(failedResponses, `Failed HTTP responses: ${failedResponses.join('; ')}`).toEqual([]);
    expect(consoleErrors, `Console errors: ${consoleErrors.join('; ')}`).toEqual([]);
    expect(pageErrors, `Page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });

  test('mobile 390x844: overflow and error check on / and /workflow', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const failedResponses: string[] = [];

    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('pageerror', (e) => pageErrors.push(e.message));
    page.on('response', (r) => {
      if (r.status() >= 400) failedResponses.push(`${r.status()} ${r.url()}`);
    });

    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(500);
    const homeOverflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    await page.screenshot({ path: `${SCREENSHOT_DIR}/audit-mobile-home.png` });

    await page.goto('/workflow', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(400);
    const wfOverflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    await page.screenshot({
      path: `${SCREENSHOT_DIR}/audit-mobile-workflow.png`,
      fullPage: true,
    });

    expect(
      homeOverflow.scrollWidth,
      `Mobile / overflow: scrollWidth=${homeOverflow.scrollWidth} > innerWidth=${homeOverflow.innerWidth}`,
    ).toBeLessThanOrEqual(homeOverflow.innerWidth);
    expect(
      wfOverflow.scrollWidth,
      `Mobile /workflow overflow: scrollWidth=${wfOverflow.scrollWidth} > innerWidth=${wfOverflow.innerWidth}`,
    ).toBeLessThanOrEqual(wfOverflow.innerWidth);
    expect(failedResponses, `Failed HTTP responses: ${failedResponses.join('; ')}`).toEqual([]);
    expect(consoleErrors, `Console errors: ${consoleErrors.join('; ')}`).toEqual([]);
    expect(pageErrors, `Page errors: ${pageErrors.join('; ')}`).toEqual([]);
  });
});
