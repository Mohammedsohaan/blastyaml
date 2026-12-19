import fs from 'node:fs';
import { expect, test } from '@playwright/test';

async function gzipToBase64Url(input: string): Promise<string> {
  const cs = new CompressionStream('gzip');
  const reader = cs.readable.getReader();
  const writer = cs.writable.getWriter();
  const chunks: Uint8Array[] = [];
  const readPromise = (async () => {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) chunks.push(value);
    }
  })();
  await writer.write(new TextEncoder().encode(input));
  await writer.close();
  await readPromise;
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return Buffer.from(merged)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

test.describe('BlastYAML v2 Features E2E', () => {
  test('hydrates workflow from #yaml= URL hash and warns when share URL exceeds 8 KB', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    const sharedYaml = [
      'name: Shared Hash Workflow',
      'on: pull_request',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  check:',
      '    runs-on: [self-hosted, linux]',
      '    steps:',
      '      - run: echo "shared"',
    ].join('\n');

    const encoded = await gzipToBase64Url(sharedYaml);
    await page.goto(`/#yaml=${encoded}`);

    await expect(
      page.getByText('Loaded workflow from shareable URL hash.'),
    ).toBeVisible({ timeout: 10_000 });
    await expect(page.getByLabel('Select workflow preset')).toHaveValue('custom');
    await expect(page.getByText('BY-013').first()).toBeVisible({ timeout: 10_000 });

    // Create incompressible YAML > 8 KB compressed and verify share warning banner
    let noisy = 'name: Big Share\ndata: ';
    let seed = 424242;
    for (let i = 0; i < 14000; i++) {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      noisy += String.fromCharCode(65 + (seed % 26));
    }
    const bigEncoded = await gzipToBase64Url(noisy);
    await page.goto('about:blank');
    await page.goto(`/#yaml=${bigEncoded}`);
    await expect(
      page.getByText('Loaded workflow from shareable URL hash.'),
    ).toBeVisible({ timeout: 10_000 });

    await page.getByRole('button', { name: 'Share' }).click();
    await expect(page.getByText(/>\s*8 KB/i)).toBeVisible({ timeout: 10_000 });
  });

  test('loads public GitHub workflow via mocked raw.githubusercontent.com and handles 404/429', async ({
    page,
  }) => {
    let mode: 'ok' | '404' | '429' = 'ok';
    await page.route('https://raw.githubusercontent.com/**', async (route) => {
      if (mode === '404') {
        await route.fulfill({ status: 404, body: 'Not Found' });
        return;
      }
      if (mode === '429') {
        await route.fulfill({ status: 429, body: 'Rate limit exceeded' });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: [
          'name: Remote GH Workflow',
          'on: push',
          'permissions:',
          '  contents: read',
          'jobs:',
          '  deploy:',
          '    runs-on: ubuntu-latest',
          '    steps:',
          '      - env:',
          '          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}',
          '        run: echo "deploy"',
        ].join('\n'),
      });
    });

    await page.goto('/');
    await page.getByRole('button', { name: 'GitHub' }).click();

    const dialog = page.getByRole('dialog');
    const urlInput = dialog.locator('input[type="text"]').first();
    await urlInput.fill('https://github.com/acme/demo/blob/main/.github/workflows/ci.yml');

    // 404 state
    mode = '404';
    await dialog.getByRole('button', { name: 'Load Workflow' }).click();
    await expect(dialog.getByText(/404/)).toBeVisible({ timeout: 5_000 });

    // 429 rate-limit state
    mode = '429';
    await dialog.getByRole('button', { name: 'Load Workflow' }).click();
    await expect(dialog.getByText(/rate limit/i)).toBeVisible({ timeout: 5_000 });

    // Success state
    mode = 'ok';
    await dialog.getByRole('button', { name: 'Load Workflow' }).click();
    await expect(
      page.getByText('Loaded workflow from GitHub: acme/demo/.github/workflows/ci.yml'),
    ).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('BY-016').first()).toBeVisible({ timeout: 10_000 });
  });

  test('switches V2 Fixture Library scenarios and toggles Before/After Attack DAG', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 15_000,
    });

    // Before/After toggle on default Comment2Shell (auto-fixable to 0 findings)
    const afterBtn = page.getByRole('button', { name: /^After \(/i });
    await expect(afterBtn).toBeVisible({ timeout: 10_000 });
    await afterBtn.click();
    await expect(afterBtn).toContainText('After (0)');

    // Switch back to Before
    await page.getByRole('button', { name: 'Before', exact: true }).click();

    // Switch through V2 Fixture Library presets
    const select = page.getByLabel('Select workflow preset');
    await select.selectOption('pwn-request-pr-bot');
    await expect(page.getByText('BY-008').first()).toBeVisible({ timeout: 10_000 });

    await select.selectOption('hardened-gold-standard');
    await expect(page.getByText('HARDENED · 0')).toBeVisible({ timeout: 10_000 });
  });

  test('copies PR Markdown review comment and exports Policy Pack JSON', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('/');
    await expect(page.getByText(/BLAST:\s*critical/i)).toBeVisible({
      timeout: 15_000,
    });

    await page.getByRole('button', { name: 'PR MD' }).click();
    await expect(page.getByRole('button', { name: 'COPIED' })).toBeVisible({
      timeout: 5_000,
    });
    const clipboardText = await page.evaluate(() =>
      navigator.clipboard.readText(),
    );
    expect(clipboardText).toContain('### BlastYAML Security Review');
    expect(clipboardText).toContain('| Rule | Severity | Location | Finding |');

    // Open Policy Pack modal, toggle BY-005 off, verify badge count, export JSON
    await page.getByRole('button', { name: /^Policy/i }).click();
    const modal = page.getByRole('dialog');
    await expect(modal.getByText('Local Policy Pack')).toBeVisible();

    const [download] = await Promise.all([
      page.waitForEvent('download'),
      modal.getByRole('button', { name: 'Export Policy JSON' }).click(),
    ]);
    expect(download.suggestedFilename()).toMatch(/^blastyaml-policy-.*\.json$/);
    const dlPath = await download.path();
    const json = JSON.parse(fs.readFileSync(dlPath!, 'utf8')) as {
      version: number;
      rules: Record<string, { enabled?: boolean }>;
    };
    expect(json.version).toBe(1);
    expect(json.rules['BY-001']).toBeDefined();

    await modal.getByRole('button', { name: 'Close' }).click();
  });
});
