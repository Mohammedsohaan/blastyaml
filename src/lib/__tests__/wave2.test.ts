import { describe, expect, it, vi } from 'vitest';
import {
  createDefaultPolicyPack,
  createOfflineLockGuard,
  type AnalysisSummary,
  type Finding,
  type HardeningPatch,
} from '@/workers/client';
import {
  discoverGitHubYamlFiles,
  fetchGitHubWorkflow,
  isDirectGitHubFileInput,
  normalizeGitHubWorkflowUrl,
  parseGitHubRepoOnlyInput,
} from '../githubLoader';
import {
  buildPrReviewMarkdown,
  parsePolicyPackJson,
  serializePolicyPack,
} from '../prExport';
import {
  base64UrlToBytes,
  buildShareUrl,
  bytesToBase64Url,
  compressYamlToHash,
  decompressHashToYaml,
} from '../shareUrl';

describe('Wave 2 utilities', () => {
  describe('shareUrl (#yaml=... CompressionStream round-trip)', () => {
    it('round-trips base64url bytes cleanly', () => {
      const sample = new Uint8Array([0, 1, 2, 250, 251, 252, 255]);
      const encoded = bytesToBase64Url(sample);
      expect(encoded).not.toMatch(/[+/=]/);
      expect(Array.from(base64UrlToBytes(encoded))).toEqual(Array.from(sample));
    });

    it('compresses and decompresses workflow YAML via URL hash', async () => {
      const yaml = `name: Demo\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "hello world"\n`;
      const { hash, tooLarge } = await compressYamlToHash(yaml);
      expect(hash.startsWith('#yaml=')).toBe(true);
      expect(tooLarge).toBe(false);

      const restored = await decompressHashToYaml(hash);
      expect(restored).toBe(yaml);
    });

    it('returns null when hash does not contain yaml=', async () => {
      expect(await decompressHashToYaml('')).toBeNull();
      expect(await decompressHashToYaml('#other=123')).toBeNull();
    });

    it('flags URLs exceeding 8 KB in buildShareUrl', async () => {
      // Pseudo-random incompressible text to exceed 8 KB after gzip
      let noisy = 'name: Big\ndata: ';
      let seed = 12345;
      for (let i = 0; i < 14000; i++) {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        noisy += String.fromCharCode(65 + (seed % 26));
      }
      const res = await buildShareUrl('https://blastyaml.sohaan-dev.workers.dev/', noisy);
      expect(res.tooLarge).toBe(true);
      expect(res.byteLength).toBeGreaterThan(8192);
    });
  });

  describe('githubLoader (raw.githubusercontent.com normalization)', () => {
    it('normalizes github.com blob URLs to raw.githubusercontent.com', () => {
      const out = normalizeGitHubWorkflowUrl(
        'https://github.com/acme/repo/blob/main/.github/workflows/ci.yml',
      );
      expect(out.rawUrl).toBe(
        'https://raw.githubusercontent.com/acme/repo/main/.github/workflows/ci.yml',
      );
      expect(out.displayPath).toBe('acme/repo/.github/workflows/ci.yml');
    });

    it('accepts owner/repo shorthand and inline :path', () => {
      const out = normalizeGitHubWorkflowUrl(
        'acme/repo',
        '.github/workflows/release.yml',
        'develop',
      );
      expect(out.rawUrl).toBe(
        'https://raw.githubusercontent.com/acme/repo/develop/.github/workflows/release.yml',
      );

      const inline = normalizeGitHubWorkflowUrl(
        'acme/repo:.github/workflows/lint.yml',
      );
      expect(inline.rawUrl).toBe(
        'https://raw.githubusercontent.com/acme/repo/main/.github/workflows/lint.yml',
      );
    });

    it('rejects non-GitHub hosts, http URLs, and path traversal', () => {
      expect(() =>
        normalizeGitHubWorkflowUrl('https://evil.example/acme/repo/blob/main/a.yml'),
      ).toThrow(/github\.com/i);
      expect(() =>
        normalizeGitHubWorkflowUrl('http://github.com/acme/repo/blob/main/a.yml'),
      ).toThrow(/https/i);
      expect(() =>
        normalizeGitHubWorkflowUrl('acme/repo:../secret.yml'),
      ).toThrow(/invalid relative/i);
    });

    it('handles 404, 429 rate limit, and network errors cleanly', async () => {
      const mock404 = vi.fn().mockResolvedValue(new Response('', { status: 404 }));
      await expect(
        fetchGitHubWorkflow('acme/repo', undefined, 'main', mock404),
      ).rejects.toThrow(/404/);

      const mock429 = vi.fn().mockResolvedValue(new Response('', { status: 429 }));
      await expect(
        fetchGitHubWorkflow('acme/repo', undefined, 'main', mock429),
      ).rejects.toThrow(/rate limit/i);

      const mockOk = vi
        .fn()
        .mockResolvedValue(new Response('name: CI\non: push\n', { status: 200 }));
      const ok = await fetchGitHubWorkflow('acme/repo', undefined, 'main', mockOk);
      expect(ok.yaml).toContain('name: CI');
    });

    it('strips trailing .git and slashes and detects direct vs repo-only input', () => {
      expect(parseGitHubRepoOnlyInput('https://github.com/acme/demo.git/')).toEqual({
        owner: 'acme',
        repo: 'demo',
      });
      expect(parseGitHubRepoOnlyInput('acme/demo.git/')).toEqual({
        owner: 'acme',
        repo: 'demo',
      });
      expect(isDirectGitHubFileInput('https://github.com/acme/demo/blob/main/ci.yml')).toBe(
        true,
      );
      expect(isDirectGitHubFileInput('https://github.com/acme/demo.git')).toBe(false);
    });

    it('discovers, ignores noise, sorts YAML files, and surfaces truncation notices', async () => {
      const mockFetch = vi.fn().mockImplementation((url: string) => {
        if (url === 'https://api.github.com/repos/acme/demo') {
          return Promise.resolve(
            new Response(JSON.stringify({ default_branch: 'trunk' }), { status: 200 }),
          );
        }
        if (
          url ===
          'https://api.github.com/repos/acme/demo/git/trees/trunk?recursive=1'
        ) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                truncated: true,
                tree: [
                  { path: 'node_modules/pkg/config.yml', type: 'blob' },
                  { path: 'vendor/lib/test.yaml', type: 'blob' },
                  { path: 'pnpm-lock.yaml', type: 'blob' },
                  { path: 'docker-compose.yml', type: 'blob' },
                  { path: 'action.yml', type: 'blob' },
                  { path: '.github/workflows/z-deploy.yml', type: 'blob' },
                  { path: '.github/workflows/a-ci.yml', type: 'blob' },
                  { path: 'docs', type: 'tree' },
                ],
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(new Response('', { status: 404 }));
      });

      const res = await discoverGitHubYamlFiles('https://github.com/acme/demo.git/', {
        fetchImpl: mockFetch,
      });
      expect(res.defaultBranch).toBe('trunk');
      expect(res.truncated).toBe(true);
      expect(res.notice).toMatch(/truncated/i);
      expect(res.files.map((f) => `${f.kind}:${f.path}`)).toEqual([
        'workflow:.github/workflows/a-ci.yml',
        'workflow:.github/workflows/z-deploy.yml',
        'action:action.yml',
        'other:docker-compose.yml',
      ]);
    });

    it('reports empty repo clearly and handles 403/429 rate-limit fallback', async () => {
      const emptyFetch = vi.fn().mockImplementation((url: string) => {
        if (url.endsWith('/repos/acme/empty')) {
          return Promise.resolve(
            new Response(JSON.stringify({ default_branch: 'main' }), { status: 200 }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              truncated: false,
              tree: [{ path: 'README.md', type: 'blob' }],
            }),
            { status: 200 },
          ),
        );
      });
      await expect(
        discoverGitHubYamlFiles('acme/empty', { fetchImpl: emptyFetch }),
      ).rejects.toThrow(/No workflow or YAML files found in this public repository/i);

      const rateLimitFallback = vi.fn().mockImplementation((url: string) => {
        if (url.startsWith('https://api.github.com/')) {
          return Promise.resolve(new Response('', { status: 403 }));
        }
        if (url.endsWith('/main/.github/workflows/ci.yml')) {
          return Promise.resolve(new Response('name: CI\non: push\n', { status: 200 }));
        }
        return Promise.resolve(new Response('', { status: 404 }));
      });
      const fb = await discoverGitHubYamlFiles('acme/limited', {
        fetchImpl: rateLimitFallback,
      });
      expect(fb.rateLimitedFallback).toBe(true);
      expect(fb.files[0].path).toBe('.github/workflows/ci.yml');

      const rateLimitAllFail = vi.fn().mockImplementation((url: string) => {
        if (url.startsWith('https://api.github.com/')) {
          return Promise.resolve(new Response('', { status: 429 }));
        }
        return Promise.resolve(new Response('', { status: 404 }));
      });
      await expect(
        discoverGitHubYamlFiles('acme/limited', { fetchImpl: rateLimitAllFail }),
      ).rejects.toThrow(/Paste a direct file URL/i);
    });

    it('blocks outbound GitHub discovery and fetch when Offline Lock is enabled', async () => {
      const guard = createOfflineLockGuard(true);
      const mockFetch = vi.fn();
      const guardedFetch = guard.wrapFetch(mockFetch);

      await expect(
        discoverGitHubYamlFiles('acme/demo', { fetchImpl: guardedFetch }),
      ).rejects.toThrow(/offline/i);
      await expect(
        fetchGitHubWorkflow('acme/demo', undefined, 'main', guardedFetch),
      ).rejects.toThrow(/offline/i);
      expect(mockFetch).not.toHaveBeenCalled();
    });
  });

  describe('prExport (Markdown PR review & Policy Pack JSON)', () => {
    it('formats a Markdown table and diff block for findings', () => {
      const findings: Finding[] = [
        {
          id: 'BY-011:deploy:0:0',
          ruleId: 'BY-011',
          title: 'Direct ${{ secrets.* }} interpolation | unsafe',
          severity: 'high',
          cvssLikeScore: 7.4,
          description: 'Interpolated directly in run:',
          remediation: 'Use env:',
          jobId: 'deploy',
          stepIndex: 0,
          range: {
            start: { line: 12, col: 10, offset: 100 },
            end: { line: 12, col: 30, offset: 120 },
          },
          evidence: '${{ secrets.NPM_TOKEN }}',
        },
      ];
      const summary: AnalysisSummary = {
        totalFindings: 1,
        bySeverity: { critical: 0, high: 1, medium: 0, low: 0 },
        riskScore: 18,
        blastRadius: 'high',
        passed: false,
      };
      const patch: HardeningPatch = {
        originalYaml: 'a',
        patchedYaml: 'b',
        unifiedDiff: '--- a/workflow.yml\n+++ b/workflow.yml\n@@ -1 +1 @@\n-a\n+b',
        appliedFindingIds: ['BY-011:deploy:0:0'],
        skippedFindingIds: [],
      };

      const md = buildPrReviewMarkdown(findings, patch, summary);
      expect(md).toContain('| `BY-011` | **HIGH** | job:`deploy` step:1 L12 |');
      expect(md).toContain('\\| unsafe');
      expect(md).toContain('```diff');
    });

    it('returns clean passing message when there are 0 findings', () => {
      const md = buildPrReviewMarkdown([], null, null);
      expect(md).toContain('0 findings detected');
    });

    it('serializes and validates PolicyPack JSON export/import', () => {
      const pack = createDefaultPolicyPack();
      pack.id = 'team-ci';
      pack.name = 'Team CI';
      pack.rules['BY-015'] = { enabled: false };
      pack.rules['BY-016'] = { severity: 'high' };

      const json = serializePolicyPack(pack);
      const parsed = parsePolicyPackJson(json);
      expect(parsed.valid).toBe(true);
      expect(parsed.policy?.id).toBe('team-ci');
      expect(parsed.policy?.rules['BY-015']?.enabled).toBe(false);

      const badJson = parsePolicyPackJson('{not valid');
      expect(badJson.valid).toBe(false);
      expect(badJson.errors[0]).toMatch(/Invalid JSON/i);

      const badSchema = parsePolicyPackJson(JSON.stringify({ id: '', version: 99 }));
      expect(badSchema.valid).toBe(false);
    });
  });
});
