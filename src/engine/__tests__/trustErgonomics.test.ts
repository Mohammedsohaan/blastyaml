import { describe, expect, it, vi } from 'vitest';
import {
  buildCommandPaletteItems,
  buildWorkerScanPayload,
  createOfflineLockGuard,
  scanCustomActionManifest,
  WORKFLOW_BENCHMARK_ROWS,
} from '../trustErgonomics';

describe('trustErgonomics (offline lock, action.yml scanner, worker payload & palette)', () => {
  it('createOfflineLockGuard blocks non-local requests when enabled and permits localhost', async () => {
    const mockFetch = vi.fn().mockResolvedValue(new Response('ok', { status: 200 }));
    const locked = createOfflineLockGuard(true);
    const wrapped = locked.wrapFetch(mockFetch);

    await expect(
      wrapped('https://api.github.com/repos/actions/checkout'),
    ).rejects.toThrow(/Offline Lock blocked/i);
    expect(mockFetch).not.toHaveBeenCalled();

    const localRes = await wrapped('http://127.0.0.1:3000/health');
    expect(localRes.status).toBe(200);
    expect(mockFetch).toHaveBeenCalledTimes(1);

    const unlocked = createOfflineLockGuard(false);
    expect(() =>
      unlocked.assertNetworkAllowed('https://api.osv.dev/v1/querybatch'),
    ).not.toThrow();
  });

  it('scanCustomActionManifest catches ${{ inputs.* }} injection, unpinned uses, and missing runs.using', () => {
    const composite = `name: Risky Composite
runs:
  using: composite
  steps:
    - uses: actions/checkout@v4
    - shell: bash
      run: echo "\${{ inputs.message }}"
`;
    const res = scanCustomActionManifest(composite, 'my-action/action.yml');
    expect(res.kind).toBe('composite');
    const codes = new Set(res.findings.map((f) => f.code));
    expect(codes.has('ACT-INPUT-INJECTION')).toBe(true);
    expect(codes.has('ACT-UNPINNED-USES')).toBe(true);

    const missing = scanCustomActionManifest('name: Empty\n');
    expect(missing.findings[0].code).toBe('ACT-MISSING-RUNS-USING');

    const legacyNode = scanCustomActionManifest(
      'name: JS\nruns:\n  using: node20\n  main: index.js\n',
    );
    expect(legacyNode.kind).toBe('javascript');
    expect(legacyNode.findings[0].code).toBe('ACT-LEGACY-RUNTIME');
  });

  it('buildWorkerScanPayload produces serializable payload with accurate byte count', () => {
    const payload = buildWorkerScanPayload(
      [{ path: '.github/workflows/ci.yml', content: 'name: CI\non: push\n' }],
      'strict',
    );
    expect(payload.type).toBe('scan-repo-v3');
    expect(payload.persona).toBe('strict');
    expect(payload.totalBytes).toBeGreaterThan(0);
    expect(JSON.parse(JSON.stringify(payload)).files).toHaveLength(1);
  });

  it('buildCommandPaletteItems and WORKFLOW_BENCHMARK_ROWS expose expected navigation and metrics', () => {
    const items = buildCommandPaletteItems(
      [{ id: 'tanstack-cache-oidc', name: 'TanStack Cache -> OIDC' }],
      ['BY-001', 'BY-065'],
    );
    expect(items.some((i) => i.kind === 'view' && i.target === '/workflow')).toBe(true);
    expect(items.some((i) => i.kind === 'preset' && i.id === 'preset:tanstack-cache-oidc')).toBe(true);
    expect(items.some((i) => i.kind === 'rule' && i.target === '/rules/BY-065')).toBe(true);
    expect(WORKFLOW_BENCHMARK_ROWS.length).toBeGreaterThanOrEqual(4);
    expect(WORKFLOW_BENCHMARK_ROWS.some((r) => r.blastyamlV3.includes('65'))).toBe(true);
  });
});
