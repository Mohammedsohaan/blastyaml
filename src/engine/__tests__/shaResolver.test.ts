import { describe, expect, it } from 'vitest';
import {
  evaluateReleaseCooldown,
  parseActionRef,
  resolveActionSha,
  resolveWorkflowShas,
} from '../shaResolver';

function mockJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const VALID_SHA = '11bd71901bbe5b1630ceea73d27597364c9af683';
const IMPOSTOR_SHA = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef';

describe('shaResolver (offline mocked verification, cooldown & repojacking)', () => {
  it('parseActionRef handles standard, subpath, local ./, $/, and docker://', () => {
    expect(parseActionRef('actions/checkout@v4')).toEqual({
      owner: 'actions',
      repo: 'checkout',
      ref: 'v4',
    });
    expect(parseActionRef('github/codeql-action/upload-sarif@v3')).toEqual({
      owner: 'github',
      repo: 'codeql-action',
      path: 'upload-sarif',
      ref: 'v3',
    });
    expect(parseActionRef('./local-action')).toBeNull();
    expect(parseActionRef('$/actions/internal')).toBeNull();
    expect(parseActionRef('docker://alpine:3.19')).toBeNull();
  });

  it('evaluateReleaseCooldown flags a 2-day-old release and passes a 30-day-old release', () => {
    const now = '2026-12-19T00:00:00Z';
    expect(evaluateReleaseCooldown('2026-12-17T00:00:00Z', now, 7)).toEqual({
      inCooldown: true,
      ageDays: 2,
    });
    expect(evaluateReleaseCooldown('2026-11-19T00:00:00Z', now, 7)).toEqual({
      inCooldown: false,
      ageDays: 30,
    });
  });

  it('returns status: impostor when a 40-char SHA is missing from canonical repo', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/repos/actions/checkout')) {
        return mockJson({ full_name: 'actions/checkout', archived: false });
      }
      if (url.includes(`/commits/${IMPOSTOR_SHA}`)) {
        return mockJson({ message: 'Not Found' }, 404);
      }
      return mockJson({}, 404);
    };

    const res = await resolveActionSha(`actions/checkout@${IMPOSTOR_SHA}`, {
      fetchFn: mockFetch,
    });
    expect(res.status).toBe('impostor');
    expect(res.resolvedSha).toBeNull();
  });

  it('returns status: archived for archived repos', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/repos/actions-rs/cargo')) {
        return mockJson({ full_name: 'actions-rs/cargo', archived: true });
      }
      if (url.includes('/git/ref/tags/v1')) {
        return mockJson({ object: { type: 'commit', sha: VALID_SHA } });
      }
      if (url.includes(`/commits/${VALID_SHA}`)) {
        return mockJson({
          commit: { committer: { date: '2024-01-01T00:00:00Z' } },
        });
      }
      return mockJson({}, 404);
    };

    const res = await resolveActionSha('actions-rs/cargo@v1', {
      fetchFn: mockFetch,
      nowIso: '2026-12-19T00:00:00Z',
    });
    expect(res.status).toBe('archived');
    expect(res.resolvedSha).toBe(VALID_SHA);
  });

  it('returns status: repojacked when full_name redirects or repo returns 404', async () => {
    const redirectFetch: typeof fetch = async () =>
      mockJson({ full_name: 'attacker/hijacked-action', archived: false });

    const redirected = await resolveActionSha('old-org/my-action@v1', {
      fetchFn: redirectFetch,
    });
    expect(redirected.status).toBe('repojacked');

    const missingFetch: typeof fetch = async () =>
      mockJson({ message: 'Not Found' }, 404);
    const missing = await resolveActionSha('gone-org/deleted-action@v1', {
      fetchFn: missingFetch,
    });
    expect(missing.status).toBe('repojacked');
  });

  it('resolves valid tag ref to 40-char SHA with status: verified and handles workflow batches', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/repos/actions/checkout')) {
        return mockJson({ full_name: 'actions/checkout', archived: false });
      }
      if (url.includes('/git/ref/tags/v4')) {
        return mockJson({ object: { type: 'commit', sha: VALID_SHA } });
      }
      if (url.includes(`/commits/${VALID_SHA}`)) {
        return mockJson({
          commit: { committer: { date: '2026-10-01T00:00:00Z' } },
        });
      }
      return mockJson({}, 404);
    };

    const batch = await resolveWorkflowShas(
      ['actions/checkout@v4', 'actions/checkout@v4'],
      { fetchFn: mockFetch, nowIso: '2026-12-19T00:00:00Z' },
    );
    expect(batch).toHaveLength(1);
    expect(batch[0].status).toBe('verified');
    expect(batch[0].resolvedSha).toBe(VALID_SHA);
  });
});
