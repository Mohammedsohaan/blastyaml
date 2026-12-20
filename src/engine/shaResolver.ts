export type ShaResolveStatus =
  | 'verified'
  | 'impostor'
  | 'archived'
  | 'repojacked'
  | 'cooldown-warning'
  | 'error';

export interface ResolvedActionRef {
  uses: string;
  owner: string;
  repo: string;
  ref: string;
  resolvedSha: string | null;
  status: ShaResolveStatus;
  warnings: string[];
  publishedAt?: string;
}

export interface ParsedActionRef {
  owner: string;
  repo: string;
  path?: string;
  ref: string;
}

export interface ResolveActionOptions {
  fetchFn?: typeof fetch;
  nowIso?: string;
  cooldownDays?: number;
}

const SHA40_RE = /^[0-9a-f]{40}$/i;
const SAFE_SLUG_PART_RE = /^[A-Za-z0-9_.-]+$/;

export function parseActionRef(uses: string): ParsedActionRef | null {
  const trimmed = uses.trim();
  if (
    !trimmed ||
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('$/') ||
    trimmed.toLowerCase().startsWith('docker://')
  ) {
    return null;
  }

  const atIdx = trimmed.lastIndexOf('@');
  if (atIdx <= 0 || atIdx === trimmed.length - 1) {
    return null;
  }

  const slug = trimmed.slice(0, atIdx);
  const ref = trimmed.slice(atIdx + 1).trim();
  const parts = slug.split('/').filter(Boolean);
  if (parts.length < 2 || !ref) {
    return null;
  }

  const [owner, repo, ...rest] = parts;
  if (!SAFE_SLUG_PART_RE.test(owner) || !SAFE_SLUG_PART_RE.test(repo)) {
    return null;
  }

  return {
    owner,
    repo,
    ...(rest.length > 0 ? { path: rest.join('/') } : {}),
    ref,
  };
}

export function evaluateReleaseCooldown(
  publishedAtIso: string,
  nowIso?: string,
  cooldownDays = 7,
): { inCooldown: boolean; ageDays: number } {
  const publishedMs = Date.parse(publishedAtIso);
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  if (!Number.isFinite(publishedMs) || !Number.isFinite(nowMs)) {
    return { inCooldown: false, ageDays: 0 };
  }
  const ageDays = Math.max(0, (nowMs - publishedMs) / (1000 * 60 * 60 * 24));
  return {
    inCooldown: ageDays < cooldownDays,
    ageDays: Math.floor(ageDays * 100) / 100,
  };
}

async function fetchJson(
  url: string,
  fetchFn: typeof fetch,
): Promise<{ status: number; data: Record<string, unknown> | null }> {
  const res = await fetchFn(url, {
    method: 'GET',
    headers: { Accept: 'application/vnd.github+json' },
  });
  if (!res.ok) {
    return { status: res.status, data: null };
  }
  try {
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, data: json };
  } catch {
    return { status: res.status, data: null };
  }
}

export async function resolveActionSha(
  uses: string,
  options?: ResolveActionOptions,
): Promise<ResolvedActionRef> {
  const parsed = parseActionRef(uses);
  if (!parsed) {
    return {
      uses,
      owner: '',
      repo: '',
      ref: '',
      resolvedSha: null,
      status: 'error',
      warnings: [`Cannot resolve unsupported or malformed action ref "${uses}".`],
    };
  }

  const fetchFn = options?.fetchFn ?? globalThis.fetch;
  const cooldownDays = options?.cooldownDays ?? 7;
  const { owner, repo, ref } = parsed;
  const expectedFullName = `${owner}/${repo}`.toLowerCase();
  const baseApi = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const warnings: string[] = [];

  try {
    // 1. Check canonical repository metadata (archived / repojacked / redirected)
    const repoResp = await fetchJson(baseApi, fetchFn);
    if (repoResp.status === 404 || repoResp.status === 301) {
      return {
        uses,
        owner,
        repo,
        ref,
        resolvedSha: null,
        status: 'repojacked',
        warnings: [
          `Repository ${owner}/${repo} returned HTTP ${repoResp.status} (possible deletion or repojacking).`,
        ],
      };
    }
    if (!repoResp.data) {
      return {
        uses,
        owner,
        repo,
        ref,
        resolvedSha: null,
        status: 'error',
        warnings: [`GitHub repo lookup failed (HTTP ${repoResp.status}).`],
      };
    }

    const returnedFullName =
      typeof repoResp.data.full_name === 'string'
        ? repoResp.data.full_name.toLowerCase()
        : expectedFullName;
    if (returnedFullName !== expectedFullName) {
      return {
        uses,
        owner,
        repo,
        ref,
        resolvedSha: null,
        status: 'repojacked',
        warnings: [
          `Repository ${owner}/${repo} redirected to "${repoResp.data.full_name}" (repojacking/rename risk).`,
        ],
      };
    }

    if (repoResp.data.archived === true) {
      warnings.push(`Repository ${owner}/${repo} is archived.`);
    }

    // 2. Determine commit SHA (verify existing 40-char SHA or resolve tag/branch ref)
    let resolvedSha: string | null = null;
    if (SHA40_RE.test(ref)) {
      resolvedSha = ref.toLowerCase();
    } else {
      const tagResp = await fetchJson(
        `${baseApi}/git/ref/tags/${encodeURIComponent(ref)}`,
        fetchFn,
      );
      if (tagResp.data && tagResp.data.object && typeof tagResp.data.object === 'object') {
        const obj = tagResp.data.object as Record<string, unknown>;
        if (typeof obj.sha === 'string' && SHA40_RE.test(obj.sha)) {
          // Handle annotated tag object by dereferencing if type === 'tag'
          if (obj.type === 'tag' && typeof obj.url === 'string') {
            const annResp = await fetchJson(obj.url, fetchFn);
            const target = annResp.data?.object as
              | Record<string, unknown>
              | undefined;
            if (target && typeof target.sha === 'string' && SHA40_RE.test(target.sha)) {
              resolvedSha = target.sha.toLowerCase();
            } else {
              resolvedSha = obj.sha.toLowerCase();
            }
          } else {
            resolvedSha = obj.sha.toLowerCase();
          }
        }
      } else {
        const branchResp = await fetchJson(
          `${baseApi}/git/ref/heads/${encodeURIComponent(ref)}`,
          fetchFn,
        );
        const obj = branchResp.data?.object as
          | Record<string, unknown>
          | undefined;
        if (obj && typeof obj.sha === 'string' && SHA40_RE.test(obj.sha)) {
          resolvedSha = obj.sha.toLowerCase();
        }
      }
    }

    if (!resolvedSha) {
      return {
        uses,
        owner,
        repo,
        ref,
        resolvedSha: null,
        status: repoResp.data.archived === true ? 'archived' : 'error',
        warnings: [...warnings, `Could not resolve commit SHA for ref "${ref}".`],
      };
    }

    // 3. Verify commit belongs to canonical repo & inspect timestamp for cooldown
    const commitResp = await fetchJson(
      `${baseApi}/commits/${resolvedSha}`,
      fetchFn,
    );
    if (commitResp.status === 404) {
      return {
        uses,
        owner,
        repo,
        ref,
        resolvedSha: null,
        status: 'impostor',
        warnings: [
          ...warnings,
          `Commit SHA ${resolvedSha} not found in ${owner}/${repo} (impostor/fork SHA).`,
        ],
      };
    }

    let publishedAt: string | undefined;
    const commitObj = commitResp.data?.commit as
      | Record<string, unknown>
      | undefined;
    const committer = commitObj?.committer as
      | Record<string, unknown>
      | undefined;
    const author = commitObj?.author as Record<string, unknown> | undefined;
    if (typeof committer?.date === 'string') {
      publishedAt = committer.date;
    } else if (typeof author?.date === 'string') {
      publishedAt = author.date;
    }

    if (repoResp.data.archived === true) {
      return {
        uses,
        owner,
        repo,
        ref,
        resolvedSha,
        status: 'archived',
        warnings,
        ...(publishedAt ? { publishedAt } : {}),
      };
    }

    if (publishedAt) {
      const cooldown = evaluateReleaseCooldown(
        publishedAt,
        options?.nowIso,
        cooldownDays,
      );
      if (cooldown.inCooldown) {
        warnings.push(
          `Release is only ${cooldown.ageDays} day(s) old (< ${cooldownDays}-day cooldown).`,
        );
        return {
          uses,
          owner,
          repo,
          ref,
          resolvedSha,
          status: 'cooldown-warning',
          warnings,
          publishedAt,
        };
      }
    }

    return {
      uses,
      owner,
      repo,
      ref,
      resolvedSha,
      status: 'verified',
      warnings,
      ...(publishedAt ? { publishedAt } : {}),
    };
  } catch (err) {
    return {
      uses,
      owner,
      repo,
      ref,
      resolvedSha: null,
      status: 'error',
      warnings: [
        err instanceof Error ? err.message : 'Unexpected SHA resolution error.',
      ],
    };
  }
}

export async function resolveWorkflowShas(
  usesList: string[],
  options?: ResolveActionOptions,
): Promise<ResolvedActionRef[]> {
  const unique = Array.from(new Set(usesList.map((u) => u.trim()).filter(Boolean)));
  const results: ResolvedActionRef[] = [];
  for (const uses of unique) {
    results.push(await resolveActionSha(uses, options));
  }
  return results;
}
