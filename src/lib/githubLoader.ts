export interface NormalizedGitHubUrl {
  rawUrl: string;
  displayPath: string;
}

export interface GitHubFetchResult extends NormalizedGitHubUrl {
  yaml: string;
}

const VALID_SEGMENT_RE = /^[A-Za-z0-9_.-]+$/;

function sanitizeRef(rawRef: string): string {
  const clean = rawRef.trim() || 'main';
  if (clean.includes('..') || /[\s?#]/.test(clean)) {
    throw new Error('Invalid branch or commit ref.');
  }
  return clean;
}

function sanitizeWorkflowPath(rawPath: string): string {
  const trimmed = rawPath.trim().replace(/^\/+/, '');
  if (!trimmed) {
    throw new Error('Workflow path is required (e.g. .github/workflows/ci.yml).');
  }
  const segments = trimmed.split('/');
  if (segments.some((s) => !s || s === '.' || s === '..')) {
    throw new Error('Workflow path contains invalid relative segments.');
  }
  return segments.join('/');
}

export function normalizeGitHubWorkflowUrl(
  input: string,
  workflowPath?: string,
  ref = 'main',
): NormalizedGitHubUrl {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Enter a public GitHub workflow URL or owner/repo.');
  }

  // Full URL: github.com/blob/... or raw.githubusercontent.com/...
  if (/^https?:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('Invalid URL format.');
    }

    if (parsed.protocol !== 'https:') {
      throw new Error('Only HTTPS GitHub URLs are supported.');
    }

    const host = parsed.hostname.toLowerCase();
    const parts = parsed.pathname.split('/').filter(Boolean);

    if (host === 'raw.githubusercontent.com') {
      if (parts.length < 4) {
        throw new Error(
          'Raw GitHub URL must include owner/repo/ref/path.',
        );
      }
      const [owner, repo, branchOrSha, ...rest] = parts;
      if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
        throw new Error('Invalid GitHub repository owner or name.');
      }
      const cleanRef = sanitizeRef(branchOrSha);
      const cleanPath = sanitizeWorkflowPath(rest.join('/'));
      const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${cleanRef}/${cleanPath}`;
      return {
        rawUrl,
        displayPath: `${owner}/${repo}/${cleanPath}`,
      };
    }

    if (host === 'github.com' || host === 'www.github.com') {
      // https://github.com/<owner>/<repo>/blob/<ref>/<path...>
      // https://github.com/<owner>/<repo>/raw/<ref>/<path...>
      if (parts.length >= 5 && (parts[2] === 'blob' || parts[2] === 'raw')) {
        const [owner, repo, , branchOrSha, ...rest] = parts;
        if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
          throw new Error('Invalid GitHub repository owner or name.');
        }
        const cleanRef = sanitizeRef(branchOrSha);
        const cleanPath = sanitizeWorkflowPath(rest.join('/'));
        const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${cleanRef}/${cleanPath}`;
        return {
          rawUrl,
          displayPath: `${owner}/${repo}/${cleanPath}`,
        };
      }

      // Repo root URL https://github.com/<owner>/<repo> with optional workflowPath
      if (parts.length === 2) {
        const [owner, repo] = parts;
        const cleanRepo = repo.replace(/\.git$/i, '');
        if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(cleanRepo)) {
          throw new Error('Invalid GitHub repository owner or name.');
        }
        const cleanPath = sanitizeWorkflowPath(
          workflowPath ?? '.github/workflows/ci.yml',
        );
        const cleanRef = sanitizeRef(ref);
        const rawUrl = `https://raw.githubusercontent.com/${owner}/${cleanRepo}/${cleanRef}/${cleanPath}`;
        return {
          rawUrl,
          displayPath: `${owner}/${cleanRepo}/${cleanPath}`,
        };
      }

      throw new Error(
        'Use a GitHub blob/raw workflow URL or owner/repo with workflow path.',
      );
    }

    throw new Error(
      'Only github.com and raw.githubusercontent.com URLs are allowed.',
    );
  }

  // Shorthand: owner/repo:path or owner/repo + workflowPath
  const colonIdx = trimmed.indexOf(':');
  const repoPart = colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx);
  const inlinePath = colonIdx === -1 ? undefined : trimmed.slice(colonIdx + 1);
  const repoSegments = repoPart.split('/').filter(Boolean);
  if (repoSegments.length !== 2) {
    throw new Error(
      'Enter a GitHub URL or repository shorthand like owner/repo.',
    );
  }
  const [owner, repo] = repoSegments;
  if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
    throw new Error('Invalid GitHub owner or repository name.');
  }
  const cleanPath = sanitizeWorkflowPath(
    inlinePath ?? workflowPath ?? '.github/workflows/ci.yml',
  );
  const cleanRef = sanitizeRef(ref);
  const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${cleanRef}/${cleanPath}`;
  return {
    rawUrl,
    displayPath: `${owner}/${repo}/${cleanPath}`,
  };
}

export async function fetchGitHubWorkflow(
  input: string,
  workflowPath?: string,
  ref = 'main',
  fetchImpl: typeof fetch = fetch,
): Promise<GitHubFetchResult> {
  const normalized = normalizeGitHubWorkflowUrl(input, workflowPath, ref);

  let response: Response;
  try {
    response = await fetchImpl(normalized.rawUrl, {
      method: 'GET',
      headers: { Accept: 'text/plain' },
    });
  } catch (err) {
    throw new Error(
      `Network error fetching workflow from GitHub: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (response.status === 404) {
    throw new Error(
      'Workflow not found (404). Verify the repo is public, the branch exists, and the workflow path is exact.',
    );
  }
  if (response.status === 403 || response.status === 429) {
    throw new Error(
      `GitHub rate limit or access denied (${response.status}). Wait a moment and try again.`,
    );
  }
  if (!response.ok) {
    throw new Error(
      `Failed to fetch workflow from GitHub (HTTP ${response.status}).`,
    );
  }

  const yaml = await response.text();
  if (!yaml.trim()) {
    throw new Error('Fetched workflow file is empty.');
  }

  return {
    ...normalized,
    yaml,
  };
}
