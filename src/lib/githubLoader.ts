export interface NormalizedGitHubUrl {
  rawUrl: string;
  displayPath: string;
}

export interface GitHubFetchResult extends NormalizedGitHubUrl {
  yaml: string;
}

export type GitHubYamlKind = 'workflow' | 'action' | 'other';

export interface GitHubDiscoveredFile {
  path: string;
  kind: GitHubYamlKind;
  size?: number;
}

export interface GitHubRepoDiscoveryResult {
  owner: string;
  repo: string;
  defaultBranch: string;
  files: GitHubDiscoveredFile[];
  truncated: boolean;
  capped: boolean;
  rateLimitedFallback: boolean;
  notice?: string;
}

export interface ParsedGitHubRepoInput {
  owner: string;
  repo: string;
}

const VALID_SEGMENT_RE = /^[A-Za-z0-9_.-]+$/;
const YAML_EXT_RE = /\.ya?ml$/i;
const WORKFLOW_PATH_RE = /^\.github\/workflows\/.+\.ya?ml$/i;
const ACTION_FILE_RE = /(?:^|\/)action\.ya?ml$/i;
const IGNORED_PATH_RE = /(?:^|\/)(?:node_modules|vendor)(?:\/|$)|(?:^|\/)pnpm-lock\.ya?ml$/i;

const DEFAULT_FALLBACK_PATHS = [
  '.github/workflows/ci.yml',
  '.github/workflows/ci.yaml',
  '.github/workflows/build.yml',
  '.github/workflows/test.yml',
  'action.yml',
  'action.yaml',
] as const;

const DEFAULT_MAX_DISCOVERED_FILES = 200;

const KIND_PRIORITY: Record<GitHubYamlKind, number> = {
  workflow: 0,
  action: 1,
  other: 2,
};

function stripTrailingSlashAndGit(raw: string): string {
  return raw.trim().replace(/\/+$/, '').replace(/\.git$/i, '').replace(/\/+$/, '');
}

function cleanRepoName(rawRepo: string): string {
  return rawRepo.trim().replace(/\.git$/i, '');
}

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

export function classifyYamlPath(filePath: string): GitHubYamlKind {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (WORKFLOW_PATH_RE.test(normalized)) return 'workflow';
  if (ACTION_FILE_RE.test(normalized)) return 'action';
  return 'other';
}

export function isIgnoredYamlPath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\/+/, '');
  return IGNORED_PATH_RE.test(normalized);
}

export function isDirectGitHubFileInput(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const host = parsed.hostname.toLowerCase();
      const parts = parsed.pathname.split('/').filter(Boolean);
      if (host === 'raw.githubusercontent.com' && parts.length >= 4) {
        return true;
      }
      if (
        (host === 'github.com' || host === 'www.github.com') &&
        parts.length >= 5 &&
        (parts[2] === 'blob' || parts[2] === 'raw')
      ) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  return trimmed.includes(':');
}

export function parseGitHubRepoOnlyInput(
  input: string,
): ParsedGitHubRepoInput | null {
  const trimmed = input.trim();
  if (!trimmed) return null;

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
    if (host !== 'github.com' && host !== 'www.github.com') {
      if (host === 'raw.githubusercontent.com') return null;
      throw new Error('Only github.com and raw.githubusercontent.com URLs are allowed.');
    }
    const cleanedPath = stripTrailingSlashAndGit(parsed.pathname);
    const parts = cleanedPath.split('/').filter(Boolean);
    if (parts.length !== 2) return null;
    const owner = parts[0];
    const repo = cleanRepoName(parts[1]);
    if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
      throw new Error('Invalid GitHub repository owner or name.');
    }
    return { owner, repo };
  }

  if (trimmed.includes(':')) return null;

  const cleaned = stripTrailingSlashAndGit(trimmed);
  const parts = cleaned.split('/').filter(Boolean);
  if (parts.length !== 2) {
    throw new Error('Enter a GitHub URL or repository shorthand like owner/repo.');
  }
  const owner = parts[0];
  const repo = cleanRepoName(parts[1]);
  if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
    throw new Error('Invalid GitHub owner or repository name.');
  }
  return { owner, repo };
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
        throw new Error('Raw GitHub URL must include owner/repo/ref/path.');
      }
      const [owner, rawRepo, branchOrSha, ...rest] = parts;
      const repo = cleanRepoName(rawRepo);
      if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
        throw new Error('Invalid GitHub repository owner or name.');
      }
      const cleanRef = sanitizeRef(branchOrSha);
      const cleanPath = sanitizeWorkflowPath(rest.join('/'));
      return {
        rawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${cleanRef}/${cleanPath}`,
        displayPath: `${owner}/${repo}/${cleanPath}`,
      };
    }

    if (host === 'github.com' || host === 'www.github.com') {
      if (parts.length >= 5 && (parts[2] === 'blob' || parts[2] === 'raw')) {
        const [owner, rawRepo, , branchOrSha, ...rest] = parts;
        const repo = cleanRepoName(rawRepo);
        if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
          throw new Error('Invalid GitHub repository owner or name.');
        }
        const cleanRef = sanitizeRef(branchOrSha);
        const cleanPath = sanitizeWorkflowPath(rest.join('/'));
        return {
          rawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${cleanRef}/${cleanPath}`,
          displayPath: `${owner}/${repo}/${cleanPath}`,
        };
      }

      if (parts.length === 2) {
        const owner = parts[0];
        const repo = cleanRepoName(parts[1]);
        if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
          throw new Error('Invalid GitHub repository owner or name.');
        }
        const cleanPath = sanitizeWorkflowPath(
          workflowPath ?? '.github/workflows/ci.yml',
        );
        const cleanRef = sanitizeRef(ref);
        return {
          rawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${cleanRef}/${cleanPath}`,
          displayPath: `${owner}/${repo}/${cleanPath}`,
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
  const repoPart = stripTrailingSlashAndGit(
    colonIdx === -1 ? trimmed : trimmed.slice(0, colonIdx),
  );
  const inlinePath = colonIdx === -1 ? undefined : trimmed.slice(colonIdx + 1);
  const repoSegments = repoPart.split('/').filter(Boolean);
  if (repoSegments.length !== 2) {
    throw new Error('Enter a GitHub URL or repository shorthand like owner/repo.');
  }
  const owner = repoSegments[0];
  const repo = cleanRepoName(repoSegments[1]);
  if (!VALID_SEGMENT_RE.test(owner) || !VALID_SEGMENT_RE.test(repo)) {
    throw new Error('Invalid GitHub owner or repository name.');
  }
  const cleanPath = sanitizeWorkflowPath(
    inlinePath ?? workflowPath ?? '.github/workflows/ci.yml',
  );
  const cleanRef = sanitizeRef(ref);
  return {
    rawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${cleanRef}/${cleanPath}`,
    displayPath: `${owner}/${repo}/${cleanPath}`,
  };
}

async function probeRawFallbackFiles(
  owner: string,
  repo: string,
  branches: string[],
  fetchImpl: typeof fetch,
): Promise<{ branch: string; files: GitHubDiscoveredFile[] } | null> {
  const uniqueBranches = Array.from(new Set(branches.filter(Boolean)));
  for (const branch of uniqueBranches) {
    const found: GitHubDiscoveredFile[] = [];
    for (const candidate of DEFAULT_FALLBACK_PATHS) {
      const url = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${candidate}`;
      try {
        const res = await fetchImpl(url, { method: 'GET', headers: { Accept: 'text/plain' } });
        if (res.ok) {
          found.push({ path: candidate, kind: classifyYamlPath(candidate) });
        }
      } catch {
        // Ignore individual probe errors during fallback
      }
    }
    if (found.length > 0) {
      return { branch, files: found };
    }
  }
  return null;
}

export async function discoverGitHubYamlFiles(
  input: string,
  options?: { fetchImpl?: typeof fetch; maxFiles?: number },
): Promise<GitHubRepoDiscoveryResult> {
  const repoInfo = parseGitHubRepoOnlyInput(input);
  if (!repoInfo) {
    throw new Error('Enter a GitHub repository URL or owner/repo shorthand.');
  }

  const fetchImpl = options?.fetchImpl ?? fetch;
  const maxFiles = options?.maxFiles ?? DEFAULT_MAX_DISCOVERED_FILES;
  const { owner, repo } = repoInfo;

  let metaRes: Response;
  try {
    metaRes = await fetchImpl(`https://api.github.com/repos/${owner}/${repo}`, {
      method: 'GET',
      headers: { Accept: 'application/vnd.github+json' },
    });
  } catch (err) {
    throw new Error(
      `Network error contacting GitHub API: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (metaRes.status === 404) {
    throw new Error(
      'Repository not found or private (404). Make sure the repository exists and is public.',
    );
  }

  if (metaRes.status === 403 || metaRes.status === 429) {
    const fallback = await probeRawFallbackFiles(owner, repo, ['main', 'master'], fetchImpl);
    if (fallback) {
      return {
        owner,
        repo,
        defaultBranch: fallback.branch,
        files: fallback.files,
        truncated: false,
        capped: false,
        rateLimitedFallback: true,
        notice: 'GitHub API rate limit reached; showing common workflow files found via raw.githubusercontent.com.',
      };
    }
    throw new Error(
      'GitHub API rate limit reached (403/429). Paste a direct file URL (github.com/.../blob/... or raw.githubusercontent.com/...) to load without the API.',
    );
  }

  if (!metaRes.ok) {
    throw new Error(`Failed to fetch repository metadata (HTTP ${metaRes.status}).`);
  }

  let defaultBranch = 'main';
  try {
    const metaJson = (await metaRes.json()) as { default_branch?: unknown };
    if (typeof metaJson.default_branch === 'string' && metaJson.default_branch.trim()) {
      defaultBranch = metaJson.default_branch.trim();
    }
  } catch {
    defaultBranch = 'main';
  }

  let treeRes: Response;
  try {
    treeRes = await fetchImpl(
      `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`,
      {
        method: 'GET',
        headers: { Accept: 'application/vnd.github+json' },
      },
    );
  } catch (err) {
    throw new Error(
      `Network error fetching repository tree: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (treeRes.status === 403 || treeRes.status === 429) {
    const fallback = await probeRawFallbackFiles(
      owner,
      repo,
      [defaultBranch, 'main', 'master'],
      fetchImpl,
    );
    if (fallback) {
      return {
        owner,
        repo,
        defaultBranch: fallback.branch,
        files: fallback.files,
        truncated: false,
        capped: false,
        rateLimitedFallback: true,
        notice: 'GitHub API rate limit reached; showing common workflow files found via raw.githubusercontent.com.',
      };
    }
    throw new Error(
      'GitHub API rate limit reached (403/429). Paste a direct file URL (github.com/.../blob/... or raw.githubusercontent.com/...) to load without the API.',
    );
  }

  if (treeRes.status === 404) {
    throw new Error(
      'Repository tree not found (404). Make sure the repository is public and has at least one commit.',
    );
  }

  if (!treeRes.ok) {
    throw new Error(`Failed to fetch repository file tree (HTTP ${treeRes.status}).`);
  }

  const treeJson = (await treeRes.json()) as {
    truncated?: boolean;
    tree?: Array<{ path?: string; type?: string; size?: number }>;
  };

  const truncated = Boolean(treeJson.truncated);
  const rawEntries = Array.isArray(treeJson.tree) ? treeJson.tree : [];

  const discovered: GitHubDiscoveredFile[] = [];
  for (const entry of rawEntries) {
    if (entry?.type !== 'blob' || typeof entry.path !== 'string') continue;
    if (!YAML_EXT_RE.test(entry.path)) continue;
    if (isIgnoredYamlPath(entry.path)) continue;
    discovered.push({
      path: entry.path,
      kind: classifyYamlPath(entry.path),
      ...(typeof entry.size === 'number' ? { size: entry.size } : {}),
    });
  }

  discovered.sort((a, b) => {
    const diff = KIND_PRIORITY[a.kind] - KIND_PRIORITY[b.kind];
    if (diff !== 0) return diff;
    return a.path.localeCompare(b.path);
  });

  if (discovered.length === 0) {
    throw new Error('No workflow or YAML files found in this public repository.');
  }

  const capped = discovered.length > maxFiles;
  const files = capped ? discovered.slice(0, maxFiles) : discovered;

  const notices: string[] = [];
  if (truncated) {
    notices.push('GitHub truncated the recursive file tree for this large repository; some YAML files may not be listed.');
  }
  if (capped) {
    notices.push(`Showing the first ${maxFiles} of ${discovered.length} YAML files.`);
  }

  return {
    owner,
    repo,
    defaultBranch,
    files,
    truncated,
    capped,
    rateLimitedFallback: false,
    ...(notices.length > 0 ? { notice: notices.join(' ') } : {}),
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
      `GitHub rate limit or access denied (${response.status}). Wait a moment or paste a direct file URL.`,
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
