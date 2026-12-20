'use client';

import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  discoverGitHubYamlFiles,
  fetchGitHubWorkflow,
  isDirectGitHubFileInput,
  type GitHubRepoDiscoveryResult,
  type GitHubYamlKind,
} from '@/lib/githubLoader';
import type { OfflineLockGuard } from '@/workers/client';

export interface GitHubLoaderModalProps {
  open: boolean;
  onClose: () => void;
  onLoadYaml: (yaml: string, label: string) => void;
  offlineGuard?: OfflineLockGuard;
}

const KIND_BADGE_STYLE: Record<GitHubYamlKind, string> = {
  workflow: 'border-red-500/50 bg-red-950/50 text-red-200',
  action: 'border-amber-500/50 bg-amber-950/50 text-amber-200',
  other: 'border-zinc-700 bg-zinc-900 text-zinc-300',
};

const KIND_BADGE_LABEL: Record<GitHubYamlKind, string> = {
  workflow: 'WORKFLOW',
  action: 'ACTION',
  other: 'OTHER YAML',
};

export function GitHubLoaderModal({
  open,
  onClose,
  onLoadYaml,
  offlineGuard,
}: GitHubLoaderModalProps) {
  const [urlOrRepo, setUrlOrRepo] = useState('');
  const [filterText, setFilterText] = useState('');
  const [discovery, setDiscovery] = useState<GitHubRepoDiscoveryResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingPath, setLoadingPath] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !loading && !loadingPath) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, loading, loadingPath, onClose]);

  const filteredFiles = useMemo(() => {
    if (!discovery) return [];
    const q = filterText.trim().toLowerCase();
    if (!q) return discovery.files;
    return discovery.files.filter(
      (f) => f.path.toLowerCase().includes(q) || f.kind.includes(q),
    );
  }, [discovery, filterText]);

  if (!open) return null;

  const getGuardedFetch = (targetUrl: string): typeof fetch => {
    if (offlineGuard) {
      offlineGuard.assertNetworkAllowed(targetUrl);
      return offlineGuard.wrapFetch(globalThis.fetch);
    }
    return globalThis.fetch;
  };

  const handleLoadDiscoveredFile = async (
    owner: string,
    repo: string,
    branch: string,
    filePath: string,
  ) => {
    setError(null);
    setLoadingPath(filePath);
    try {
      const fetchImpl = getGuardedFetch('https://raw.githubusercontent.com/');
      const result = await fetchGitHubWorkflow(
        `${owner}/${repo}`,
        filePath,
        branch,
        fetchImpl,
      );
      onLoadYaml(result.yaml, result.displayPath);
      setDiscovery(null);
      setFilterText('');
      onClose();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to fetch selected file from GitHub.',
      );
    } finally {
      setLoadingPath(null);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setDiscovery(null);
    setFilterText('');
    setLoading(true);
    try {
      const trimmed = urlOrRepo.trim();
      if (isDirectGitHubFileInput(trimmed)) {
        const fetchImpl = getGuardedFetch('https://raw.githubusercontent.com/');
        const result = await fetchGitHubWorkflow(trimmed, undefined, 'main', fetchImpl);
        onLoadYaml(result.yaml, result.displayPath);
        onClose();
        return;
      }

      const fetchImpl = getGuardedFetch('https://api.github.com/');
      const found = await discoverGitHubYamlFiles(trimmed, { fetchImpl });

      if (found.files.length === 1) {
        const only = found.files[0];
        const rawFetch = getGuardedFetch('https://raw.githubusercontent.com/');
        const result = await fetchGitHubWorkflow(
          `${found.owner}/${found.repo}`,
          only.path,
          found.defaultBranch,
          rawFetch,
        );
        onLoadYaml(result.yaml, result.displayPath);
        onClose();
        return;
      }

      setDiscovery(found);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load repository from GitHub.',
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="github-loader-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-3 sm:p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget && !loading && !loadingPath) onClose();
      }}
    >
      <div className="flex max-h-[88vh] w-full max-w-xl flex-col overflow-hidden rounded-none border border-zinc-700 bg-[#111113] text-zinc-100">
        <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
          <h2
            id="github-loader-title"
            className="font-mono text-xs font-semibold tracking-wider text-zinc-100 uppercase"
          >
            Load Public Workflow from GitHub
          </h2>
          <button
            type="button"
            onClick={onClose}
            disabled={loading || Boolean(loadingPath)}
            className="rounded-none border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[11px] text-zinc-400 uppercase hover:border-zinc-600 hover:text-zinc-100 disabled:opacity-40"
          >
            Close
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3 border-b border-zinc-800 p-4">
          <p className="text-xs leading-relaxed text-zinc-400">
            Discovers YAML files read-only via{' '}
            <code className="font-mono text-zinc-300">api.github.com</code> and fetches
            file contents from{' '}
            <code className="font-mono text-zinc-300">raw.githubusercontent.com</code> in
            your browser. Zero backend, zero token required.
          </p>

          <label className="block space-y-1">
            <span className="font-mono text-[11px] tracking-wider text-zinc-400 uppercase">
              GitHub Repo URL, owner/repo, or Direct File URL
            </span>
            <input
              type="text"
              value={urlOrRepo}
              onChange={(e) => setUrlOrRepo(e.target.value)}
              placeholder="owner/repo or https://github.com/owner/repo/blob/main/.github/workflows/ci.yml"
              className="w-full rounded-none border border-zinc-800 bg-[#09090b] px-2.5 py-2 font-mono text-xs text-zinc-100 outline-none placeholder:text-zinc-600 focus:border-zinc-500"
              autoFocus
            />
          </label>

          {error && (
            <div
              role="alert"
              className="rounded-none border border-red-500/50 bg-red-950/40 px-3 py-2 font-mono text-[11px] text-red-200"
            >
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              disabled={loading || Boolean(loadingPath)}
              className="h-8 rounded-none border border-zinc-800 bg-[#09090b] px-3 font-mono text-[11px] tracking-wider text-zinc-300 uppercase hover:border-zinc-600 disabled:opacity-40"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || Boolean(loadingPath) || !urlOrRepo.trim()}
              className="h-8 rounded-none border border-zinc-500 bg-zinc-100 px-3 font-mono text-[11px] font-medium tracking-wider text-zinc-950 uppercase hover:bg-white disabled:cursor-not-allowed disabled:border-zinc-800 disabled:bg-zinc-900 disabled:text-zinc-500"
            >
              {loading
                ? 'Scanning...'
                : isDirectGitHubFileInput(urlOrRepo)
                  ? 'Load File'
                  : 'Scan Repo'}
            </button>
          </div>
        </form>

        {discovery && (
          <div className="flex min-h-0 flex-1 flex-col">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-[#0d0d10] px-4 py-2 font-mono text-[11px]">
              <span className="truncate text-zinc-300">
                {discovery.owner}/{discovery.repo} ({discovery.defaultBranch}) &middot;{' '}
                {discovery.files.length} YAML file(s)
              </span>
              <input
                type="text"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter paths..."
                aria-label="Filter discovered YAML files"
                className="w-full rounded-none border border-zinc-800 bg-[#09090b] px-2 py-1 font-mono text-[11px] text-zinc-100 outline-none placeholder:text-zinc-600 focus:border-zinc-500 sm:w-48"
              />
            </div>

            {discovery.notice && (
              <div className="border-b border-amber-500/40 bg-amber-950/30 px-4 py-1.5 font-mono text-[10px] text-amber-200">
                {discovery.notice}
              </div>
            )}

            <ul className="min-h-0 flex-1 divide-y divide-zinc-800/80 overflow-y-auto overflow-x-hidden">
              {filteredFiles.length === 0 ? (
                <li className="px-4 py-4 font-mono text-xs text-zinc-500">
                  No YAML files match &ldquo;{filterText}&rdquo;.
                </li>
              ) : (
                filteredFiles.map((file) => {
                  const isBusy = loadingPath === file.path;
                  return (
                    <li key={file.path}>
                      <button
                        type="button"
                        disabled={Boolean(loadingPath)}
                        onClick={() =>
                          void handleLoadDiscoveredFile(
                            discovery.owner,
                            discovery.repo,
                            discovery.defaultBranch,
                            file.path,
                          )
                        }
                        className="flex w-full items-center justify-between gap-2 px-4 py-2 text-left font-mono text-[11px] transition-colors hover:bg-zinc-900 disabled:opacity-50"
                      >
                        <span className="min-w-0 truncate text-zinc-200" title={file.path}>
                          {file.path}
                        </span>
                        <span
                          className={`shrink-0 rounded-none border px-1.5 py-0.5 text-[9px] font-semibold tracking-wider uppercase ${KIND_BADGE_STYLE[file.kind]}`}
                        >
                          {isBusy ? 'LOADING...' : KIND_BADGE_LABEL[file.kind]}
                        </span>
                      </button>
                    </li>
                  );
                })
              )}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
