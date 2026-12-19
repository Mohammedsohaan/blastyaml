'use client';

import { useState, type FormEvent } from 'react';
import { fetchGitHubWorkflow } from '@/lib/githubLoader';

export interface GitHubLoaderModalProps {
  open: boolean;
  onClose: () => void;
  onLoadYaml: (yaml: string, label: string) => void;
}

export function GitHubLoaderModal({
  open,
  onClose,
  onLoadYaml,
}: GitHubLoaderModalProps) {
  const [urlOrRepo, setUrlOrRepo] = useState('');
  const [workflowPath, setWorkflowPath] = useState('.github/workflows/ci.yml');
  const [gitRef, setGitRef] = useState('main');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const isFullUrl = /^https?:\/\//i.test(urlOrRepo.trim());
  const hasInlinePath =
    !isFullUrl && urlOrRepo.includes(':') && !urlOrRepo.startsWith('http');

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const result = await fetchGitHubWorkflow(
        urlOrRepo,
        isFullUrl || hasInlinePath ? undefined : workflowPath,
        gitRef,
      );
      onLoadYaml(result.yaml, result.displayPath);
      setError(null);
      onClose();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load workflow from GitHub.',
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
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget && !loading) onClose();
      }}
    >
      <div className="w-full max-w-lg border border-zinc-700 bg-[#111113] text-zinc-100">
        <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
          <h2
            id="github-loader-title"
            className="font-mono text-xs font-semibold uppercase tracking-wider text-zinc-100"
          >
            Load Public Workflow from GitHub
          </h2>
          <button
            type="button"
            onClick={onClose}
            disabled={loading}
            className="border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[11px] uppercase text-zinc-400 hover:border-zinc-600 hover:text-zinc-100 disabled:opacity-40"
          >
            Close
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5 p-4">
          <p className="text-xs text-zinc-400">
            Fetches read-only workflow YAML directly from{' '}
            <code className="font-mono text-zinc-300">raw.githubusercontent.com</code>{' '}
            in your browser. No backend or GitHub token required.
          </p>

          <label className="block space-y-1">
            <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
              GitHub URL or owner/repo
            </span>
            <input
              type="text"
              value={urlOrRepo}
              onChange={(e) => setUrlOrRepo(e.target.value)}
              placeholder="https://github.com/owner/repo/blob/main/.github/workflows/ci.yml"
              className="w-full border border-zinc-800 bg-[#09090b] px-2.5 py-2 font-mono text-xs text-zinc-100 outline-none placeholder:text-zinc-600 focus:border-zinc-500"
              autoFocus
            />
          </label>

          {!isFullUrl && !hasInlinePath && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <label className="block space-y-1 sm:col-span-2">
                <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                  Workflow Path
                </span>
                <input
                  type="text"
                  value={workflowPath}
                  onChange={(e) => setWorkflowPath(e.target.value)}
                  placeholder=".github/workflows/ci.yml"
                  className="w-full border border-zinc-800 bg-[#09090b] px-2.5 py-1.5 font-mono text-xs text-zinc-100 outline-none focus:border-zinc-500"
                />
              </label>
              <label className="block space-y-1">
                <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                  Branch / Ref
                </span>
                <input
                  type="text"
                  value={gitRef}
                  onChange={(e) => setGitRef(e.target.value)}
                  placeholder="main"
                  className="w-full border border-zinc-800 bg-[#09090b] px-2.5 py-1.5 font-mono text-xs text-zinc-100 outline-none focus:border-zinc-500"
                />
              </label>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="border border-red-500/50 bg-red-950/40 px-3 py-2 font-mono text-[11px] text-red-200"
            >
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-zinc-800 pt-3">
            <button
              type="button"
              onClick={onClose}
              disabled={loading}
              className="h-8 border border-zinc-800 bg-[#09090b] px-3 font-mono text-[11px] uppercase tracking-wider text-zinc-300 hover:border-zinc-600 disabled:opacity-40"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || !urlOrRepo.trim()}
              className="h-8 border border-zinc-500 bg-zinc-100 px-3 font-mono text-[11px] font-medium uppercase tracking-wider text-zinc-950 hover:bg-white disabled:cursor-not-allowed disabled:border-zinc-800 disabled:bg-zinc-900 disabled:text-zinc-500"
            >
              {loading ? 'Fetching...' : 'Load Workflow'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
