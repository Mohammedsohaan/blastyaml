'use client';

import { useMemo, useState } from 'react';
import type {
  Finding,
  HardeningPatch,
  ParseErrorInfo,
  Severity,
} from '@/workers/client';

export interface HardeningDrawerProps {
  open: boolean;
  onToggleOpen: () => void;
  activeTab: 'findings' | 'diff';
  onChangeTab: (tab: 'findings' | 'diff') => void;
  findings: Finding[];
  v3Insights?: Record<string, { eli5: string; attackProof: string; tier: string }>;
  v3FindingsCount?: number;
  yamlErrors?: ParseErrorInfo[];
  selectedFinding: Finding | null;
  onSelectFinding: (finding: Finding) => void;
  patch: HardeningPatch | null;
  onApplyPatch: () => void;
}

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: 'border-red-500/70 bg-red-950/70 text-red-300',
  high: 'border-orange-500/70 bg-orange-950/60 text-orange-300',
  medium: 'border-amber-500/60 bg-amber-950/50 text-amber-300',
  low: 'border-zinc-700 bg-zinc-900 text-zinc-300',
};

export function HardeningDrawer({
  open,
  onToggleOpen,
  activeTab,
  onChangeTab,
  findings,
  v3Insights = {},
  v3FindingsCount,
  yamlErrors = [],
  selectedFinding,
  onSelectFinding,
  patch,
  onApplyPatch,
}: HardeningDrawerProps) {
  const [diffMode, setDiffMode] = useState<'unified' | 'split'>('unified');
  const hasYamlErrors = yamlErrors.length > 0;

  const canApplyPatch = Boolean(
    !hasYamlErrors &&
      patch &&
      patch.appliedFindingIds.length > 0 &&
      patch.patchedYaml !== patch.originalYaml,
  );

  const unifiedLines = useMemo(() => {
    if (!patch || !patch.unifiedDiff) return [];
    return patch.unifiedDiff.split('\n');
  }, [patch]);

  const splitLines = useMemo(() => {
    if (!patch) return { orig: [] as string[], next: [] as string[] };
    return {
      orig: patch.originalYaml.split(/\r?\n/),
      next: patch.patchedYaml.split(/\r?\n/),
    };
  }, [patch]);

  return (
    <section
      aria-label="Findings and deterministic hardening diff drawer"
      className="flex flex-col border-t border-zinc-800 bg-[#09090b]"
    >
      {/* Drawer Tab Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-[#111113] px-3 py-1.5">
        <div className="flex items-center gap-1 font-mono text-xs">
          <button
            type="button"
            onClick={() => {
              onChangeTab('findings');
              if (!open) onToggleOpen();
            }}
            className={`border px-2.5 py-1 uppercase tracking-wider transition-colors duration-150 ${
              open && activeTab === 'findings'
                ? 'border-zinc-500 bg-[#09090b] text-zinc-100'
                : 'border-zinc-800 bg-transparent text-zinc-400 hover:border-zinc-700 hover:text-zinc-200'
            }`}
          >
            Findings ({findings.length})
            {typeof v3FindingsCount === 'number' && v3FindingsCount > findings.length
              ? ` · v3:${v3FindingsCount}`
              : ''}
          </button>

          <button
            type="button"
            onClick={() => {
              onChangeTab('diff');
              if (!open) onToggleOpen();
            }}
            className={`border px-2.5 py-1 uppercase tracking-wider transition-colors duration-150 ${
              open && activeTab === 'diff'
                ? 'border-zinc-500 bg-[#09090b] text-zinc-100'
                : 'border-zinc-800 bg-transparent text-zinc-400 hover:border-zinc-700 hover:text-zinc-200'
            }`}
          >
            Hardening Diff
            {patch && patch.appliedFindingIds.length > 0
              ? ` (${patch.appliedFindingIds.length} ready)`
              : ''}
          </button>
        </div>

        <div className="flex items-center gap-2">
          {open && activeTab === 'diff' && (
            <div className="flex items-center border border-zinc-800 bg-[#09090b] font-mono text-[10px]">
              <button
                type="button"
                onClick={() => setDiffMode('unified')}
                className={`px-2 py-1 uppercase ${
                  diffMode === 'unified'
                    ? 'bg-zinc-800 text-zinc-100'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Unified
              </button>
              <button
                type="button"
                onClick={() => setDiffMode('split')}
                className={`px-2 py-1 uppercase ${
                  diffMode === 'split'
                    ? 'bg-zinc-800 text-zinc-100'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                Side-by-Side
              </button>
            </div>
          )}

          <button
            type="button"
            disabled={!canApplyPatch}
            onClick={onApplyPatch}
            className="border border-emerald-600/70 bg-emerald-700 px-2.5 py-1 font-mono text-[11px] font-medium uppercase tracking-wider text-white transition-colors duration-150 hover:bg-emerald-600 disabled:cursor-not-allowed disabled:border-zinc-800 disabled:bg-zinc-900 disabled:text-zinc-500"
          >
            Apply Patch
          </button>

          <button
            type="button"
            onClick={onToggleOpen}
            className="border border-zinc-800 bg-[#09090b] px-2.5 py-1 font-mono text-[11px] uppercase text-zinc-400 transition-colors duration-150 hover:border-zinc-600 hover:text-zinc-100"
          >
            {open ? 'Collapse' : 'Expand'}
          </button>
        </div>
      </div>

      {/* Drawer Content */}
      {open && (
        <div className="h-[240px] overflow-auto bg-[#09090b]">
          {activeTab === 'findings' ? (
            hasYamlErrors ? (
              <div
                role="alert"
                className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center font-mono text-xs"
              >
                <span className="border border-red-500/60 bg-red-950/60 px-2 py-0.5 text-[10px] uppercase tracking-wider text-red-300">
                  {yamlErrors.length} YAML Syntax Error
                  {yamlErrors.length > 1 ? 's' : ''}
                </span>
                <span className="text-red-300">
                  Cannot analyze workflow — fix YAML syntax errors first.
                </span>
                {yamlErrors[0] && (
                  <span className="max-w-2xl text-[11px] text-zinc-400">
                    {yamlErrors[0].range
                      ? `L${yamlErrors[0].range.start.line}:${yamlErrors[0].range.start.col} — `
                      : ''}
                    {yamlErrors[0].message}
                  </span>
                )}
              </div>
            ) : findings.length === 0 ? (
              <div className="flex h-full items-center justify-center p-6 font-mono text-xs text-emerald-400">
                0 findings detected. Workflow meets BlastYAML baseline security checks.
              </div>
            ) : (
              <div className="divide-y divide-zinc-800/80">
                {findings.map((finding) => {
                  const isSelected = selectedFinding?.id === finding.id;
                  return (
                    <div
                      key={finding.id}
                      onClick={() => onSelectFinding(finding)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onSelectFinding(finding);
                        }
                      }}
                      className={`flex cursor-pointer flex-col gap-1.5 px-4 py-2.5 transition-colors duration-150 hover:bg-[#111113] ${
                        isSelected
                          ? 'border-l-2 border-l-red-500 bg-[#111113]'
                          : ''
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`border px-1.5 py-0.5 font-mono text-[10px] uppercase ${SEVERITY_BADGE[finding.severity]}`}
                          >
                            {finding.severity}
                          </span>
                          <span className="font-mono text-xs font-semibold text-zinc-200">
                            {finding.ruleId}
                          </span>
                          <span className="text-sm font-medium text-zinc-100">
                            {finding.title}
                          </span>
                        </div>
                        <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-zinc-400">
                          <span>
                            L{finding.range.start.line}:{finding.range.start.col}
                          </span>
                          {finding.cwe && (
                            <span className="text-zinc-500">{finding.cwe}</span>
                          )}
                          <span className="text-red-400 underline decoration-red-500/40 underline-offset-4">
                            Inspect Line &amp; DAG
                          </span>
                        </div>
                      </div>
                      <p className="text-xs leading-relaxed text-zinc-400">
                        {v3Insights[finding.ruleId]?.eli5 ?? finding.description}
                      </p>
                      {v3Insights[finding.ruleId]?.attackProof && (
                        <details
                          className="border border-zinc-800 bg-[#09090b] px-2.5 py-1.5"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <summary className="cursor-pointer font-mono text-[10px] uppercase tracking-wider text-zinc-400 hover:text-zinc-200">
                            Attack Proof · Tier: {v3Insights[finding.ruleId].tier}
                          </summary>
                          <pre className="mt-1.5 whitespace-pre-wrap font-mono text-[10px] leading-relaxed text-zinc-300">
                            {v3Insights[finding.ruleId].attackProof}
                          </pre>
                        </details>
                      )}
                      <div className="flex flex-wrap items-center gap-4 font-mono text-[11px]">
                        <span className="text-zinc-500">
                          EVIDENCE:{' '}
                          <code className="text-zinc-300">
                            {finding.evidence}
                          </code>
                        </span>
                        <span className="text-zinc-500">
                          FIX:{' '}
                          <span className="text-zinc-300">
                            {finding.remediation}
                          </span>
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )
          ) : (
            <div className="p-3 font-mono text-xs">
              {!patch || patch.unifiedDiff === '' ? (
                <div className="flex h-[200px] flex-col items-center justify-center gap-2 text-center text-zinc-400">
                  {hasYamlErrors ? (
                    <span className="text-red-300">
                      Cannot generate hardening diff — fix YAML syntax errors first.
                    </span>
                  ) : findings.length === 0 ? (
                    <span className="text-emerald-400">
                      No hardening patch required — workflow has 0 findings.
                    </span>
                  ) : (
                    <>
                      <span className="text-amber-300">
                        No deterministic auto-patch edits apply cleanly to the remaining findings.
                      </span>
                      <span className="max-w-xl text-[11px] text-zinc-500">
                        Third-party action tags without verified upstream commit SHAs must be pinned manually after inspecting the repository tags.
                      </span>
                    </>
                  )}
                </div>
              ) : (
                <>
                  {patch.skippedFindingIds.length > 0 && (
                    <div className="mb-2 border border-amber-500/40 bg-amber-950/30 px-3 py-1.5 text-[11px] text-amber-200">
                      Manual verification required for{' '}
                      {patch.skippedFindingIds.join(', ')} (unknown external action SHAs are never fabricated).
                    </div>
                  )}

                  {diffMode === 'unified' ? (
                    <pre className="overflow-x-auto border border-zinc-800 bg-[#111113] p-3 leading-relaxed">
                      {unifiedLines.map((line, i) => {
                        let cls = 'text-zinc-300';
                        if (line.startsWith('+++') || line.startsWith('---')) {
                          cls = 'text-zinc-400 font-semibold';
                        } else if (line.startsWith('@@')) {
                          cls = 'text-sky-400 bg-sky-950/30';
                        } else if (line.startsWith('+')) {
                          cls = 'text-emerald-300 bg-emerald-950/35';
                        } else if (line.startsWith('-')) {
                          cls = 'text-red-300 bg-red-950/35';
                        }
                        return (
                          <div key={i} className={`px-1 ${cls}`}>
                            {line || ' '}
                          </div>
                        );
                      })}
                    </pre>
                  ) : (
                    <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
                      <div className="border border-zinc-800 bg-[#111113]">
                        <div className="border-b border-zinc-800 px-3 py-1 text-[10px] uppercase tracking-wider text-red-300">
                          Original YAML
                        </div>
                        <pre className="overflow-x-auto p-3 text-zinc-400">
                          {splitLines.orig.map((l, idx) => (
                            <div key={idx}>
                              <span className="mr-3 inline-block w-6 select-none text-right text-zinc-600 tabular-nums">
                                {idx + 1}
                              </span>
                              {l}
                            </div>
                          ))}
                        </pre>
                      </div>
                      <div className="border border-zinc-800 bg-[#111113]">
                        <div className="border-b border-zinc-800 px-3 py-1 text-[10px] uppercase tracking-wider text-emerald-300">
                          Hardened YAML ({patch.appliedFindingIds.length} fixes)
                        </div>
                        <pre className="overflow-x-auto p-3 text-zinc-200">
                          {splitLines.next.map((l, idx) => (
                            <div key={idx}>
                              <span className="mr-3 inline-block w-6 select-none text-right text-zinc-600 tabular-nums">
                                {idx + 1}
                              </span>
                              {l}
                            </div>
                          ))}
                        </pre>
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
