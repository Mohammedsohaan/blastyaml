'use client';

import { useMemo, useState } from 'react';
import {
  buildSecretPermissionMatrix,
  buildSplitDagComparison,
  renderShareCardSvg,
  type HeatmapRiskLevel,
} from '@/workers/client';

export interface VisualExportsPanelProps {
  open: boolean;
  onToggleOpen: () => void;
  workflowYaml: string;
  presetName: string;
  beforeRuleIds: string[];
  afterRuleIds: string[];
}

type ExportTab = 'diff' | 'heatmap' | 'share';

const CELL_STYLE: Record<HeatmapRiskLevel, string> = {
  none: 'bg-[#09090b] text-zinc-700',
  read: 'bg-sky-950/60 text-sky-300',
  write: 'bg-amber-950/60 text-amber-300',
  critical: 'bg-red-950/80 text-red-300 font-semibold',
};

const CELL_LABEL: Record<HeatmapRiskLevel, string> = {
  none: '·',
  read: 'R',
  write: 'W',
  critical: 'C',
};

export function VisualExportsPanel({
  open,
  onToggleOpen,
  workflowYaml,
  presetName,
  beforeRuleIds,
  afterRuleIds,
}: VisualExportsPanelProps) {
  const [tab, setTab] = useState<ExportTab>('diff');

  const comparison = useMemo(
    () => buildSplitDagComparison(beforeRuleIds, afterRuleIds),
    [beforeRuleIds, afterRuleIds],
  );

  const matrix = useMemo(
    () =>
      buildSecretPermissionMatrix([
        {
          filePath: '.github/workflows/workflow.yml',
          source: workflowYaml,
          doc: null,
        },
      ]),
    [workflowYaml],
  );

  const shareSvg = useMemo(
    () =>
      renderShareCardSvg({
        title: `BlastYAML Audit · ${presetName}`,
        scoreBefore: comparison.scoreBefore,
        scoreAfter: comparison.scoreAfter,
        findingsResolved: comparison.resolvedRuleIds.length,
        presetName,
      }),
    [comparison, presetName],
  );

  const handleDownloadSvg = () => {
    const blob = new Blob([shareSvg], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `blastyaml-share-card-${presetName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.svg`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <section
      aria-label="Visual Exports and Blast-Radius Matrix"
      className="border-t border-[#27272a] bg-[#0d0d10] font-mono text-xs"
    >
      <div className="flex items-center justify-between gap-2 px-3 py-1.5">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onToggleOpen}
            className="text-[10px] font-semibold tracking-wider text-zinc-400 uppercase hover:text-zinc-100"
          >
            {open ? '▼' : '▸'} Insights &amp; Exports
          </button>
          {open && (
            <div className="ml-2 flex items-center gap-1">
              {(
                [
                  ['diff', 'Split Diff'],
                  ['heatmap', 'Heatmap'],
                  ['share', 'Share Card'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setTab(id)}
                  className={`border px-2 py-0.5 text-[10px] uppercase transition-colors ${
                    tab === id
                      ? 'border-zinc-400 bg-zinc-800 text-zinc-100'
                      : 'border-[#27272a] bg-[#111113] text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex items-center gap-3 text-[10px] text-zinc-400">
          <span>
            RISK:{' '}
            <strong className="text-red-400">{comparison.scoreBefore}</strong> →{' '}
            <strong className="text-emerald-400">{comparison.scoreAfter}</strong>
          </span>
          <span>
            DELTA:{' '}
            <strong
              className={
                comparison.riskDeltaPercent <= 0
                  ? 'text-emerald-400'
                  : 'text-red-400'
              }
            >
              {comparison.riskDeltaPercent > 0 ? '+' : ''}
              {comparison.riskDeltaPercent}%
            </strong>
          </span>
        </div>
      </div>

      {open && (
        <div className="max-h-[200px] overflow-auto border-t border-[#1e1e22] p-3">
          {tab === 'diff' && (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="border border-[#27272a] bg-[#111113] p-2">
                <div className="mb-1 text-[10px] font-semibold tracking-wider text-emerald-400 uppercase">
                  Resolved ({comparison.resolvedRuleIds.length})
                </div>
                {comparison.resolvedRuleIds.length === 0 ? (
                  <p className="text-[11px] text-zinc-500">
                    Apply Auto-Harden to see resolved rules.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {comparison.resolvedRuleIds.map((id) => (
                      <span
                        key={id}
                        className="border border-emerald-500/40 bg-emerald-950/40 px-1.5 py-0.5 text-[10px] text-emerald-300"
                      >
                        {id}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="border border-[#27272a] bg-[#111113] p-2">
                <div className="mb-1 text-[10px] font-semibold tracking-wider text-amber-400 uppercase">
                  Remaining ({comparison.remainingRuleIds.length})
                </div>
                {comparison.remainingRuleIds.length === 0 ? (
                  <p className="text-[11px] text-zinc-500">None remaining.</p>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {comparison.remainingRuleIds.map((id) => (
                      <span
                        key={id}
                        className="border border-amber-500/40 bg-amber-950/40 px-1.5 py-0.5 text-[10px] text-amber-300"
                      >
                        {id}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="border border-[#27272a] bg-[#111113] p-2">
                <div className="mb-1 text-[10px] font-semibold tracking-wider text-zinc-300 uppercase">
                  Risk Summary
                </div>
                <p className="text-[11px] text-zinc-300">
                  Before: <span className="text-red-400">{comparison.scoreBefore}/100</span>{' '}
                  · After: <span className="text-emerald-400">{comparison.scoreAfter}/100</span>
                </p>
                <p className="mt-1 text-[10px] text-zinc-500">
                  Introduced: {comparison.introducedRuleIds.length} rule(s)
                </p>
              </div>
            </div>
          )}

          {tab === 'heatmap' && (
            <div className="overflow-x-auto">
              {matrix.rows.length === 0 ? (
                <p className="text-[11px] text-zinc-500">
                  No jobs parsed for heatmap matrix.
                </p>
              ) : (
                <table className="w-full border-collapse text-[10px]">
                  <thead>
                    <tr className="border-b border-[#27272a] text-zinc-400">
                      <th className="sticky left-0 bg-[#0d0d10] px-2 py-1 text-left uppercase">
                        Job
                      </th>
                      {matrix.columns.map((col) => (
                        <th
                          key={col}
                          className="whitespace-nowrap border-l border-[#1e1e22] px-1.5 py-1 text-center font-normal"
                          title={col}
                        >
                          {col.replace(/^secret:/, '$').replace(/^oidc:/, '')}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {matrix.rows.map((row) => (
                      <tr
                        key={`${row.filePath}:${row.jobId}`}
                        className="border-b border-[#1e1e22]"
                      >
                        <td className="sticky left-0 bg-[#0d0d10] px-2 py-1 font-semibold text-zinc-200">
                          {row.jobId}
                        </td>
                        {matrix.columns.map((col) => {
                          const risk = row.cells[col] ?? 'none';
                          return (
                            <td
                              key={col}
                              title={`${row.jobId} · ${col}: ${risk}`}
                              className={`border-l border-[#1e1e22] px-1.5 py-1 text-center ${CELL_STYLE[risk]}`}
                            >
                              {CELL_LABEL[risk]}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {tab === 'share' && (
            <div className="flex flex-col items-start gap-2 md:flex-row md:items-center">
              <div
                className="w-full max-w-[320px] shrink-0 overflow-hidden border border-[#27272a] bg-[#09090b]"
                // SVG is deterministically generated with escapeXml from local metrics
                dangerouslySetInnerHTML={{
                  __html: shareSvg.replace(
                    'width="1200" height="630"',
                    'style="width:100%;height:auto;display:block"',
                  ),
                }}
              />
              <div className="flex flex-col gap-2">
                <p className="text-[11px] text-zinc-300">
                  Zero-backend SVG summary card generated locally for{' '}
                  <span className="font-semibold text-zinc-100">{presetName}</span>.
                </p>
                <button
                  type="button"
                  onClick={handleDownloadSvg}
                  className="w-fit border border-zinc-400 bg-zinc-100 px-3 py-1 text-[10px] font-semibold tracking-wider text-[#09090b] uppercase transition-colors hover:bg-white"
                >
                  Download .SVG Card
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
