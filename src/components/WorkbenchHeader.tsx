'use client';

import Link from 'next/link';
import type { BreachPreset2026 } from '@/data/breachPresets2026';
import type { WorkflowFixture, WorkflowPreset } from '@/presets';
import type { AnalysisSummary, HardeningPatch, RulePersona } from '@/workers/client';

export interface WorkbenchHeaderProps {
  presets: WorkflowPreset[];
  v2Fixtures: WorkflowFixture[];
  breachPresets2026: readonly BreachPreset2026[];
  activePresetId:
    | WorkflowPreset['id']
    | WorkflowFixture['id']
    | BreachPreset2026['id']
    | 'custom';
  onSelectPreset: (
    id: WorkflowPreset['id'] | WorkflowFixture['id'] | BreachPreset2026['id'],
  ) => void;
  persona: RulePersona;
  onChangePersona: (persona: RulePersona) => void;
  offlineLocked: boolean;
  onToggleOfflineLock: () => void;
  onOpenCommandPalette: () => void;
  summary: AnalysisSummary | null;
  patch: HardeningPatch | null;
  parseErrorCount?: number;
  isAnalyzing: boolean;
  durationMs: number | null;
  onAutoHarden: () => void;
  onExportSarif: () => void;
  onCopyShareLink: () => void;
  shareStatus?: string | null;
  onOpenGitHubLoader: () => void;
  onOpenPolicyModal: () => void;
  policyOverrideCount?: number;
  onCopyPrComment: () => void;
  prCopyStatus?: string | null;
  drawerOpen: boolean;
  onToggleDrawer: () => void;
}

const BLAST_BADGE_STYLES: Record<AnalysisSummary['blastRadius'], string> = {
  critical: 'border-red-500/60 bg-red-950/60 text-red-300',
  high: 'border-orange-500/60 bg-orange-950/50 text-orange-300',
  moderate: 'border-amber-500/50 bg-amber-950/40 text-amber-300',
  low: 'border-zinc-600 bg-zinc-900 text-zinc-300',
  none: 'border-emerald-600/60 bg-emerald-950/50 text-emerald-300',
};

export function WorkbenchHeader({
  presets,
  v2Fixtures,
  breachPresets2026,
  activePresetId,
  onSelectPreset,
  persona,
  onChangePersona,
  offlineLocked,
  onToggleOfflineLock,
  onOpenCommandPalette,
  summary,
  patch,
  parseErrorCount = 0,
  isAnalyzing,
  durationMs,
  onAutoHarden,
  onExportSarif,
  onCopyShareLink,
  shareStatus,
  onOpenGitHubLoader,
  onOpenPolicyModal,
  policyOverrideCount = 0,
  onCopyPrComment,
  prCopyStatus,
  drawerOpen,
  onToggleDrawer,
}: WorkbenchHeaderProps) {
  const hasParseErrors = parseErrorCount > 0;
  const canAutoHarden = Boolean(
    !hasParseErrors &&
      patch &&
      patch.appliedFindingIds.length > 0 &&
      patch.patchedYaml !== patch.originalYaml,
  );
  const blast = summary?.blastRadius ?? 'none';
  const badgeStyle =
    !isAnalyzing && hasParseErrors
      ? 'border-red-500/60 bg-red-950/60 text-red-300'
      : BLAST_BADGE_STYLES[blast];

  return (
    <header className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-[#09090b] px-3 py-2 text-zinc-100 xl:flex-nowrap xl:px-4">
      {/* Left: Brand + Preset Switcher */}
      <div className="flex min-w-0 flex-wrap items-center gap-2.5 xl:flex-nowrap xl:gap-3">
        <div className="flex shrink-0 items-center gap-2">
          <svg
            aria-hidden="true"
            className="h-4 w-4 text-red-500"
            viewBox="0 0 16 16"
            fill="none"
          >
            <path
              d="M8 1L14.5 4.75V11.25L8 15L1.5 11.25V4.75L8 1Z"
              stroke="currentColor"
              strokeWidth="1.25"
            />
            <path
              d="M8 4.5V8.5M8 10.75V11.75"
              stroke="currentColor"
              strokeWidth="1.5"
            />
          </svg>
          <span className="font-mono text-sm font-semibold tracking-wider text-zinc-100">
            BLASTYAML
          </span>
          <span className="hidden border border-zinc-800 bg-[#111113] px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-widest text-zinc-400 2xl:inline-block">
            OFFLINE AST
          </span>
        </div>

        <div className="hidden h-4 w-px shrink-0 bg-zinc-800 sm:block" aria-hidden="true" />

        <label className="flex min-w-0 items-center gap-1.5 font-mono text-xs text-zinc-400">
          <span className="hidden shrink-0 uppercase tracking-wider text-zinc-500 2xl:inline">
            PRESET
          </span>
          <select
            aria-label="Select workflow preset"
            value={activePresetId}
            onChange={(e) => {
              const val = e.target.value;
              if (val !== 'custom') {
                onSelectPreset(
                  val as
                    | WorkflowPreset['id']
                    | WorkflowFixture['id']
                    | BreachPreset2026['id'],
                );
              }
            }}
            className="h-8 w-full max-w-[210px] truncate border border-zinc-800 bg-[#111113] px-2 font-mono text-xs text-zinc-100 outline-none transition-colors duration-150 hover:border-zinc-700 focus:border-zinc-500 xl:max-w-[230px] 2xl:max-w-[300px]"
          >
            {activePresetId === 'custom' && (
              <option value="custom">Custom Workflow (Modified)</option>
            )}
            <optgroup label="Core Scenarios">
              {presets.map((preset) => (
                <option key={preset.id} value={preset.id}>
                  {preset.name}: {preset.tagline}
                </option>
              ))}
            </optgroup>
            <optgroup label="V2 Fixture Library">
              {v2Fixtures.map((fixture) => (
                <option key={fixture.id} value={fixture.id}>
                  {fixture.name}: {fixture.tagline}
                </option>
              ))}
            </optgroup>
            <optgroup label="2026 Real-World Breaches">
              {breachPresets2026.map((preset) => (
                <option key={preset.id} value={preset.id}>
                  {preset.name}: {preset.tagline}
                </option>
              ))}
            </optgroup>
          </select>
        </label>
      </div>

      {/* Right: Telemetry, Actions, and /workflow Link */}
      <div className="flex shrink-0 flex-wrap items-center gap-1.5 xl:flex-nowrap">
        {/* Severity Counters */}
        <div
          aria-label="Finding severity summary"
          className="flex shrink-0 items-center border border-zinc-800 bg-[#111113] font-mono text-[11px] tabular-nums"
        >
          <span className="border-r border-zinc-800 px-1.5 py-1 text-red-400">
            CRIT {summary?.bySeverity.critical ?? 0}
          </span>
          <span className="border-r border-zinc-800 px-1.5 py-1 text-orange-400">
            HIGH {summary?.bySeverity.high ?? 0}
          </span>
          <span className="border-r border-zinc-800 px-1.5 py-1 text-amber-300">
            MED {summary?.bySeverity.medium ?? 0}
          </span>
          <span className="px-1.5 py-1 text-zinc-400">
            LOW {summary?.bySeverity.low ?? 0}
          </span>
        </div>

        {/* Blast Radius & Worker Status */}
        <div
          className={`shrink-0 whitespace-nowrap border px-2 py-1 font-mono text-[11px] uppercase tracking-wider tabular-nums ${badgeStyle}`}
        >
          {isAnalyzing
            ? 'SCANNING...'
            : hasParseErrors
              ? `YAML ERROR${parseErrorCount > 1 ? 'S' : ''} · ${parseErrorCount}`
              : summary?.passed
                ? 'HARDENED · 0'
                : `BLAST: ${blast} · ${summary?.riskScore ?? 0}/100`}
        </div>

        {durationMs !== null && !isAnalyzing && (
          <span className="hidden shrink-0 font-mono text-[11px] tabular-nums text-zinc-500 2xl:inline">
            {durationMs.toFixed(1)}ms
          </span>
        )}

        {/* Persona Toggle (Standard | Strict | Auditor) */}
        <div
          role="group"
          aria-label="Rule persona selector"
          className="flex h-8 shrink-0 items-center border border-zinc-800 bg-[#111113] font-mono text-[10px] uppercase"
        >
          {(['standard', 'strict', 'auditor'] as const).map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => onChangePersona(p)}
              className={`h-full px-1.5 transition-colors ${
                persona === p
                  ? 'bg-zinc-200 font-semibold text-zinc-950'
                  : 'text-zinc-400 hover:text-zinc-100'
              }`}
            >
              {p}
            </button>
          ))}
        </div>

        {/* 100% Offline / Air-Gapped Lock */}
        <button
          type="button"
          aria-pressed={offlineLocked}
          onClick={onToggleOfflineLock}
          title={
            offlineLocked
              ? 'Air-Gapped Offline Lock ACTIVE (outbound fetch blocked)'
              : 'Enable 100% Offline / Air-Gapped Lock'
          }
          className={`h-8 shrink-0 whitespace-nowrap border px-2 font-mono text-[10px] uppercase tracking-wider transition-colors ${
            offlineLocked
              ? 'border-emerald-500/70 bg-emerald-950/60 text-emerald-300'
              : 'border-zinc-800 bg-[#111113] text-zinc-400 hover:border-zinc-600 hover:text-zinc-100'
          }`}
        >
          {offlineLocked ? 'LOCKED' : 'OFFLINE'}
        </button>

        {/* Ctrl+K Command Palette */}
        <button
          type="button"
          onClick={onOpenCommandPalette}
          title="Open Command Palette (Ctrl+K / Cmd+K)"
          className="h-8 shrink-0 whitespace-nowrap border border-zinc-800 bg-[#111113] px-2 font-mono text-[10px] uppercase tracking-wider text-zinc-300 transition-colors hover:border-zinc-600 hover:bg-zinc-900"
        >
          Ctrl+K
        </button>

        {/* GitHub Loader */}
        <button
          type="button"
          onClick={onOpenGitHubLoader}
          title="Load workflow from public GitHub repo"
          className="h-8 shrink-0 whitespace-nowrap border border-zinc-800 bg-[#111113] px-2 font-mono text-[11px] uppercase tracking-wider text-zinc-200 transition-colors duration-150 hover:border-zinc-600 hover:bg-zinc-900"
        >
          GitHub
        </button>

        {/* Policy Pack */}
        <button
          type="button"
          onClick={onOpenPolicyModal}
          title="Configure local rule toggles & severity overrides"
          className="h-8 shrink-0 whitespace-nowrap border border-zinc-800 bg-[#111113] px-2 font-mono text-[11px] uppercase tracking-wider text-zinc-200 transition-colors duration-150 hover:border-zinc-600 hover:bg-zinc-900"
        >
          Policy{policyOverrideCount > 0 ? ` (${policyOverrideCount})` : ''}
        </button>

        {/* Share Link */}
        <button
          type="button"
          onClick={onCopyShareLink}
          title="Copy compressed shareable URL"
          className="h-8 shrink-0 whitespace-nowrap border border-zinc-800 bg-[#111113] px-2 font-mono text-[11px] uppercase tracking-wider text-zinc-200 transition-colors duration-150 hover:border-zinc-600 hover:bg-zinc-900"
        >
          {shareStatus ?? 'Share'}
        </button>

        {/* Copy PR Review Comment */}
        <button
          type="button"
          disabled={!summary || isAnalyzing}
          onClick={onCopyPrComment}
          title="Copy Markdown PR review comment"
          className="h-8 shrink-0 whitespace-nowrap border border-zinc-800 bg-[#111113] px-2 font-mono text-[11px] uppercase tracking-wider text-zinc-200 transition-colors duration-150 hover:border-zinc-600 hover:bg-zinc-900 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {prCopyStatus ?? 'PR MD'}
        </button>

        {/* Drawer Toggle */}
        <button
          type="button"
          onClick={onToggleDrawer}
          className="h-8 shrink-0 whitespace-nowrap border border-zinc-800 bg-[#111113] px-2 font-mono text-[11px] uppercase tracking-wider text-zinc-200 transition-colors duration-150 hover:border-zinc-600 hover:bg-zinc-900"
        >
          {drawerOpen ? 'Hide Drawer' : 'Diff & Findings'}
        </button>

        {/* Auto-Harden */}
        <button
          type="button"
          disabled={!canAutoHarden || isAnalyzing}
          onClick={onAutoHarden}
          className="h-8 shrink-0 whitespace-nowrap border border-red-500/70 bg-red-600 px-2.5 font-mono text-[11px] font-medium uppercase tracking-wider text-white transition-colors duration-150 hover:bg-red-500 disabled:cursor-not-allowed disabled:border-zinc-800 disabled:bg-zinc-900 disabled:text-zinc-500"
        >
          Auto-Harden
        </button>

        {/* Export SARIF */}
        <button
          type="button"
          disabled={!summary || isAnalyzing}
          onClick={onExportSarif}
          className="flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap border border-zinc-700 bg-[#111113] px-2.5 font-mono text-[11px] uppercase tracking-wider text-zinc-100 transition-colors duration-150 hover:border-zinc-500 hover:bg-zinc-900 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <svg
            aria-hidden="true"
            className="h-3.5 w-3.5"
            viewBox="0 0 16 16"
            fill="none"
          >
            <path
              d="M8 2.5V10.5M8 10.5L5 7.5M8 10.5L11 7.5M2.5 13.5H13.5"
              stroke="currentColor"
              strokeWidth="1.25"
            />
          </svg>
          Export SARIF
        </button>

        {/* Navigation to /workflow */}
        <Link
          href="/workflow"
          prefetch={false}
          className="flex h-8 shrink-0 items-center whitespace-nowrap border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] uppercase tracking-wider text-zinc-400 transition-colors duration-150 hover:border-zinc-600 hover:text-zinc-100"
        >
          /workflow
        </Link>
      </div>
    </header>
  );
}
