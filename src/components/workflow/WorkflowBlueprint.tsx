'use client';

import { useMemo, useState } from 'react';
import Link from 'next/link';
import { PRESETS_BY_ID } from '@/presets';
import {
  REJECTED_CLAIMS_LEDGER,
  ROUTING_LANES,
  VERIFICATION_GATES,
  VERIFIED_DEFECT_LEDGER,
  type MilestoneTag,
} from './defectLedgerData';
import { WorkflowHeader } from './WorkflowHeader';

const SEVERITY_BADGE: Record<'critical' | 'high' | 'medium', string> = {
  critical: 'border-red-500/70 bg-red-950/70 text-red-300',
  high: 'border-orange-500/70 bg-orange-950/60 text-orange-300',
  medium: 'border-amber-500/60 bg-amber-950/50 text-amber-300',
};

export function WorkflowBlueprint() {
  const [milestoneFilter, setMilestoneFilter] = useState<'ALL' | MilestoneTag>(
    'ALL',
  );
  const [ledgerView, setLedgerView] = useState<'verified' | 'rejected'>(
    'verified',
  );

  const selfAuditPreset = PRESETS_BY_ID['self-audit-ci'];

  const filteredVerified = useMemo(() => {
    if (milestoneFilter === 'ALL') return VERIFIED_DEFECT_LEDGER;
    return VERIFIED_DEFECT_LEDGER.filter(
      (item) => item.milestone === milestoneFilter,
    );
  }, [milestoneFilter]);

  const filteredRejected = useMemo(() => {
    if (milestoneFilter === 'ALL') return REJECTED_CLAIMS_LEDGER;
    return REJECTED_CLAIMS_LEDGER.filter(
      (item) => item.milestone === milestoneFilter,
    );
  }, [milestoneFilter]);

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <WorkflowHeader />

      <main className="mx-auto flex max-w-7xl flex-col gap-10 px-4 py-8 sm:px-6 lg:px-8">
        {/* Hero / Architecture Summary */}
        <section className="grid grid-cols-1 gap-6 border border-zinc-800 bg-[#111113] p-6 lg:grid-cols-12">
          <div className="flex flex-col justify-between gap-4 lg:col-span-8">
            <div className="flex flex-col gap-2">
              <span className="font-mono text-[11px] uppercase tracking-widest text-zinc-500">
                ENGINEERING BLUEPRINT // M1-M4 VERIFIED SYSTEM
              </span>
              <h1 className="text-2xl font-semibold tracking-tight text-zinc-100 sm:text-3xl">
                Zero-Backend Static Analysis &amp; Multi-Model Pre-Merge Pipeline
              </h1>
              <p className="max-w-3xl text-sm leading-relaxed text-zinc-400">
                BlastYAML runs YAML AST parsing, taint-path tracing, deterministic
                patching, and SARIF 2.1.0 generation inside an isolated browser Web
                Worker. Every milestone ships only after passing automated boundary
                checks and a multi-model voting panel where every claim is verified
                against real source code.
              </p>
            </div>

            <div className="flex flex-wrap gap-3 font-mono text-xs">
              <span className="border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-zinc-300">
                ENGINE: PURE TS (`src/engine/`)
              </span>
              <span className="border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-zinc-300">
                BRIDGE: WEB WORKER (`src/workers/`)
              </span>
              <span className="border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-zinc-300">
                DEPLOY: STATIC EXPORT (`out/`)
              </span>
            </div>
          </div>

          <dl className="grid grid-cols-2 gap-px border border-zinc-800 bg-zinc-800 font-mono lg:col-span-4">
            <div className="bg-[#09090b] p-4">
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                Security Rules
              </dt>
              <dd className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
                6
              </dd>
              <dd className="mt-0.5 text-[11px] text-zinc-400">
                BY-001 to BY-006
              </dd>
            </div>
            <div className="bg-[#09090b] p-4">
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                Verified Fixes
              </dt>
              <dd className="mt-1 text-2xl font-semibold tabular-nums text-emerald-400">
                {VERIFIED_DEFECT_LEDGER.length}
              </dd>
              <dd className="mt-0.5 text-[11px] text-zinc-400">
                Pre-merge M1-M3
              </dd>
            </div>
            <div className="bg-[#09090b] p-4">
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                Rejected Claims
              </dt>
              <dd className="mt-1 text-2xl font-semibold tabular-nums text-amber-300">
                {REJECTED_CLAIMS_LEDGER.length}
              </dd>
              <dd className="mt-0.5 text-[11px] text-zinc-400">
                Filtered hallucinations
              </dd>
            </div>
            <div className="bg-[#09090b] p-4">
              <dt className="text-[10px] uppercase tracking-wider text-zinc-500">
                Dep Violations
              </dt>
              <dd className="mt-1 text-2xl font-semibold tabular-nums text-zinc-100">
                0
              </dd>
              <dd className="mt-0.5 text-[11px] text-zinc-400">
                depcruise enforced
              </dd>
            </div>
          </dl>
        </section>

        {/* Multi-Lane AI Routing Architecture */}
        <section className="flex flex-col gap-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-zinc-800 pb-2">
            <h2 className="font-mono text-sm font-semibold uppercase tracking-wider text-zinc-100">
              1. Multi-Lane AI Routing Architecture
            </h2>
            <span className="font-mono text-xs text-zinc-500">
              Orchestrator + Cloud Priority Combo + Offline Read-Only Reviewer
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {ROUTING_LANES.map((lane) => (
              <article
                key={lane.id}
                className="flex flex-col justify-between gap-4 border border-zinc-800 bg-[#111113] p-5"
              >
                <div className="flex flex-col gap-3">
                  <div className="flex items-center justify-between gap-2 border-b border-zinc-800 pb-2 font-mono text-[11px]">
                    <span className="text-red-400">{lane.layer}</span>
                  </div>
                  <div>
                    <h3 className="text-base font-medium text-zinc-100">
                      {lane.role}
                    </h3>
                    <p className="mt-1 font-mono text-xs text-zinc-400">
                      {lane.endpoint}
                    </p>
                  </div>
                  <ul className="flex flex-col gap-1.5 border-l border-zinc-800 pl-3 font-mono text-xs text-zinc-300">
                    {lane.chain.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                </div>
                <p className="border-t border-zinc-800 pt-3 text-xs leading-relaxed text-zinc-400">
                  {lane.responsibility}
                </p>
              </article>
            ))}
          </div>
        </section>

        {/* Verification Gates + Self-Audit CI Preset */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="flex flex-col gap-4 lg:col-span-7">
            <div className="flex items-baseline justify-between border-b border-zinc-800 pb-2">
              <h2 className="font-mono text-sm font-semibold uppercase tracking-wider text-zinc-100">
                2. Enforced Verification Gates
              </h2>
              <span className="font-mono text-xs text-zinc-500">
                5 Blocking Checks
              </span>
            </div>

            <div className="divide-y divide-zinc-800 border border-zinc-800 bg-[#111113]">
              {VERIFICATION_GATES.map((gate) => (
                <div
                  key={gate.id}
                  className="flex flex-col gap-1.5 p-4 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
                >
                  <div className="flex flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                      <code className="border border-zinc-700 bg-[#09090b] px-2 py-0.5 text-zinc-100">
                        {gate.command}
                      </code>
                      <span className="text-zinc-400">{gate.tool}</span>
                    </div>
                    <p className="text-xs text-zinc-400">{gate.invariant}</p>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] text-zinc-500 sm:text-right">
                    {gate.scope}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-4 lg:col-span-5">
            <div className="flex items-baseline justify-between border-b border-zinc-800 pb-2">
              <h2 className="font-mono text-sm font-semibold uppercase tracking-wider text-zinc-100">
                3. Self-Audit Repo CI Preset
              </h2>
              <span className="font-mono text-xs text-emerald-400">
                0 FINDINGS EXPECTED
              </span>
            </div>

            <div className="flex flex-1 flex-col justify-between gap-4 border border-zinc-800 bg-[#111113] p-4">
              <div className="flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-zinc-100">
                    {selfAuditPreset.name}
                  </span>
                  <span className="border border-emerald-600/60 bg-emerald-950/40 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
                    SHA-PINNED
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-zinc-400">
                  {selfAuditPreset.description}
                </p>
                <pre className="max-h-60 overflow-auto border border-zinc-800 bg-[#09090b] p-3 font-mono text-[11px] leading-relaxed text-zinc-300">
                  {selfAuditPreset.yaml}
                </pre>
              </div>

              <Link
                href="/?preset=self-audit-ci"
                className="flex h-9 items-center justify-center border border-emerald-600/70 bg-emerald-700 px-4 font-mono text-xs font-medium uppercase tracking-wider text-white transition-colors duration-150 hover:bg-emerald-600"
              >
                Open Self-Audit CI in / Workbench
              </Link>
            </div>
          </div>
        </section>

        {/* Real Pre-Merge Defect Ledger */}
        <section className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 pb-3">
            <div>
              <h2 className="font-mono text-sm font-semibold uppercase tracking-wider text-zinc-100">
                4. Real Pre-Merge Defect Ledger
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Actual verified bugs caught across M1-M3 voting-panel reviews and
                automated gates, paired with hallucinated claims filtered out before
                patching.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <div className="flex border border-zinc-800 bg-[#111113]">
                {(['ALL', 'M1', 'M2', 'M3'] as const).map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => setMilestoneFilter(m)}
                    className={`px-2.5 py-1 uppercase transition-colors duration-150 ${
                      milestoneFilter === m
                        ? 'bg-zinc-800 text-zinc-100'
                        : 'text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    {m}
                  </button>
                ))}
              </div>

              <div className="flex border border-zinc-800 bg-[#111113]">
                <button
                  type="button"
                  onClick={() => setLedgerView('verified')}
                  className={`px-3 py-1 uppercase transition-colors duration-150 ${
                    ledgerView === 'verified'
                      ? 'bg-red-600 text-white'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Verified Fixes ({filteredVerified.length})
                </button>
                <button
                  type="button"
                  onClick={() => setLedgerView('rejected')}
                  className={`px-3 py-1 uppercase transition-colors duration-150 ${
                    ledgerView === 'rejected'
                      ? 'bg-amber-600 text-white'
                      : 'text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  Rejected Claims ({filteredRejected.length})
                </button>
              </div>
            </div>
          </div>

          {ledgerView === 'verified' ? (
            <div className="divide-y divide-zinc-800 border border-zinc-800 bg-[#111113]">
              {filteredVerified.map((item) => (
                <article
                  key={item.id}
                  className="grid grid-cols-1 gap-3 p-4 lg:grid-cols-12"
                >
                  <div className="flex flex-col gap-1.5 lg:col-span-4">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <span className="border border-zinc-700 bg-[#09090b] px-1.5 py-0.5 text-zinc-300">
                        {item.id}
                      </span>
                      <span className="border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 text-zinc-400">
                        {item.milestone}
                      </span>
                      <span
                        className={`border px-1.5 py-0.5 uppercase ${SEVERITY_BADGE[item.severity]}`}
                      >
                        {item.severity}
                      </span>
                    </div>
                    <code className="font-mono text-xs text-zinc-200">
                      {item.file}
                    </code>
                    <span className="font-mono text-[11px] text-zinc-500">
                      {item.symbol} · Caught by: {item.caughtBy}
                    </span>
                  </div>

                  <div className="flex flex-col gap-1 text-xs leading-relaxed lg:col-span-4">
                    <span className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                      Defect
                    </span>
                    <p className="text-zinc-300">{item.summary}</p>
                  </div>

                  <div className="flex flex-col gap-1 text-xs leading-relaxed lg:col-span-4">
                    <span className="font-mono text-[10px] uppercase tracking-wider text-emerald-400">
                      Verified Resolution
                    </span>
                    <p className="text-zinc-300">{item.resolution}</p>
                  </div>
                </article>
              ))}
            </div>
          ) : (
            <div className="divide-y divide-zinc-800 border border-zinc-800 bg-[#111113]">
              {filteredRejected.map((item) => (
                <article
                  key={item.id}
                  className="grid grid-cols-1 gap-3 p-4 lg:grid-cols-12"
                >
                  <div className="flex flex-col gap-1.5 lg:col-span-4">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                      <span className="border border-amber-600/60 bg-amber-950/40 px-1.5 py-0.5 text-amber-300">
                        {item.id}
                      </span>
                      <span className="border border-zinc-800 bg-[#09090b] px-1.5 py-0.5 text-zinc-400">
                        {item.milestone}
                      </span>
                      <span className="text-zinc-400">{item.reviewer}</span>
                    </div>
                    <code className="font-mono text-xs text-zinc-200">
                      {item.claimedTarget}
                    </code>
                  </div>

                  <div className="flex flex-col gap-1 text-xs leading-relaxed lg:col-span-4">
                    <span className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                      Unverified Reviewer Claim
                    </span>
                    <p className="text-zinc-300">{item.claim}</p>
                  </div>

                  <div className="flex flex-col gap-1 text-xs leading-relaxed lg:col-span-4">
                    <span className="font-mono text-[10px] uppercase tracking-wider text-amber-400">
                      Source Verification Proof
                    </span>
                    <p className="text-zinc-300">{item.verificationReason}</p>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
