'use client';

import Link from 'next/link';

export function WorkflowHeader() {
  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-[#09090b] px-4 py-2.5 text-zinc-100">
      <div className="flex flex-wrap items-center gap-3">
        <Link
          href="/"
          className="flex items-center gap-2.5 text-zinc-100 transition-colors duration-150 hover:text-white"
        >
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
          <span className="font-mono text-sm font-semibold tracking-wider">
            BLASTYAML
          </span>
        </Link>

        <span className="text-zinc-700">/</span>

        <span className="border border-zinc-800 bg-[#111113] px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider text-zinc-300">
          WORKFLOW BLUEPRINT
        </span>
      </div>

      <div className="flex items-center gap-2">
        <Link
          href="/?preset=self-audit-ci"
          className="flex h-8 items-center border border-emerald-600/60 bg-emerald-950/40 px-3 font-mono text-xs uppercase tracking-wider text-emerald-300 transition-colors duration-150 hover:border-emerald-500 hover:bg-emerald-950/70"
        >
          Self-Audit CI in Workbench
        </Link>
        <Link
          href="/"
          className="flex h-8 items-center border border-zinc-700 bg-[#111113] px-3 font-mono text-xs uppercase tracking-wider text-zinc-100 transition-colors duration-150 hover:border-zinc-500 hover:bg-zinc-900"
        >
          Back to / Workbench
        </Link>
      </div>
    </header>
  );
}
