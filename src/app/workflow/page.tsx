import type { Metadata } from 'next';
import { WorkflowBlueprint } from '@/components/workflow/WorkflowBlueprint';
import { WORKFLOW_BENCHMARK_ROWS } from '@/workers/client';

export const metadata: Metadata = {
  title: 'BlastYAML | Workflow Blueprint & Pre-Merge Defect Ledger',
  description:
    'Multi-lane AI review routing architecture, dependency-cruiser boundaries, self-audit CI preset, and verified pre-merge defect ledger.',
};

export default function WorkflowPage() {
  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <WorkflowBlueprint />
      <section
        aria-label="BlastYAML v3.0 Benchmarks"
        className="mx-auto max-w-6xl border-t border-[#27272a] px-6 py-8 font-mono"
      >
        <h2 className="mb-3 text-xs font-semibold tracking-wider text-zinc-400 uppercase">
          v3.0 Engine Benchmarks
        </h2>
        <div className="overflow-x-auto border border-[#27272a] bg-[#111113]">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#27272a] bg-[#09090b] text-[10px] tracking-wider text-zinc-400 uppercase">
                <th className="px-3 py-2">Metric</th>
                <th className="px-3 py-2">BlastYAML v3.0</th>
                <th className="px-3 py-2">Notes</th>
              </tr>
            </thead>
            <tbody>
              {WORKFLOW_BENCHMARK_ROWS.map((row) => (
                <tr key={row.metric} className="border-b border-[#1e1e22] last:border-b-0">
                  <td className="px-3 py-2 font-semibold text-zinc-200">{row.metric}</td>
                  <td className="px-3 py-2 text-emerald-400">{row.blastyamlV3}</td>
                  <td className="px-3 py-2 text-zinc-400">{row.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
