'use client';

import { useEffect, useMemo, useState } from 'react';
import {
  RULE_CATALOG_V3,
  type CommandPaletteItem,
} from '@/workers/client';

export interface CommandPaletteV3Props {
  open: boolean;
  items: CommandPaletteItem[];
  onClose: () => void;
  onSelectPreset: (presetId: string) => void;
  onNavigateView: (href: string) => void;
}

export function CommandPaletteV3({
  open,
  items,
  onClose,
  onSelectPreset,
  onNavigateView,
}: CommandPaletteV3Props) {
  const [query, setQuery] = useState('');
  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 40);
    return items
      .filter((item) => {
        if (item.label.toLowerCase().includes(q)) return true;
        if (item.id.toLowerCase().includes(q)) return true;
        if (item.kind === 'rule') {
          const ruleId = item.id.replace(/^rule:/, '');
          const meta = RULE_CATALOG_V3[ruleId];
          if (meta?.title.toLowerCase().includes(q)) return true;
        }
        return false;
      })
      .slice(0, 40);
  }, [items, query]);

  if (!open) return null;

  const activeRuleMeta = selectedRuleId ? RULE_CATALOG_V3[selectedRuleId] : null;

  const handleActivate = (item: CommandPaletteItem) => {
    if (item.kind === 'preset') {
      const presetId = item.id.replace(/^preset:/, '');
      onSelectPreset(presetId);
      setSelectedRuleId(null);
      onClose();
      return;
    }
    if (item.kind === 'view') {
      onNavigateView(item.target);
      setSelectedRuleId(null);
      onClose();
      return;
    }
    if (item.kind === 'rule') {
      setSelectedRuleId(item.id.replace(/^rule:/, ''));
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="BlastYAML command palette"
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/80 px-4 pt-20"
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div className="w-full max-w-2xl border border-zinc-700 bg-[#09090b] text-zinc-100">
        <div className="flex items-center gap-2 border-b border-zinc-800 bg-[#111113] px-3 py-2">
          <span className="font-mono text-[10px] uppercase tracking-wider text-zinc-500">
            CTRL+K
          </span>
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedRuleId(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.preventDefault();
                onClose();
              } else if (e.key === 'Enter' && filtered.length > 0) {
                e.preventDefault();
                handleActivate(filtered[0]);
              }
            }}
            placeholder="Jump to rule (BY-001..BY-065), 2026 breach preset, or view..."
            className="w-full bg-transparent font-mono text-xs text-zinc-100 outline-none placeholder:text-zinc-500"
          />
          <button
            type="button"
            onClick={onClose}
            className="border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[10px] uppercase text-zinc-400 hover:border-zinc-600 hover:text-zinc-100"
          >
            Esc
          </button>
        </div>

        <div className="grid max-h-[60vh] grid-cols-1 divide-y divide-zinc-800 overflow-y-auto md:grid-cols-12 md:divide-x md:divide-y-0">
          <div className="divide-y divide-zinc-800/70 md:col-span-7">
            {filtered.length === 0 ? (
              <div className="p-4 font-mono text-xs text-zinc-500">
                No matching rules or presets.
              </div>
            ) : (
              filtered.map((item) => {
                const isRuleSelected =
                  item.kind === 'rule' &&
                  selectedRuleId === item.id.replace(/^rule:/, '');
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleActivate(item)}
                    className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left font-mono text-xs transition-colors ${
                      isRuleSelected
                        ? 'bg-zinc-900 text-zinc-100'
                        : 'text-zinc-300 hover:bg-[#111113]'
                    }`}
                  >
                    <span className="truncate">{item.label}</span>
                    <span className="shrink-0 border border-zinc-800 bg-[#111113] px-1.5 py-0.5 text-[10px] uppercase text-zinc-500">
                      {item.kind}
                    </span>
                  </button>
                );
              })
            )}
          </div>

          <div className="bg-[#111113] p-4 md:col-span-5">
            {activeRuleMeta ? (
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                  <span className="font-semibold text-red-400">
                    {activeRuleMeta.id}
                  </span>
                  <span className="border border-zinc-700 bg-[#09090b] px-1.5 py-0.5 text-[10px] uppercase text-zinc-300">
                    {activeRuleMeta.severity} · {activeRuleMeta.tier}
                  </span>
                </div>
                <p className="text-xs font-medium text-zinc-100">
                  {activeRuleMeta.title}
                </p>
                <p className="text-[11px] leading-relaxed text-zinc-400">
                  {activeRuleMeta.eli5}
                </p>
                <pre className="whitespace-pre-wrap border border-zinc-800 bg-[#09090b] p-2.5 font-mono text-[10px] leading-relaxed text-zinc-300">
                  {activeRuleMeta.attackProof}
                </pre>
              </div>
            ) : (
              <div className="space-y-1.5 font-mono text-[11px] text-zinc-500">
                <div className="uppercase tracking-wider text-zinc-400">
                  65-Rule Index (BY-001..BY-065)
                </div>
                <p>
                  Select any rule to preview its ELI5 summary, remediation tier,
                  and 3-line attack proof.
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
