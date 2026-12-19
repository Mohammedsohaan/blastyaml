'use client';

import { useRef, useState } from 'react';
import {
  parsePolicyPackJson,
  serializePolicyPack,
} from '@/lib/prExport';
import {
  RULE_DEFINITIONS,
  type PolicyPack,
  type RuleId,
  type Severity,
} from '@/workers/client';

export interface PolicyPackModalProps {
  open: boolean;
  policy: PolicyPack;
  onClose: () => void;
  onUpdatePolicy: (nextPolicy: PolicyPack) => void;
  onResetPolicy: () => void;
}

const RULE_IDS = Object.keys(RULE_DEFINITIONS) as RuleId[];
const SEVERITY_OPTIONS: Array<{ value: '' | Severity; label: string }> = [
  { value: '', label: 'Default' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
];

export function PolicyPackModal({
  open,
  policy,
  onClose,
  onUpdatePolicy,
  onResetPolicy,
}: PolicyPackModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [statusMessage, setStatusMessage] = useState<{
    kind: 'ok' | 'error';
    text: string;
  } | null>(null);

  if (!open) return null;

  const handleToggleRule = (ruleId: RuleId, enabled: boolean) => {
    const prev = policy.rules[ruleId] ?? {};
    onUpdatePolicy({
      ...policy,
      updatedAt: new Date().toISOString(),
      rules: {
        ...policy.rules,
        [ruleId]: { ...prev, enabled },
      },
    });
    setStatusMessage(null);
  };

  const handleOverrideSeverity = (ruleId: RuleId, severity: '' | Severity) => {
    const prev = policy.rules[ruleId] ?? {};
    const nextOverride = { ...prev };
    if (severity === '') {
      delete nextOverride.severity;
    } else {
      nextOverride.severity = severity;
    }
    onUpdatePolicy({
      ...policy,
      updatedAt: new Date().toISOString(),
      rules: {
        ...policy.rules,
        [ruleId]: nextOverride,
      },
    });
    setStatusMessage(null);
  };

  const handleExportJson = () => {
    const json = serializePolicyPack(policy);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `blastyaml-policy-${policy.id || 'custom'}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setStatusMessage({ kind: 'ok', text: 'Policy pack JSON exported.' });
  };

  const handleImportFile = async (file: File | undefined) => {
    if (!file) return;
    try {
      const text = await file.text();
      const validation = parsePolicyPackJson(text);
      if (!validation.valid || !validation.policy) {
        setStatusMessage({
          kind: 'error',
          text: validation.errors.join(' '),
        });
        return;
      }
      onUpdatePolicy(validation.policy);
      setStatusMessage({
        kind: 'ok',
        text: `Imported policy "${validation.policy.name}".`,
      });
    } catch (err) {
      setStatusMessage({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed to read policy file.',
      });
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="policy-pack-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex max-h-[85vh] w-full max-w-2xl flex-col border border-zinc-700 bg-[#111113] text-zinc-100">
        <div className="flex items-center justify-between border-b border-zinc-800 px-4 py-2.5">
          <div>
            <h2
              id="policy-pack-title"
              className="font-mono text-xs font-semibold uppercase tracking-wider text-zinc-100"
            >
              Local Policy Pack ({policy.name})
            </h2>
            <p className="font-mono text-[10px] text-zinc-500">
              Stored locally in browser localStorage · Applied live in Web Worker
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="border border-zinc-800 bg-[#09090b] px-2 py-0.5 font-mono text-[11px] uppercase text-zinc-400 hover:border-zinc-600 hover:text-zinc-100"
          >
            Close
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-[#09090b] px-4 py-2">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleExportJson}
              className="h-7 border border-zinc-700 bg-[#111113] px-2.5 font-mono text-[10px] uppercase tracking-wider text-zinc-200 hover:border-zinc-500"
            >
              Export Policy JSON
            </button>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="h-7 border border-zinc-700 bg-[#111113] px-2.5 font-mono text-[10px] uppercase tracking-wider text-zinc-200 hover:border-zinc-500"
            >
              Import JSON
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept="application/json,.json"
              className="hidden"
              onChange={(e) => {
                void handleImportFile(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
          </div>

          <button
            type="button"
            onClick={() => {
              onResetPolicy();
              setStatusMessage({
                kind: 'ok',
                text: 'Policy pack reset to baseline defaults.',
              });
            }}
            className="h-7 border border-zinc-800 bg-[#111113] px-2.5 font-mono text-[10px] uppercase tracking-wider text-zinc-400 hover:border-red-500/60 hover:text-red-300"
          >
            Reset to Default
          </button>
        </div>

        {statusMessage && (
          <div
            role="status"
            className={`border-b px-4 py-1.5 font-mono text-[11px] ${
              statusMessage.kind === 'error'
                ? 'border-red-500/40 bg-red-950/40 text-red-200'
                : 'border-emerald-600/40 bg-emerald-950/30 text-emerald-300'
            }`}
          >
            {statusMessage.text}
          </div>
        )}

        <div className="min-h-0 flex-1 overflow-y-auto divide-y divide-zinc-800/80">
          {RULE_IDS.map((ruleId) => {
            const def = RULE_DEFINITIONS[ruleId];
            const override = policy.rules[ruleId];
            const enabled = override?.enabled !== false;
            const severityValue = override?.severity ?? '';

            return (
              <div
                key={ruleId}
                className={`flex items-center justify-between gap-3 px-4 py-2 ${
                  enabled ? 'bg-[#111113]' : 'bg-[#09090b] opacity-60'
                }`}
              >
                <label className="flex min-w-0 flex-1 cursor-pointer items-start gap-2.5">
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => handleToggleRule(ruleId, e.target.checked)}
                    className="mt-0.5 h-3.5 w-3.5 accent-red-500"
                  />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 font-mono text-xs">
                      <span className="font-semibold text-zinc-100">{ruleId}</span>
                      <span className="truncate text-zinc-400">{def.name}</span>
                    </div>
                    <p className="truncate text-[11px] text-zinc-500">
                      {def.shortDescription.text}
                    </p>
                  </div>
                </label>

                <select
                  aria-label={`Severity override for ${ruleId}`}
                  value={severityValue}
                  disabled={!enabled}
                  onChange={(e) =>
                    handleOverrideSeverity(
                      ruleId,
                      e.target.value as '' | Severity,
                    )
                  }
                  className="h-7 shrink-0 border border-zinc-800 bg-[#09090b] px-2 font-mono text-[11px] text-zinc-200 outline-none focus:border-zinc-500 disabled:opacity-40"
                >
                  {SEVERITY_OPTIONS.map((opt) => (
                    <option key={opt.value || 'default'} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
