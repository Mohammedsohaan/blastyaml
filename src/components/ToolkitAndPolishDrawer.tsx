'use client';

import { useMemo, useState, type ChangeEvent } from 'react';
import {
  computeRepoSecurityGrade,
  evaluateGateBreaker,
  exportCiSbom,
  generateActionsRulesetPolicy,
  generateAgentSkillTemplate,
  generateExecutiveAuditHtml,
  generateGhPrCommand,
  generateHardenedDependabotYml,
  generatePreCommitHook,
  generateReadmeBadge,
  resolveWorkflowShas,
  scanRepositoryFiles,
  type OfflineLockGuard,
  type RepoFileEntry,
  type RepoScanResult,
  type ResolvedActionRef,
} from '@/workers/client';

export interface ToolkitAndPolishDrawerProps {
  open: boolean;
  onToggleOpen: () => void;
  workflowYaml: string;
  presetName: string;
  findings: Array<{ ruleId: string; severity: string; title: string }>;
  resolvedRuleIds: string[];
  offlineGuard: OfflineLockGuard;
  onNotice: (notice: { kind: 'info' | 'warning' | 'error'; text: string }) => void;
}

type ToolkitTab = 'repo' | 'gate' | 'sbom' | 'dev';

function downloadText(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function extractUsesRefs(yaml: string): string[] {
  const refs = new Set<string>();
  const re = /^\s*(?:-\s*)?uses:\s*["']?([^"'\s#]+)["']?/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(yaml)) !== null) {
    if (m[1]) refs.add(m[1]);
  }
  return Array.from(refs);
}

export function ToolkitAndPolishDrawer({
  open,
  onToggleOpen,
  workflowYaml,
  presetName,
  findings,
  resolvedRuleIds,
  offlineGuard,
  onNotice,
}: ToolkitAndPolishDrawerProps) {
  const [tab, setTab] = useState<ToolkitTab>('repo');
  const [repoScan, setRepoScan] = useState<RepoScanResult | null>(null);
  const [shaResults, setShaResults] = useState<ResolvedActionRef[]>([]);
  const [resolvingShas, setResolvingShas] = useState(false);

  const [gateExpr, setGateExpr] = useState('echo "branch=${{ github.head_ref }}"');
  const [gatePayload, setGatePayload] = useState('main";id;#');
  const [rulesetMode, setRulesetMode] = useState<'evaluate' | 'active'>('evaluate');

  const usesRefs = useMemo(() => extractUsesRefs(workflowYaml), [workflowYaml]);
  const gateResult = useMemo(
    () => evaluateGateBreaker(gateExpr, gatePayload),
    [gateExpr, gatePayload],
  );
  const rulesetResult = useMemo(
    () =>
      generateActionsRulesetPolicy({
        repoFindings: findings.map((f) => f.ruleId),
        mode: rulesetMode,
      }),
    [findings, rulesetMode],
  );

  const currentGrade = useMemo(() => {
    const critical = findings.filter((f) => f.severity === 'critical').length;
    const high = findings.filter((f) => f.severity === 'high').length;
    return computeRepoSecurityGrade(findings.length, critical, high);
  }, [findings]);

  const handleFilesSelected = async (e: ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;
    const entries: RepoFileEntry[] = [];
    for (const file of Array.from(fileList)) {
      if (!/\.(ya?ml|json|md)$/i.test(file.name)) continue;
      const content = await file.text();
      entries.push({
        path: file.webkitRelativePath || file.name,
        content,
      });
    }
    const result = scanRepositoryFiles(entries);
    setRepoScan(result);
    onNotice({
      kind: 'info',
      text: `Scanned ${result.files.length} file(s): Grade ${result.grade} (${result.totalFindings} finding(s)).`,
    });
    e.target.value = '';
  };

  const handleResolveShas = async () => {
    try {
      offlineGuard.assertNetworkAllowed('https://api.github.com/');
    } catch (err) {
      onNotice({
        kind: 'warning',
        text:
          err instanceof Error
            ? err.message
            : 'Offline Lock is active. Disable it to resolve live SHAs.',
      });
      return;
    }
    if (usesRefs.length === 0) {
      onNotice({ kind: 'info', text: 'No external uses: refs found in editor.' });
      return;
    }
    setResolvingShas(true);
    try {
      const results = await resolveWorkflowShas(usesRefs, {
        fetchFn: offlineGuard.wrapFetch(globalThis.fetch),
      });
      setShaResults(results);
    } finally {
      setResolvingShas(false);
    }
  };

  const handleCopy = async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      onNotice({ kind: 'info', text: `Copied ${label} to clipboard.` });
    } catch {
      onNotice({ kind: 'warning', text: `Clipboard unavailable for ${label}.` });
    }
  };

  return (
    <section
      aria-label="BlastYAML v3.0 Toolkit and Supply Chain Drawer"
      className="border-t border-[#27272a] bg-[#09090b] font-mono text-xs"
    >
      <div className="flex items-center justify-between gap-2 px-3 py-1.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={onToggleOpen}
            className="text-[10px] font-semibold tracking-wider text-zinc-400 uppercase hover:text-zinc-100"
          >
            {open ? '▼' : '▸'} v3.0 Toolkit
          </button>
          {open && (
            <div className="ml-2 flex flex-wrap items-center gap-1">
              {(
                [
                  ['repo', 'Repo & SHA'],
                  ['gate', 'Gate Breaker'],
                  ['sbom', 'SBOM & Ruleset'],
                  ['dev', 'Dev Toolkit'],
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
        <div className="text-[10px] text-zinc-500">
          GRADE:{' '}
          <strong className="text-zinc-200">{repoScan?.grade ?? currentGrade.grade}</strong>
          {' · '}
          {usesRefs.length} action ref(s)
        </div>
      </div>

      {open && (
        <div className="max-h-[210px] overflow-auto border-t border-[#1e1e22] p-3">
          {tab === 'repo' && (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="border border-[#27272a] bg-[#111113] p-2">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-[10px] font-semibold tracking-wider text-zinc-300 uppercase">
                    Whole-Repo Scanner
                  </span>
                  <label className="cursor-pointer border border-zinc-500 bg-zinc-900 px-2 py-0.5 text-[10px] text-zinc-200 uppercase hover:bg-zinc-800">
                    Scan Files
                    <input
                      type="file"
                      multiple
                      accept=".yml,.yaml,.json,.md"
                      onChange={(e) => void handleFilesSelected(e)}
                      className="hidden"
                    />
                  </label>
                </div>
                {repoScan ? (
                  <div className="space-y-1 text-[11px] text-zinc-300">
                    <p>
                      Grade <strong className="text-emerald-400">{repoScan.grade}</strong> ({repoScan.score}/100) ·{' '}
                      {repoScan.files.length} files · {repoScan.totalFindings} findings
                    </p>
                    <p className="text-[10px] text-zinc-400">
                      Chains: {repoScan.chains.length} · Direct actions: {repoScan.xray.directActions.length} · Unpinned: {repoScan.xray.unpinnedRefs.length}
                    </p>
                  </div>
                ) : (
                  <p className="text-[10px] text-zinc-500">
                    Drop or select multiple workflow `.yml`, `dependabot.yml`, or `.json` files to scan locally.
                  </p>
                )}
              </div>

              <div className="border border-[#27272a] bg-[#111113] p-2">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-[10px] font-semibold tracking-wider text-zinc-300 uppercase">
                    Live SHA Resolver
                  </span>
                  <button
                    type="button"
                    disabled={resolvingShas}
                    onClick={() => void handleResolveShas()}
                    className="border border-zinc-500 bg-zinc-900 px-2 py-0.5 text-[10px] text-zinc-200 uppercase hover:bg-zinc-800 disabled:opacity-50"
                  >
                    {resolvingShas ? 'Resolving...' : 'Resolve SHAs'}
                  </button>
                </div>
                {shaResults.length === 0 ? (
                  <p className="text-[10px] text-zinc-500">
                    Guarded by Offline Lock. Click Resolve SHAs to check {usesRefs.length} action ref(s).
                  </p>
                ) : (
                  <ul className="space-y-0.5 text-[10px]">
                    {shaResults.map((r) => (
                      <li key={r.uses} className="truncate text-zinc-300">
                        <span className="mr-1 uppercase text-amber-400">[{r.status}]</span>
                        {r.uses} {r.resolvedSha ? `→ ${r.resolvedSha.slice(0, 12)}` : ''}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          {tab === 'gate' && (
            <div className="space-y-2">
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                <input
                  type="text"
                  value={gateExpr}
                  onChange={(e) => setGateExpr(e.target.value)}
                  aria-label="Gate expression"
                  className="border border-[#27272a] bg-[#111113] px-2 py-1 text-[11px] text-zinc-100 outline-none focus:border-zinc-400"
                />
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    value={gatePayload}
                    onChange={(e) => setGatePayload(e.target.value)}
                    aria-label="Gate payload"
                    className="min-w-0 flex-1 border border-[#27272a] bg-[#111113] px-2 py-1 text-[11px] text-zinc-100 outline-none focus:border-zinc-400"
                  />
                  <button
                    type="button"
                    onClick={() => setGatePayload('main";id;#')}
                    className="shrink-0 border border-red-500/50 bg-red-950/40 px-2 py-1 text-[10px] text-red-200 uppercase hover:bg-red-900/50"
                  >
                    PoC Preset
                  </button>
                </div>
              </div>
              <div className="border border-[#27272a] bg-[#111113] p-2 text-[11px]">
                <div className="text-zinc-300">
                  Expanded: <code className="text-amber-300">{gateResult.expanded}</code>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px]">
                  <span className={gateResult.shellInjectionRisk ? 'text-red-400' : 'text-emerald-400'}>
                    {gateResult.shellInjectionRisk ? 'SHELL INJECTION RISK' : 'NO SHELL MARKERS'}
                  </span>
                  {gateResult.detectedMarkers.length > 0 && (
                    <span className="text-zinc-400">
                      Markers: {gateResult.detectedMarkers.join(', ')}
                    </span>
                  )}
                  {gateResult.alwaysTrueWarning && (
                    <span className="text-amber-400">ALWAYS-TRUE GATE WARNING</span>
                  )}
                </div>
              </div>
            </div>
          )}

          {tab === 'sbom' && (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="border border-[#27272a] bg-[#111113] p-2">
                <div className="mb-1.5 text-[10px] font-semibold tracking-wider text-zinc-300 uppercase">
                  CI Supply-Chain SBOM ({usesRefs.length} refs)
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      const json = exportCiSbom(
                        'cyclonedx',
                        usesRefs.map((uses) => ({ uses })),
                      );
                      downloadText('blastyaml-sbom.cdx.json', json, 'application/json');
                    }}
                    className="border border-zinc-500 bg-zinc-900 px-2.5 py-1 text-[10px] text-zinc-100 uppercase hover:bg-zinc-800"
                  >
                    Export CycloneDX
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const json = exportCiSbom(
                        'spdx',
                        usesRefs.map((uses) => ({ uses })),
                      );
                      downloadText('blastyaml-sbom.spdx.json', json, 'application/json');
                    }}
                    className="border border-zinc-500 bg-zinc-900 px-2.5 py-1 text-[10px] text-zinc-100 uppercase hover:bg-zinc-800"
                  >
                    Export SPDX
                  </button>
                </div>
              </div>

              <div className="border border-[#27272a] bg-[#111113] p-2">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-[10px] font-semibold tracking-wider text-zinc-300 uppercase">
                    GitHub Ruleset Policy
                  </span>
                  <select
                    value={rulesetMode}
                    onChange={(e) => setRulesetMode(e.target.value as 'evaluate' | 'active')}
                    className="border border-[#27272a] bg-[#09090b] px-1.5 py-0.5 text-[10px] text-zinc-200"
                  >
                    <option value="evaluate">evaluate</option>
                    <option value="active">active</option>
                  </select>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() =>
                      downloadText(
                        'blastyaml-ruleset.json',
                        JSON.stringify(rulesetResult.ruleset, null, 2),
                        'application/json',
                      )
                    }
                    className="border border-zinc-500 bg-zinc-900 px-2 py-1 text-[10px] text-zinc-100 uppercase hover:bg-zinc-800"
                  >
                    Download JSON
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleCopy('gh api command', rulesetResult.ghApiCommand)}
                    className="border border-[#27272a] bg-[#09090b] px-2 py-1 text-[10px] text-zinc-300 uppercase hover:text-zinc-100"
                  >
                    Copy gh api
                  </button>
                </div>
              </div>
            </div>
          )}

          {tab === 'dev' && (
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() =>
                  downloadText('SKILL.md', generateAgentSkillTemplate(), 'text/markdown')
                }
                className="border border-[#27272a] bg-[#111113] px-2.5 py-1 text-[10px] text-zinc-200 uppercase hover:border-zinc-400"
              >
                Download SKILL.md
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadText('pre-commit', generatePreCommitHook(), 'text/plain')
                }
                className="border border-[#27272a] bg-[#111113] px-2.5 py-1 text-[10px] text-zinc-200 uppercase hover:border-zinc-400"
              >
                Pre-Commit Hook
              </button>
              <button
                type="button"
                onClick={() => {
                  const pr = generateGhPrCommand({
                    branchName: 'security/blastyaml-hardening',
                    title: `Harden ${presetName} workflow`,
                    findingsCount: findings.length,
                    resolvedRuleIds,
                  });
                  void handleCopy('gh pr create', pr.command);
                }}
                className="border border-[#27272a] bg-[#111113] px-2.5 py-1 text-[10px] text-zinc-200 uppercase hover:border-zinc-400"
              >
                Copy gh pr create
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadText(
                    'dependabot.yml',
                    generateHardenedDependabotYml(),
                    'text/yaml',
                  )
                }
                className="border border-[#27272a] bg-[#111113] px-2.5 py-1 text-[10px] text-zinc-200 uppercase hover:border-zinc-400"
              >
                Dependabot.yml
              </button>
              <button
                type="button"
                onClick={() =>
                  void handleCopy(
                    'README badge',
                    generateReadmeBadge({
                      grade: currentGrade.grade,
                      findingsCount: findings.length,
                    }),
                  )
                }
                className="border border-[#27272a] bg-[#111113] px-2.5 py-1 text-[10px] text-zinc-200 uppercase hover:border-zinc-400"
              >
                Copy Badge
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadText(
                    'blastyaml-audit-report.html',
                    generateExecutiveAuditHtml({
                      repoName: presetName,
                      grade: currentGrade.grade,
                      score: currentGrade.score,
                      findings,
                    }),
                    'text/html',
                  )
                }
                className="border border-zinc-400 bg-zinc-100 px-2.5 py-1 text-[10px] font-semibold text-[#09090b] uppercase hover:bg-white"
              >
                Executive HTML Report
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
