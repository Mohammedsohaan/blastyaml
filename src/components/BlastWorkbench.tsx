'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  BREACH_PRESETS_2026,
  BREACH_PRESETS_2026_BY_ID,
  type BreachPreset2026,
} from '@/data/breachPresets2026';
import {
  PRESETS_BY_ID,
  V2_FIXTURES_BY_ID,
  V2_FIXTURE_LIBRARY,
  WORKFLOW_PRESETS,
  type WorkflowFixture,
  type WorkflowPreset,
} from '@/presets';
import { buildPrReviewMarkdown } from '@/lib/prExport';
import { buildShareUrl, decompressHashToYaml } from '@/lib/shareUrl';
import {
  ALL_RULE_IDS_V3,
  buildCommandPaletteItems,
  createAnalyzerClient,
  createDefaultPolicyPack,
  createOfflineLockGuard,
  isAnalysisCancelledError,
  loadPolicyPack,
  resetPolicyPack,
  runAllRulesV3,
  savePolicyPack,
  type AnalysisResult,
  type AnalyzerWorkerClient,
  type DefenseControlId,
  type Finding,
  type PolicyPack,
  type RulePersona,
} from '@/workers/client';
import { AttackDagPane, type HardenedDagPreview } from './AttackDagPane';
import { CommandPaletteV3 } from './CommandPaletteV3';
import { DefenseAndReplayBar, type ReplayStepItem } from './DefenseAndReplayBar';
import { GitHubLoaderModal } from './GitHubLoaderModal';
import { HardeningDrawer } from './HardeningDrawer';
import { PolicyPackModal } from './PolicyPackModal';
import { ToolkitAndPolishDrawer } from './ToolkitAndPolishDrawer';
import { VisualExportsPanel } from './VisualExportsPanel';
import { WorkbenchHeader } from './WorkbenchHeader';
import { YamlEditorPane } from './YamlEditorPane';

const DEFAULT_PRESET = WORKFLOW_PRESETS[0];

export function BlastWorkbench() {
  const router = useRouter();
  const [activePresetId, setActivePresetId] = useState<
    | WorkflowPreset['id']
    | WorkflowFixture['id']
    | BreachPreset2026['id']
    | 'custom'
  >(DEFAULT_PRESET.id);
  const [yamlText, setYamlText] = useState<string>(DEFAULT_PRESET.yaml);
  const [persona, setPersona] = useState<RulePersona>('standard');
  const [offlineLocked, setOfflineLocked] = useState<boolean>(false);
  const [paletteOpen, setPaletteOpen] = useState<boolean>(false);
  const [policy, setPolicy] = useState<PolicyPack>(() =>
    createDefaultPolicyPack(),
  );
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [hardenedPreview, setHardenedPreview] =
    useState<HardenedDagPreview | null>(null);
  const [durationMs, setDurationMs] = useState<number | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(true);
  const [workerError, setWorkerError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{
    kind: 'info' | 'warning' | 'error';
    text: string;
  } | null>(null);
  const [shareStatus, setShareStatus] = useState<string | null>(null);
  const [prCopyStatus, setPrCopyStatus] = useState<string | null>(null);
  const [githubModalOpen, setGithubModalOpen] = useState<boolean>(false);
  const [policyModalOpen, setPolicyModalOpen] = useState<boolean>(false);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null,
  );
  const [drawerOpen, setDrawerOpen] = useState<boolean>(true);
  const [drawerTab, setDrawerTab] = useState<'findings' | 'diff'>('findings');
  const [activeControls, setActiveControls] = useState<DefenseControlId[]>([]);
  const [activeWhatIf, setActiveWhatIf] = useState<string[]>(['stranger-pr']);
  const [insightsOpen, setInsightsOpen] = useState<boolean>(false);
  const [toolkitOpen, setToolkitOpen] = useState<boolean>(false);

  const clientRef = useRef<AnalyzerWorkerClient | null>(null);
  const previewClientRef = useRef<AnalyzerWorkerClient | null>(null);
  const debounceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const immediateNextRunRef = useRef<boolean>(true);

  const runAnalysis = useCallback(
    async (sourceYaml: string, activePolicy: PolicyPack) => {
      const client = clientRef.current;
      if (!client || client.isDisposed) return;

      setIsAnalyzing(true);
      setWorkerError(null);

      try {
        const payload = await client.analyze(sourceYaml, {
          filename: '.github/workflows/workflow.yml',
          policy: activePolicy,
        });
        setAnalysis(payload.result);
        setDurationMs(payload.durationMs);
        setIsAnalyzing(false);

        // Compute Before/After hardened DAG preview on a separate worker client
        const { patch } = payload.result;
        const previewClient = previewClientRef.current;
        if (
          previewClient &&
          !previewClient.isDisposed &&
          patch.appliedFindingIds.length > 0 &&
          patch.patchedYaml !== patch.originalYaml
        ) {
          void previewClient
            .analyze(patch.patchedYaml, {
              filename: '.github/workflows/workflow.yml',
              policy: activePolicy,
            })
            .then((previewPayload) => {
              setHardenedPreview({
                nodes: previewPayload.result.dag.nodes,
                edges: previewPayload.result.dag.edges,
                attackPaths: previewPayload.result.attackPaths,
                findings: previewPayload.result.findings,
              });
            })
            .catch(() => {
              setHardenedPreview(null);
            });
        } else {
          setHardenedPreview(null);
        }
      } catch (err) {
        if (isAnalysisCancelledError(err)) {
          return;
        }
        setIsAnalyzing(false);
        setWorkerError(
          err instanceof Error ? err.message : 'Unexpected analyzer worker error',
        );
      }
    },
    [],
  );

  // Initialize Web Worker clients once on mount, load localStorage policy, and hydrate #yaml= or ?preset=
  useEffect(() => {
    let cancelled = false;
    const client = createAnalyzerClient({ timeoutMs: 30_000 });
    const previewClient = createAnalyzerClient({ timeoutMs: 30_000 });
    clientRef.current = client;
    previewClientRef.current = previewClient;

    if (typeof window !== 'undefined') {
      const savedPolicy = loadPolicyPack();
      queueMicrotask(() => {
        if (cancelled) return;
        setPolicy(savedPolicy);
      });

      const currentHash = window.location.hash;
      const requested = new URLSearchParams(window.location.search).get(
        'preset',
      );

      if (currentHash && currentHash.includes('yaml=')) {
        void decompressHashToYaml(currentHash)
          .then((decoded) => {
            if (cancelled || !decoded) return;
            immediateNextRunRef.current = true;
            setActivePresetId('custom');
            setSelectedFindingId(null);
            setYamlText(decoded);
            setNotice({
              kind: 'info',
              text: 'Loaded workflow from shareable URL hash.',
            });
          })
          .catch((err) => {
            if (cancelled) return;
            setNotice({
              kind: 'error',
              text:
                err instanceof Error
                  ? err.message
                  : 'Unable to decode shared workflow URL.',
            });
          });
      } else if (
        requested &&
        requested !== DEFAULT_PRESET.id &&
        (Object.prototype.hasOwnProperty.call(PRESETS_BY_ID, requested) ||
          Object.prototype.hasOwnProperty.call(V2_FIXTURES_BY_ID, requested))
      ) {
        const preset =
          PRESETS_BY_ID[requested as WorkflowPreset['id']] ??
          V2_FIXTURES_BY_ID[requested as WorkflowFixture['id']];
        if (preset) {
          queueMicrotask(() => {
            if (cancelled) return;
            immediateNextRunRef.current = true;
            setActivePresetId(preset.id);
            setSelectedFindingId(null);
            setYamlText(preset.yaml);
          });
        }
      }
    }

    return () => {
      cancelled = true;
      if (debounceTimerRef.current !== null) {
        clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
      client.dispose();
      previewClient.dispose();
      clientRef.current = null;
      previewClientRef.current = null;
    };
  }, []);

  // Trigger worker analysis when YAML or policy changes (immediate on preset/patch/policy, debounced on typing)
  useEffect(() => {
    if (debounceTimerRef.current !== null) {
      clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }

    if (immediateNextRunRef.current) {
      immediateNextRunRef.current = false;
      void runAnalysis(yamlText, policy);
      return;
    }

    debounceTimerRef.current = setTimeout(() => {
      debounceTimerRef.current = null;
      void runAnalysis(yamlText, policy);
    }, 180);

    return () => {
      if (debounceTimerRef.current !== null) {
        clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
    };
  }, [yamlText, policy, runAnalysis]);

  const selectedFinding = useMemo(() => {
    if (!analysis || !selectedFindingId) return null;
    return analysis.findings.find((f) => f.id === selectedFindingId) ?? null;
  }, [analysis, selectedFindingId]);

  const handleSelectPreset = useCallback(
    (
      id:
        | WorkflowPreset['id']
        | WorkflowFixture['id']
        | BreachPreset2026['id'],
    ) => {
      const preset =
        PRESETS_BY_ID[id as WorkflowPreset['id']] ??
        V2_FIXTURES_BY_ID[id as WorkflowFixture['id']] ??
        BREACH_PRESETS_2026_BY_ID[id as BreachPreset2026['id']];
      if (!preset) return;
      if (preset.yaml !== yamlText) {
        immediateNextRunRef.current = true;
        setYamlText(preset.yaml);
      }
      setActivePresetId(id);
      setSelectedFindingId(null);
      setNotice(null);
    },
    [yamlText],
  );

  // Global Ctrl+K / Cmd+K shortcut for CommandPaletteV3
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Offline Lock guard enforcing zero non-local outbound fetch when enabled
  const offlineGuard = useMemo(
    () => createOfflineLockGuard(offlineLocked),
    [offlineLocked],
  );

  const v3Findings = useMemo(() => {
    if (!analysis || analysis.workflow.parseErrors.length > 0) return [];
    try {
      return runAllRulesV3(yamlText, undefined, { persona });
    } catch {
      return [];
    }
  }, [analysis, yamlText, persona]);

  const v3Insights = useMemo(() => {
    const map: Record<string, { eli5: string; attackProof: string; tier: string }> = {};
    for (const f of v3Findings) {
      if (!map[f.ruleId]) {
        map[f.ruleId] = {
          eli5: f.eli5,
          attackProof: f.attackProof,
          tier: f.tier,
        };
      }
    }
    return map;
  }, [v3Findings]);

  const paletteItems = useMemo(
    () =>
      buildCommandPaletteItems(
        [
          ...WORKFLOW_PRESETS.map((p) => ({ id: p.id, name: p.name })),
          ...V2_FIXTURE_LIBRARY.map((p) => ({ id: p.id, name: p.name })),
          ...BREACH_PRESETS_2026.map((p) => ({ id: p.id, name: p.name })),
        ],
        [...ALL_RULE_IDS_V3],
      ),
    [],
  );

  const handleOpenGitHubLoader = useCallback(() => {
    try {
      offlineGuard.assertNetworkAllowed('https://raw.githubusercontent.com/');
      setGithubModalOpen(true);
    } catch (err) {
      setNotice({
        kind: 'warning',
        text:
          err instanceof Error
            ? err.message
            : 'Offline Lock is active. Disable it to fetch from GitHub.',
      });
    }
  }, [offlineGuard]);

  const policyOverrideCount = useMemo(() => {
    let count = 0;
    for (const override of Object.values(policy.rules)) {
      if (!override) continue;
      if (override.enabled === false || override.severity !== undefined) {
        count++;
      }
    }
    return count;
  }, [policy]);

  const handleUpdatePolicy = useCallback((nextPolicy: PolicyPack) => {
    const res = savePolicyPack(nextPolicy);
    if (res.valid && res.policy) {
      immediateNextRunRef.current = true;
      setPolicy(res.policy);
    } else {
      setNotice({
        kind: 'error',
        text: res.errors.join(' '),
      });
    }
  }, []);

  const handleResetPolicy = useCallback(() => {
    const defaults = resetPolicyPack();
    immediateNextRunRef.current = true;
    setPolicy(defaults);
  }, []);

  const handleCopyShareLink = useCallback(async () => {
    try {
      const { url, hash, byteLength, tooLarge } = await buildShareUrl(
        window.location.href,
        yamlText,
      );
      window.history.replaceState(null, '', hash);
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        try {
          await navigator.clipboard.writeText(url);
        } catch {
          // Clipboard permission may be denied; URL hash is still updated in address bar
        }
      }
      if (tooLarge) {
        const kb = (byteLength / 1024).toFixed(1);
        setNotice({
          kind: 'warning',
          text: `Share URL is ${kb} KB (> 8 KB). Some browsers or chat apps may truncate long links.`,
        });
        setShareStatus('COPIED!');
      } else {
        setShareStatus('COPIED');
      }
      setTimeout(() => setShareStatus(null), 1800);
    } catch (err) {
      setNotice({
        kind: 'error',
        text:
          err instanceof Error
            ? err.message
            : 'Failed to create shareable link.',
      });
    }
  }, [yamlText]);

  const handleCopyPrComment = useCallback(async () => {
    if (!analysis) return;
    try {
      const markdown = buildPrReviewMarkdown(
        analysis.findings,
        analysis.patch,
        analysis.summary,
      );
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(markdown);
      }
      setPrCopyStatus('COPIED');
      setTimeout(() => setPrCopyStatus(null), 1800);
    } catch (err) {
      setNotice({
        kind: 'error',
        text:
          err instanceof Error
            ? err.message
            : 'Failed to copy PR review comment.',
      });
    }
  }, [analysis]);

  const handleLoadFromGitHub = useCallback((yaml: string, label: string) => {
    immediateNextRunRef.current = true;
    setActivePresetId('custom');
    setSelectedFindingId(null);
    setYamlText(yaml);
    setNotice({
      kind: 'info',
      text: `Loaded workflow from GitHub: ${label}`,
    });
  }, []);

  const handleEditorChange = useCallback((nextYaml: string) => {
    setActivePresetId('custom');
    setSelectedFindingId(null);
    setYamlText(nextYaml);
  }, []);

  const handleSelectFinding = useCallback((finding: Finding | null) => {
    setSelectedFindingId(finding?.id ?? null);
  }, []);

  const handleApplyPatch = useCallback(() => {
    if (!analysis) return;
    const { patch } = analysis;
    if (
      patch.appliedFindingIds.length === 0 ||
      patch.patchedYaml === patch.originalYaml
    ) {
      return;
    }
    immediateNextRunRef.current = true;
    setActivePresetId('custom');
    setSelectedFindingId(null);
    setYamlText(patch.patchedYaml);
    setDrawerTab('findings');
    setDrawerOpen(true);
  }, [analysis]);

  const handleAutoHarden = useCallback(() => {
    if (!analysis) return;
    const { patch } = analysis;
    if (
      patch.appliedFindingIds.length > 0 &&
      patch.patchedYaml !== patch.originalYaml
    ) {
      handleApplyPatch();
    } else {
      setDrawerTab('diff');
      setDrawerOpen(true);
    }
  }, [analysis, handleApplyPatch]);

  const handleToggleControl = useCallback((id: DefenseControlId) => {
    setActiveControls((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    );
  }, []);

  const handleToggleWhatIf = useCallback((id: string) => {
    setActiveWhatIf((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    );
  }, []);

  const activeRuleIds = useMemo(() => {
    const ids = new Set<string>();
    for (const f of analysis?.findings ?? []) ids.add(f.ruleId);
    for (const f of v3Findings) ids.add(f.ruleId);
    return Array.from(ids);
  }, [analysis, v3Findings]);

  const afterRuleIds = useMemo(() => {
    if (hardenedPreview) {
      return Array.from(new Set(hardenedPreview.findings.map((f) => f.ruleId)));
    }
    return activeRuleIds;
  }, [hardenedPreview, activeRuleIds]);

  const replaySteps = useMemo<ReplayStepItem[]>(() => {
    const breachPreset =
      BREACH_PRESETS_2026_BY_ID[activePresetId as BreachPreset2026['id']];
    if (breachPreset?.attackSteps?.length) {
      return breachPreset.attackSteps.map((s) => ({
        id: s.id,
        label: s.label,
        detail: s.detail,
        severity: s.severity,
      }));
    }
    return (analysis?.findings ?? []).map((f) => ({
      id: f.id,
      label: `${f.ruleId}: ${f.title}`,
      detail: f.description,
      severity: f.severity,
    }));
  }, [activePresetId, analysis]);

  const activePresetLabel = useMemo(() => {
    const preset =
      PRESETS_BY_ID[activePresetId as WorkflowPreset['id']] ??
      V2_FIXTURES_BY_ID[activePresetId as WorkflowFixture['id']] ??
      BREACH_PRESETS_2026_BY_ID[activePresetId as BreachPreset2026['id']];
    return preset?.name ?? 'Custom Workflow';
  }, [activePresetId]);

  const handleExportSarif = useCallback(() => {
    if (!analysis) return;
    const payload = JSON.stringify(analysis.sarif, null, 2);
    const blob = new Blob([payload], { type: 'application/sarif+json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'blastyaml-report.sarif.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => {
      URL.revokeObjectURL(url);
    }, 1000);
  }, [analysis]);

  return (
    <div className="flex h-screen min-h-[640px] flex-col overflow-hidden bg-[#09090b] text-zinc-100">
      <WorkbenchHeader
        presets={WORKFLOW_PRESETS}
        v2Fixtures={V2_FIXTURE_LIBRARY}
        breachPresets2026={BREACH_PRESETS_2026}
        activePresetId={activePresetId}
        onSelectPreset={handleSelectPreset}
        persona={persona}
        onChangePersona={setPersona}
        offlineLocked={offlineLocked}
        onToggleOfflineLock={() => {
          setOfflineLocked((prev) => {
            const next = !prev;
            setNotice({
              kind: next ? 'info' : 'warning',
              text: next
                ? '100% Offline Lock enabled — non-local outbound fetches blocked.'
                : 'Offline Lock disabled — GitHub raw loader enabled.',
            });
            return next;
          });
        }}
        onOpenCommandPalette={() => setPaletteOpen(true)}
        summary={analysis?.summary ?? null}
        patch={analysis?.patch ?? null}
        parseErrorCount={analysis?.workflow.parseErrors.length ?? 0}
        isAnalyzing={isAnalyzing}
        durationMs={durationMs}
        onAutoHarden={handleAutoHarden}
        onExportSarif={handleExportSarif}
        onCopyShareLink={() => {
          void handleCopyShareLink();
        }}
        shareStatus={shareStatus}
        onOpenGitHubLoader={handleOpenGitHubLoader}
        onOpenPolicyModal={() => setPolicyModalOpen(true)}
        policyOverrideCount={policyOverrideCount}
        onCopyPrComment={() => {
          void handleCopyPrComment();
        }}
        prCopyStatus={prCopyStatus}
        drawerOpen={drawerOpen}
        onToggleDrawer={() => setDrawerOpen((prev) => !prev)}
      />

      {notice && (
        <div
          role="status"
          className={`flex items-center justify-between gap-2 border-b px-4 py-1.5 font-mono text-xs ${
            notice.kind === 'error'
              ? 'border-red-500/50 bg-red-950/50 text-red-200'
              : notice.kind === 'warning'
                ? 'border-amber-500/50 bg-amber-950/40 text-amber-200'
                : 'border-zinc-700 bg-[#111113] text-zinc-200'
          }`}
        >
          <span>{notice.text}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-[10px] uppercase text-zinc-400 hover:text-zinc-100"
          >
            Dismiss
          </button>
        </div>
      )}

      {workerError && (
        <div
          role="alert"
          className="border-b border-red-500/50 bg-red-950/50 px-4 py-1.5 font-mono text-xs text-red-200"
        >
          WORKER ERROR: {workerError}
        </div>
      )}

      <DefenseAndReplayBar
        ruleIds={activeRuleIds}
        replaySteps={replaySteps}
        hardened={activeRuleIds.length === 0 || activeControls.includes('yaml-hardening')}
        activeControls={activeControls}
        onToggleControl={handleToggleControl}
        activeWhatIf={activeWhatIf}
        onToggleWhatIf={handleToggleWhatIf}
      />

      <main className="flex min-h-0 flex-1 flex-col lg:flex-row">
        <div className="flex min-h-[260px] flex-1 flex-col lg:min-h-0 lg:w-[46%] lg:flex-none">
          <YamlEditorPane
            value={yamlText}
            onChange={handleEditorChange}
            findings={analysis?.findings ?? []}
            selectedFinding={selectedFinding}
            parseErrorCount={analysis?.workflow.parseErrors.length ?? 0}
            lineCount={
              analysis?.workflow.lineCount ?? yamlText.split(/\r?\n/).length
            }
          />
        </div>

        <div className="flex min-h-[260px] flex-1 flex-col lg:min-h-0 lg:w-[54%] lg:flex-none">
          <AttackDagPane
            nodes={analysis?.dag.nodes ?? []}
            edges={analysis?.dag.edges ?? []}
            attackPaths={analysis?.attackPaths ?? []}
            findings={analysis?.findings ?? []}
            selectedFinding={selectedFinding}
            onSelectFinding={handleSelectFinding}
            hardenedPreview={hardenedPreview}
          />
        </div>
      </main>

      <VisualExportsPanel
        open={insightsOpen}
        onToggleOpen={() => setInsightsOpen((prev) => !prev)}
        workflowYaml={yamlText}
        presetName={activePresetLabel}
        beforeRuleIds={activeRuleIds}
        afterRuleIds={afterRuleIds}
      />

      <ToolkitAndPolishDrawer
        open={toolkitOpen}
        onToggleOpen={() => setToolkitOpen((prev) => !prev)}
        workflowYaml={yamlText}
        presetName={activePresetLabel}
        findings={analysis?.findings ?? []}
        resolvedRuleIds={analysis?.patch.appliedFindingIds ?? []}
        offlineGuard={offlineGuard}
        onNotice={setNotice}
      />

      <HardeningDrawer
        open={drawerOpen}
        onToggleOpen={() => setDrawerOpen((prev) => !prev)}
        activeTab={drawerTab}
        onChangeTab={setDrawerTab}
        findings={analysis?.findings ?? []}
        v3Insights={v3Insights}
        v3FindingsCount={v3Findings.length}
        yamlErrors={analysis?.workflow.parseErrors ?? []}
        selectedFinding={selectedFinding}
        onSelectFinding={(f) => {
          handleSelectFinding(f);
        }}
        patch={analysis?.patch ?? null}
        onApplyPatch={handleApplyPatch}
      />

      <CommandPaletteV3
        open={paletteOpen}
        items={paletteItems}
        onClose={() => setPaletteOpen(false)}
        onSelectPreset={(id) =>
          handleSelectPreset(
            id as
              | WorkflowPreset['id']
              | WorkflowFixture['id']
              | BreachPreset2026['id'],
          )
        }
        onNavigateView={(href) => {
          router.push(href);
        }}
      />

      <GitHubLoaderModal
        open={githubModalOpen}
        onClose={() => setGithubModalOpen(false)}
        onLoadYaml={handleLoadFromGitHub}
        offlineGuard={offlineGuard}
      />

      <PolicyPackModal
        open={policyModalOpen}
        policy={policy}
        onClose={() => setPolicyModalOpen(false)}
        onUpdatePolicy={handleUpdatePolicy}
        onResetPolicy={handleResetPolicy}
      />
    </div>
  );
}
