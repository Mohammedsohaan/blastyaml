'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
  createAnalyzerClient,
  createDefaultPolicyPack,
  isAnalysisCancelledError,
  loadPolicyPack,
  resetPolicyPack,
  savePolicyPack,
  type AnalysisResult,
  type AnalyzerWorkerClient,
  type Finding,
  type PolicyPack,
} from '@/workers/client';
import { AttackDagPane, type HardenedDagPreview } from './AttackDagPane';
import { GitHubLoaderModal } from './GitHubLoaderModal';
import { HardeningDrawer } from './HardeningDrawer';
import { PolicyPackModal } from './PolicyPackModal';
import { WorkbenchHeader } from './WorkbenchHeader';
import { YamlEditorPane } from './YamlEditorPane';

const DEFAULT_PRESET = WORKFLOW_PRESETS[0];

export function BlastWorkbench() {
  const [activePresetId, setActivePresetId] = useState<
    WorkflowPreset['id'] | WorkflowFixture['id'] | 'custom'
  >(DEFAULT_PRESET.id);
  const [yamlText, setYamlText] = useState<string>(DEFAULT_PRESET.yaml);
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
    (id: WorkflowPreset['id'] | WorkflowFixture['id']) => {
      const preset =
        PRESETS_BY_ID[id as WorkflowPreset['id']] ??
        V2_FIXTURES_BY_ID[id as WorkflowFixture['id']];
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
        activePresetId={activePresetId}
        onSelectPreset={handleSelectPreset}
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
        onOpenGitHubLoader={() => setGithubModalOpen(true)}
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

      <HardeningDrawer
        open={drawerOpen}
        onToggleOpen={() => setDrawerOpen((prev) => !prev)}
        activeTab={drawerTab}
        onChangeTab={setDrawerTab}
        findings={analysis?.findings ?? []}
        yamlErrors={analysis?.workflow.parseErrors ?? []}
        selectedFinding={selectedFinding}
        onSelectFinding={(f) => {
          handleSelectFinding(f);
        }}
        patch={analysis?.patch ?? null}
        onApplyPatch={handleApplyPatch}
      />

      <GitHubLoaderModal
        open={githubModalOpen}
        onClose={() => setGithubModalOpen(false)}
        onLoadYaml={handleLoadFromGitHub}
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
