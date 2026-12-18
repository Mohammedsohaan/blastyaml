'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { PRESETS_BY_ID, WORKFLOW_PRESETS, type WorkflowPreset } from '@/presets';
import {
  createAnalyzerClient,
  isAnalysisCancelledError,
  type AnalysisResult,
  type AnalyzerWorkerClient,
  type Finding,
} from '@/workers/client';
import { AttackDagPane } from './AttackDagPane';
import { HardeningDrawer } from './HardeningDrawer';
import { WorkbenchHeader } from './WorkbenchHeader';
import { YamlEditorPane } from './YamlEditorPane';

const DEFAULT_PRESET = WORKFLOW_PRESETS[0];

export function BlastWorkbench() {
  const [activePresetId, setActivePresetId] = useState<
    WorkflowPreset['id'] | 'custom'
  >(DEFAULT_PRESET.id);
  const [yamlText, setYamlText] = useState<string>(DEFAULT_PRESET.yaml);
  const [analysis, setAnalysis] = useState<AnalysisResult | null>(null);
  const [durationMs, setDurationMs] = useState<number | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(true);
  const [workerError, setWorkerError] = useState<string | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null,
  );
  const [drawerOpen, setDrawerOpen] = useState<boolean>(true);
  const [drawerTab, setDrawerTab] = useState<'findings' | 'diff'>('findings');

  const clientRef = useRef<AnalyzerWorkerClient | null>(null);
  const debounceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const immediateNextRunRef = useRef<boolean>(true);

  const runAnalysis = useCallback(async (sourceYaml: string) => {
    const client = clientRef.current;
    if (!client || client.isDisposed) return;

    setIsAnalyzing(true);
    setWorkerError(null);

    try {
      const payload = await client.analyze(sourceYaml, {
        filename: '.github/workflows/workflow.yml',
      });
      setAnalysis(payload.result);
      setDurationMs(payload.durationMs);
      setIsAnalyzing(false);
    } catch (err) {
      if (isAnalysisCancelledError(err)) {
        return;
      }
      setIsAnalyzing(false);
      setWorkerError(
        err instanceof Error ? err.message : 'Unexpected analyzer worker error',
      );
    }
  }, []);

  // Initialize Web Worker client once on mount (and honor ?preset= query parameter) and dispose cleanly on unmount
  useEffect(() => {
    let cancelled = false;
    const client = createAnalyzerClient({ timeoutMs: 30_000 });
    clientRef.current = client;

    if (typeof window !== 'undefined') {
      const requested = new URLSearchParams(window.location.search).get(
        'preset',
      );
      if (
        requested &&
        requested !== DEFAULT_PRESET.id &&
        Object.prototype.hasOwnProperty.call(PRESETS_BY_ID, requested)
      ) {
        const presetId = requested as WorkflowPreset['id'];
        const preset = PRESETS_BY_ID[presetId];
        queueMicrotask(() => {
          if (cancelled) return;
          immediateNextRunRef.current = true;
          setActivePresetId(presetId);
          setSelectedFindingId(null);
          setYamlText(preset.yaml);
        });
      }
    }

    return () => {
      cancelled = true;
      if (debounceTimerRef.current !== null) {
        clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
      client.dispose();
      clientRef.current = null;
    };
  }, []);

  // Trigger worker analysis when YAML changes (immediate on preset/patch, debounced on typing)
  useEffect(() => {
    if (debounceTimerRef.current !== null) {
      clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }

    if (immediateNextRunRef.current) {
      immediateNextRunRef.current = false;
      void runAnalysis(yamlText);
      return;
    }

    debounceTimerRef.current = setTimeout(() => {
      debounceTimerRef.current = null;
      void runAnalysis(yamlText);
    }, 180);

    return () => {
      if (debounceTimerRef.current !== null) {
        clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
    };
  }, [yamlText, runAnalysis]);

  const selectedFinding = useMemo(() => {
    if (!analysis || !selectedFindingId) return null;
    return analysis.findings.find((f) => f.id === selectedFindingId) ?? null;
  }, [analysis, selectedFindingId]);

  const handleSelectPreset = useCallback(
    (id: WorkflowPreset['id']) => {
      const preset = PRESETS_BY_ID[id];
      if (!preset) return;
      if (preset.yaml !== yamlText) {
        immediateNextRunRef.current = true;
        setYamlText(preset.yaml);
      }
      setActivePresetId(id);
      setSelectedFindingId(null);
    },
    [yamlText],
  );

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
        activePresetId={activePresetId}
        onSelectPreset={handleSelectPreset}
        summary={analysis?.summary ?? null}
        patch={analysis?.patch ?? null}
        parseErrorCount={analysis?.workflow.parseErrors.length ?? 0}
        isAnalyzing={isAnalyzing}
        durationMs={durationMs}
        onAutoHarden={handleAutoHarden}
        onExportSarif={handleExportSarif}
        drawerOpen={drawerOpen}
        onToggleDrawer={() => setDrawerOpen((prev) => !prev)}
      />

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
    </div>
  );
}
