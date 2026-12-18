export type MilestoneTag = 'M1' | 'M2' | 'M3';

export interface RoutingLaneSpec {
  id: string;
  layer: string;
  endpoint: string;
  role: string;
  chain: string[];
  responsibility: string;
}

export interface VerificationGateSpec {
  id: string;
  command: string;
  tool: string;
  scope: string;
  invariant: string;
}

export interface VerifiedDefectEntry {
  id: string;
  milestone: MilestoneTag;
  severity: 'critical' | 'high' | 'medium';
  file: string;
  symbol: string;
  caughtBy: string;
  summary: string;
  resolution: string;
}

export interface RejectedClaimEntry {
  id: string;
  milestone: MilestoneTag;
  reviewer: string;
  claimedTarget: string;
  claim: string;
  verificationReason: string;
}

export const ROUTING_LANES: RoutingLaneSpec[] = [
  {
    id: 'antigravity',
    layer: 'LAYER 01 // ORCHESTRATOR & BUILDER',
    endpoint: 'Local Workspace Runtime',
    role: 'Primary planner, implementer, and source verifier',
    chain: [
      'Reads repo specs & Next.js bundled docs',
      'Implements pure AST, Web Worker, and UI layers',
      'Cross-checks every voting-panel claim against real files before patching',
    ],
    responsibility:
      'Never applies unverified patches; enforces test, lint, typecheck, dependency-cruiser, and build gates after every fix.',
  },
  {
    id: 'omniroute',
    layer: 'LAYER 02 // OMNIROUTE CLOUD ROUTING',
    endpoint: 'http://127.0.0.1:20128/v1 (MCP)',
    role: 'Multi-model cloud review & fallback combos',
    chain: [
      'deep-lane priority: nvidia/nemotron-3-ultra-550b-a55b',
      'fallback: kimi-k3.1-pro-high -> groq/openai/gpt-oss-120b',
      'secondary lanes: gemini-3.8-flash, qwen3.8-27b, cohere/command-a-03-2025, cloudflare-ai/llama-3.3-70b',
    ],
    responsibility:
      'Runs independent read-only architectural, concurrency, and security audits across distinct model families.',
  },
  {
    id: 'ollama-qwen',
    layer: 'LAYER 03 // LOCAL OLLAMA REVIEWER',
    endpoint: 'http://127.0.0.1:11434/api/chat',
    role: 'Offline read-only verification pass (qwen3.5:9b)',
    chain: [
      'Model: qwen3.5:9b (Q4_K_M local weights)',
      'Mode: strictly read-only, zero workspace write access',
      'Focused per-module passes prevent context dilution',
    ],
    responsibility:
      'Audits parser ranges, worker state transitions, React 19 hooks, and secret redaction offline.',
  },
];

export const VERIFICATION_GATES: VerificationGateSpec[] = [
  {
    id: 'gate-vitest',
    command: 'npm test',
    tool: 'Vitest v3.2.7',
    scope: 'Engine rules, AST ranges, presets, worker protocol, boundaries',
    invariant: 'All unit, regression, and boundary suites pass after final edits.',
  },
  {
    id: 'gate-eslint',
    command: 'npm run lint',
    tool: 'ESLint + eslint-config-next',
    scope: 'All TypeScript and TSX files across src/',
    invariant: '0 errors and 0 warnings, including React 19 compiler hook rules.',
  },
  {
    id: 'gate-tsc',
    command: 'npx tsc --noEmit',
    tool: 'TypeScript 5 (strict)',
    scope: 'Entire src/ tree (with out/ excluded in tsconfig.json)',
    invariant: 'Zero type errors both before and after static export build.',
  },
  {
    id: 'gate-depcruise',
    command: 'npm run check:deps',
    tool: 'dependency-cruiser 18.9.1',
    scope: 'src/ dependency graph (.dependency-cruiser.cjs)',
    invariant:
      'Zero circular imports; src/engine/ stays pure; UI never imports src/engine/ directly.',
  },
  {
    id: 'gate-export',
    command: 'npm run build',
    tool: 'Next.js 16.5.3 (output: "export")',
    scope: 'Static HTML/JS/CSS + Turbopack Web Worker chunks in out/',
    invariant: 'Zero-backend static export emits /, /workflow, and compiled worker JS.',
  },
];

export const VERIFIED_DEFECT_LEDGER: VerifiedDefectEntry[] = [
  {
    id: 'DEF-01',
    milestone: 'M1',
    severity: 'high',
    file: 'src/engine/rules.ts',
    symbol: 'getStepPropertyIndent',
    caughtBy: 'OmniRoute (groq/openai/gpt-oss-120b) + Self-Audit',
    summary:
      'Regex /^(\\s*)-\\s+$/ failed when a step key sat on the dash line (e.g. - uses: actions/checkout@v4), emitting under-indented YAML blocks.',
    resolution:
      'Matched /^(\\s*-\\s+)/ and aligned inserted sibling keys to dashMatch[1].length spaces with a dedicated regression test.',
  },
  {
    id: 'DEF-02',
    milestone: 'M1',
    severity: 'high',
    file: 'src/engine/rules.ts',
    symbol: 'buildFlowMapInsertionEdit / checkBy002 / checkBy005',
    caughtBy: 'OmniRoute (groq/openai/gpt-oss-120b) + Vitest',
    summary:
      'Block-style newline insertions corrupted inline flow maps (with: { ... }, env: { ... }); initial brace matching also collided with ${{ ... }} expressions.',
    resolution:
      'Checked valuePart after ":" for "{" and not "${{", and single-quoted "${{ ... }}" values inside flow-style env: maps.',
  },
  {
    id: 'DEF-03',
    milestone: 'M1',
    severity: 'medium',
    file: 'src/engine/parser.ts & src/presets/index.ts',
    symbol: 'YAMLSeq import / hardened-baseline',
    caughtBy: 'ESLint & Vitest',
    summary:
      'Unused YAMLSeq import triggered a lint warning, and unescaped \\n inside the hardened-baseline template literal broke YAML block scalar indentation.',
    resolution:
      'Removed unused YAMLSeq import and escaped printf \'%s\\\\n\' inside the preset template string.',
  },
  {
    id: 'DEF-04',
    milestone: 'M1',
    severity: 'medium',
    file: 'src/engine/analyzer.ts & src/engine/rules.ts',
    symbol: 'buildSarifLog / checkBy006',
    caughtBy: 'Pre-Review Code Audit',
    summary:
      'SARIF endColumn clamping corrupted multi-line regions, and broad Bash/Write regex in BY-006 risked matching prose inside step commands.',
    resolution:
      'Scoped endColumn clamping to single-line ranges and restricted tool-bypass checks to allowed_tools / CLI flags.',
  },
  {
    id: 'DEF-05',
    milestone: 'M2',
    severity: 'high',
    file: 'src/workers/client.ts',
    symbol: 'AnalyzerWorkerClient.cancel',
    caughtBy: 'OmniRoute (gpt-oss-120b + cohere/command-a-03-2025)',
    summary:
      'Uncaught exception risk if worker.postMessage({ type: "cancel" }) threw on a closed or broken worker port.',
    resolution:
      'Wrapped postMessage inside try/catch and called detachAndTerminateWorker() on failure.',
  },
  {
    id: 'DEF-06',
    milestone: 'M2',
    severity: 'high',
    file: 'src/workers/client.ts',
    symbol: 'AnalyzerWorkerClient.analyze',
    caughtBy: 'OmniRoute (groq/openai/gpt-oss-120b)',
    summary:
      'When worker.postMessage threw during analyze(), the dead worker instance remained attached, causing subsequent runs to fail.',
    resolution:
      'Called detachAndTerminateWorker() inside the catch block and added a unit test verifying automatic respawn.',
  },
  {
    id: 'DEF-07',
    milestone: 'M3',
    severity: 'critical',
    file: 'src/workers/client.ts & tsconfig.json',
    symbol: 'createDefaultWorker / tsconfig exclude',
    caughtBy: 'npx tsc --noEmit & next build',
    summary:
      'Passing { type: "module" } to new Worker(...) caused Next.js 16 Turbopack to emit raw .ts assets in out/_next/static/media/, failing typechecking after build.',
    resolution:
      'Switched to classic new Worker(new URL("./analyzer.worker.ts", import.meta.url)) emitting compiled turbopack-worker-*.js chunks and excluded out/ in tsconfig.json.',
  },
  {
    id: 'DEF-08',
    milestone: 'M3',
    severity: 'medium',
    file: 'src/components/YamlEditorPane.tsx',
    symbol: 'onChangeRef sync',
    caughtBy: 'ESLint (react-hooks/refs)',
    summary:
      'Assigning onChangeRef.current = onChange during render violated React 19 ref mutation rules.',
    resolution:
      'Moved ref synchronization into useEffect(() => { onChangeRef.current = onChange; }, [onChange]).',
  },
  {
    id: 'DEF-09',
    milestone: 'M3',
    severity: 'medium',
    file: 'src/components/BlastWorkbench.tsx',
    symbol: 'handleSelectPreset',
    caughtBy: 'OmniRoute (gpt-oss-120b + cohere/command-a-03-2025)',
    summary:
      'Selecting a preset whose YAML already matched yamlText left immediateNextRunRef.current = true stale until the next keystroke.',
    resolution:
      'Guarded immediateNextRunRef.current = true and setYamlText with if (preset.yaml !== yamlText).',
  },
  {
    id: 'DEF-10',
    milestone: 'M3',
    severity: 'medium',
    file: 'src/components/BlastWorkbench.tsx',
    symbol: 'handleExportSarif',
    caughtBy: 'OmniRoute (groq/openai/gpt-oss-120b)',
    summary:
      'Synchronous URL.revokeObjectURL(url) right after link.click() risked cancelling Blob downloads before the browser read the payload.',
    resolution:
      'Deferred URL.revokeObjectURL(url) with setTimeout(..., 1000) after link.click().',
  },
];

export const REJECTED_CLAIMS_LEDGER: RejectedClaimEntry[] = [
  {
    id: 'REJ-01',
    milestone: 'M1',
    reviewer: 'OmniRoute (groq/openai/gpt-oss-120b)',
    claimedTarget: 'src/engine/parser.ts -> offsetToPos',
    claim: 'Claimed offset === source.length returns 0-based col: 0 and breaks SARIF.',
    verificationReason:
      'Inspected yaml LineCounter: linePos already returns 1-based col and offsetToPos clamps Math.max(1, pos.col).',
  },
  {
    id: 'REJ-02',
    milestone: 'M1',
    reviewer: 'OmniRoute (groq/openai/gpt-oss-120b)',
    claimedTarget: 'src/engine/parser.ts -> extractExpressionsFromValue',
    claim: 'Claimed indexOf === -1 pushes an invalid range with offset: -1.',
    verificationReason:
      'Guarded by if (foundAt !== -1) with safe fallback to containerRange.',
  },
  {
    id: 'REJ-03',
    milestone: 'M1',
    reviewer: 'Local Ollama (qwen3.5:9b, unsplit 55KB pass)',
    claimedTarget: 'src/engine/rules.ts -> checkBy006',
    claim: 'Claimed checkBy006 skipped env:-routed untrusted inputs and omitted isAiAgentStep.',
    verificationReason:
      'Both isAiAgentStep(step) and collectTaintedEnvVars(...) were already implemented; focused per-file pass returned NO_BUGS_FOUND.',
  },
  {
    id: 'REJ-04',
    milestone: 'M2',
    reviewer: 'OmniRoute (gpt-oss-120b & llama-3.3-70b)',
    claimedTarget: 'src/workers/client.ts -> ensureWorker / dispose',
    claim: 'Claimed ensureWorker attaches duplicate listeners and dispose leaves this.worker set.',
    verificationReason:
      'if (this.worker) return this.worker prevents re-attachment, and detachAndTerminateWorker() removes all 3 listeners and nulls this.worker.',
  },
  {
    id: 'REJ-05',
    milestone: 'M2',
    reviewer: 'OmniRoute (gpt-oss-120b & command-a-03-2025)',
    claimedTarget: 'src/workers/analyzer.worker.ts -> cancel handler',
    claim: 'Claimed > instead of >= ignores cancellation for the active generation.',
    verificationReason:
      'client.cancel() increments ++this.currentGeneration before posting, so cancellation always arrives with a strictly higher generation.',
  },
  {
    id: 'REJ-06',
    milestone: 'M3',
    reviewer: 'OmniRoute (groq/openai/gpt-oss-120b)',
    claimedTarget: 'src/components/HardeningDrawer.tsx',
    claim: 'Claimed side-by-side diff rows omitted React key props.',
    verificationReason:
      'Inspected HardeningDrawer.tsx: both original and hardened .map((l, idx) => <div key={idx}>) blocks already include key={idx}.',
  },
];
