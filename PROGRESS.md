# BlastYAML — Progress Checkpoint

## Project Status: ALL 5 MILESTONES COMPLETE (M1–M5)

All M5 and full-project verification gates pass after the final code edit:
- `npm test`: **35/35 passed** across 3 suites (`src/engine/__tests__/analyzer.test.ts` 19 tests including `.github/workflows/ci.yml` self-audit, `src/workers/__tests__/client.test.ts` 11 tests, `src/engine/__tests__/boundaries.test.ts` 5 tests)
- `npm run lint`: **0 errors, 0 warnings** (`eslint`)
- `npx tsc --noEmit`: **0 errors**
- `npm run check:deps`: **0 violations** (`depcruise src --config .dependency-cruiser.cjs`, 42 modules, 65 dependencies cruised)
- `npm run build`: **Compiled and exported static bundle (`/`, `/_not-found`, `/workflow`) into `out/`** (`next build` with `output: "export"`, run outside sandbox for `next/font/google` in `layout.tsx`)
- `npm run test:e2e`: **4/4 Playwright E2E tests passed** (`e2e/blastyaml.spec.ts`, Chromium against `./out` on `127.0.0.1:4173`, run outside sandbox for local port binding)

---

## Completed Milestone: M5 — Hardened CI, Deploy & Launch

### Completed Items (M5)
- **Hardened GitHub Actions CI (`.github/workflows/ci.yml`):**
  - Workflow-level least-privilege `permissions: { contents: read }` and `persist-credentials: false` on every checkout.
  - All actions pinned to verified 40-char commit SHAs (`actions/checkout` v4.2.2 `11bd7190...`, `actions/setup-node` v4.4.0 `49933ea5...`, `aquasecurity/trivy-action` 0.35.0 `57a97c7e...`).
  - Runs all gates (`npm ci`, `npm test`, `npm run lint`, `npx tsc --noEmit`, `npm run check:deps`, `npm run build`), Trivy `fs` scan (`vuln,misconfig,secret`, table output, `exit-code: '1'`, `CRITICAL,HIGH`), and Playwright E2E against `./out`.
  - Self-audited by BlastYAML's own engine in `src/engine/__tests__/analyzer.test.ts` with **0 findings**.
- **Playwright E2E Suite (`playwright.config.ts`, `e2e/blastyaml.spec.ts`, `scripts/serve-out.mjs`, `vitest.config.ts`):**
  - Serves `./out` locally via `scripts/serve-out.mjs` and tests `/` Web Worker analysis + DAG pulse, preset switching, deterministic **Apply Patch** / **Auto-Harden**, **Export SARIF** JSON download validation, and `/workflow` ledger filtering + `?preset=self-audit-ci` deep link.
- **Cloudflare Workers Static Assets (`wrangler.jsonc`):** Configured `directory: "./out"`, `html_handling: "auto-trailing-slash"`, and `not_found_handling: "404-page"`.
- **Documentation & Launch Kit (`README.md`, `LAUNCH.md`):** Documented architecture, rules `BY-001`–`BY-006`, verification gates, Cloudflare static deployment, and a 20-second LinkedIn demo shot list + caption.

### Exact Files Created or Modified (M5)
- Created: `.github/workflows/ci.yml`
- Created: `wrangler.jsonc`
- Created: `scripts/serve-out.mjs`
- Created: `playwright.config.ts`
- Created: `e2e/blastyaml.spec.ts`
- Created: `vitest.config.ts`
- Created: `LAUNCH.md`
- Modified: `README.md`
- Modified: `package.json`, `package-lock.json` (added `@playwright/test` and `"test:e2e": "playwright test"`)
- Modified: `.gitignore` (ignored `/playwright-report/` and `/test-results/`)
- Modified: `eslint.config.mjs` (ignored `playwright-report/**` and `test-results/**`)
- Modified: `src/workers/analyzer.worker.ts` (switched worker-scope listener guard to `WorkerGlobalScope`)
- Modified: `src/engine/__tests__/analyzer.test.ts` (added `.github/workflows/ci.yml` self-audit assertion)
- Modified: `PROGRESS.md`

### Verified Bugs Caught & Fixed (M5)
1. **Turbopack dead-code elimination of Web Worker message listener (`src/workers/analyzer.worker.ts`):**
   - *Caught by:* Real Chromium Playwright E2E tests against `./out` (UI stayed at `SCANNING...`).
   - *Bug:* Next.js/Turbopack client bundling evaluated `typeof window === 'undefined'` as `false` inside the compiled worker chunk (`1qmj29fso3fiy.js`), stripping out `workerScope.addEventListener('message', ...)`.
   - *Fix:* Replaced `typeof window === 'undefined'` with `typeof WorkerGlobalScope !== 'undefined' && typeof self !== 'undefined' && self instanceof WorkerGlobalScope`, verified by all 4 Playwright E2E tests passing against `./out`.
2. **Vitest scanning Playwright E2E spec (`vitest.config.ts`):**
   - *Caught by:* `npm test` after adding `e2e/blastyaml.spec.ts`.
   - *Fix:* Added `vitest.config.ts` scoping Vitest to `src/**/*.test.ts(x)` and excluding `e2e/**`.
3. **Static server `URIError` and `startsWith` prefix traversal (`scripts/serve-out.mjs`):**
   - *Caught by:* OmniRoute `groq/openai/gpt-oss-120b` + `cohere/command-a-03-2025` voting-panel review.
   - *Fix:* Wrapped `decodeURIComponent` in `try/catch` and enforced `isWithinOutDir` using `path.relative(OUT_DIR, candidate)` so sibling paths like `out_evil` and malformed `%` sequences cannot bypass or crash the server.
   - Local Ollama `qwen3.5:9b` read-only review across M5 files returned `NO_BUGS_FOUND`.

---

## Completed Milestones Summary (M1–M4)
- **M4 — `/workflow` Blueprint & Self-Audit:** `self-audit-ci` preset, `?preset=` hydration in `BlastWorkbench.tsx`, `/workflow` blueprint page (`WorkflowBlueprint.tsx`, `WorkflowHeader.tsx`, `defectLedgerData.ts`).
- **M3 — `/` Workbench UI:** `BlastWorkbench.tsx`, `WorkbenchHeader.tsx`, `YamlEditorPane.tsx` (CodeMirror 6), `AttackDagPane.tsx` (`@dagrejs/dagre` + GSAP), `HardeningDrawer.tsx`.
- **M2 — Worker & Boundaries:** `src/workers/protocol.ts`, `src/workers/analyzer.worker.ts`, `src/workers/client.ts`, `.dependency-cruiser.cjs`, `next.config.ts` (`output: "export"`), `client.test.ts`, `boundaries.test.ts`.
- **M1 — Pure Engine:** `src/engine/types.ts`, `parser.ts`, `rules.ts`, `analyzer.ts`, `src/presets/index.ts`, `analyzer.test.ts`.

## Final Status
- **All 5 milestones (M1–M5) complete and verified.**

### UI Polish Pass (Post-M5)
- **Disambiguated duplicate DAG path pills (`src/components/AttackDagPane.tsx`):** Grouped/disambiguated duplicate `ruleId` pills with line numbers (e.g., `BY-002 L20`, `BY-002 L21`) and descriptive hover tooltips.
- **Fit-to-View DAG Framing & Node Tooltips (`src/components/AttackDagPane.tsx`):** Computed full bounding box (`minX`/`minY`/`width`/`height` + `32px` padding) across all laid-out Dagre nodes and edge points with `viewBox` + `preserveAspectRatio="xMidYMid meet"` so no node is clipped at initial render or preset switch; widened nodes (`228px`) and added `<title>` tooltips for full label/subtitle inspection.
- **Single-Row Header at `1280px+` (`src/components/WorkbenchHeader.tsx`):** Tightened padding/gaps, constrained preset `<select>` width (`max-w-[280px]` at `xl`, `360px` at `2xl`) with `truncate`, and enforced `xl:flex-nowrap` + `whitespace-nowrap` so all controls sit on one row at `1280px+`.
- **Re-verified after edits:** `npm test` (35/35), `npm run lint` (0 errors), `npx tsc --noEmit` (0 errors), `npm run check:deps` (0 violations), `npm run build` (static export), `npm run test:e2e` (4/4 Playwright Chromium tests in 2.5s).

### Bug Fix Pass: `APPLY PATCH` Disabled After Pasting Custom YAML
- **Root cause (`src/engine/rules.ts`, `src/engine/analyzer.ts`):** When a pasted workflow had no blank line between a `permissions:` block and the next key (e.g., `permissions:\n  contents: write\njobs:`), `yaml`'s `valueEnd` range included the trailing `\n`. `buildPermissionsReplacement` stripped that newline (producing `contents: readjobs:`), causing `buildHardeningPatch`'s all-or-nothing `parseDocument` guard to discard every finding's patch (`appliedFindingIds: []`, `unifiedDiff: ''`) and leave **APPLY PATCH** disabled while findings and the DAG still updated.
- **Fixes applied:**
  1. `src/engine/rules.ts`: Trimmed trailing `\r`/`\n` from replacement end offsets in `buildPermissionsReplacement` and `persistParam` replacement (`BY-005`) so surrounding newlines are preserved.
  2. `src/engine/analyzer.ts`: Extracted `applyEdits` and added greedy per-finding validation fallback in `buildHardeningPatch` so a single failing edit never discards valid patches from other findings.
  3. `src/components/BlastWorkbench.tsx`: Cleared `selectedFindingId` in `handleEditorChange` so stale selection state resets immediately on editor edits/pastes.
  4. `src/components/AttackDagPane.tsx`: Tightened top DAG toolbar to strictly single-row (`flex-nowrap overflow-x-auto`).
- **Regression tests added:**
  - `src/engine/__tests__/analyzer.test.ts`: Asserts `permissions:\n  contents: write\njobs:` (no blank line) preserves the newline and re-analyzes cleanly to 0 findings.
  - `e2e/blastyaml.spec.ts`: Pastes custom vulnerable YAML into `.cm-content` and verifies **HARDENING DIFF** (`+  contents: read`) and **APPLY PATCH** enable and clear findings without page refresh.
- **Re-verified after final edit:** `npm test` (**36/36**), `npm run lint` (0 errors), `npx tsc --noEmit` (0 errors), `npm run check:deps` (0 violations), `npm run build` (static export), `npm run test:e2e` (**5/5** Playwright Chromium tests in 9.7s).
