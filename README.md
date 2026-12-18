# BlastYAML

Zero-backend GitHub Actions attack simulator, taint-path DAG visualizer, deterministic hardening patcher, and OASIS SARIF 2.1.0 exporter. Everything runs locally in your browser via a pure TypeScript engine inside a dedicated Web Worker, exported as static assets.

## Architecture

- **Pure Engine (`src/engine/`):** Zero-DOM TypeScript YAML AST parser (`yaml` `parseDocument` + `LineCounter`), expression extractor (`${{ ... }}`), 6 deterministic security rules (`BY-001` through `BY-006`), DAG & taint-path tracer, reverse-offset hardening patcher with LCS unified diff generation, and SARIF 2.1.0 exporter.
- **Web Worker Bridge (`src/workers/`):** `analyzer.worker.ts` runs analysis off the main thread; `AnalyzerWorkerClient` handles monotonic request IDs, stale-generation cancellation, timeout recovery, and worker respawn.
- **Boundary Enforcement (`.dependency-cruiser.cjs`):** `dependency-cruiser` forbids `react`, `next`, `gsap`, UI components, and Node built-ins inside production `src/engine/`, forbids UI imports in `src/workers/`, and forces `src/app/` and `src/components/` to consume analysis solely through `src/workers/client.ts`.
- **Workbench (`/`):** Split-screen CodeMirror 6 YAML editor, `@dagrejs/dagre` SVG attack-path DAG with GSAP taint-pulse animation, collapsible finding/diff drawer, **Auto-Harden**, and **Export SARIF**.
- **Engineering Blueprint (`/workflow`):** Documents the 3-layer AI verification architecture (Antigravity, OmniRoute cloud lanes, local Ollama `qwen3.5:9b`), automated verification gates, the `"Self-Audit This Repo's CI"` preset, and the pre-merge defect ledger.

## Security Rules (`BY-001` to `BY-006`)

| Rule | Title | Target |
|---|---|---|
| `BY-001` | `PullRequestTargetUntrustedCheckout` | `pull_request_target` paired with PR head checkout |
| `BY-002` | `UntrustedExpressionInjection` | Attacker-controlled `${{ ... }}` interpolated in `run:` |
| `BY-003` | `UnpinnedActionRef` | Mutable tags or branch refs instead of 40-char commit SHAs |
| `BY-004` | `ExcessiveTokenPermissions` | Missing `permissions`, `write-all`, `read-all`, or `write` scopes |
| `BY-005` | `CheckoutPersistCredentialsEnabled` | `actions/checkout` missing `persist-credentials: false` |
| `BY-006` | `AIAgentPromptInjection` | Untrusted issue/comment/PR context reaching an AI agent step |

## Local Development

```bash
npm install
npm run dev
```

Open `http://localhost:3000` for the `/` workbench and `http://localhost:3000/workflow` for the engineering blueprint.

## Verification Gates

Run all 5 pre-merge checks plus Playwright E2E against the static export:

```bash
npm test              # Vitest unit, rule, worker, and boundary tests
npm run lint          # ESLint + React 19 hook rules
npx tsc --noEmit      # Strict TypeScript check
npm run check:deps    # dependency-cruiser architecture boundary check
npm run build         # Next.js static export to ./out
npm run test:e2e      # Playwright E2E suite serving ./out on 127.0.0.1:4173
```

## Cloudflare Static Deployment

The project exports cleanly to `./out` (`output: "export"` in `next.config.ts`) and ships with `wrangler.jsonc` configured for Cloudflare Workers Static Assets (`html_handling: "auto-trailing-slash"`, `not_found_handling: "404-page"`).

```bash
npm run build
npx wrangler deploy
```

## Hardened CI Workflow

`.github/workflows/ci.yml` uses workflow-level `permissions: { contents: read }`, `persist-credentials: false` on every checkout, SHA-pinned third-party actions (`actions/checkout`, `actions/setup-node`, `aquasecurity/trivy-action`), all verification gates, Trivy `fs` scanning (`vuln,misconfig,secret`), and Playwright E2E verification.
