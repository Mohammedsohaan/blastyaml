<div align="center">

<h1>BlastYAML</h1>

<p><strong>Zero-backend, browser-native GitHub Actions static AST analyzer, Attack DAG simulator &amp; surgical CST patcher.</strong></p>

<p>
  <a href="https://blastyaml.sohaan-dev.workers.dev"><img src="https://img.shields.io/badge/LIVE_APP-blastyaml.sohaan--dev.workers.dev-10b981?style=flat-square&labelColor=09090b" alt="Live App"></a>
  <img src="https://img.shields.io/badge/VERSION-v3.0.1-18181b?style=flat-square&labelColor=09090b" alt="Version v3.0.1">
  <img src="https://img.shields.io/badge/RULES-65_%7C_BY--001..BY--065-ef4444?style=flat-square&labelColor=09090b" alt="65 Rules">
  <img src="https://img.shields.io/badge/TESTS-156%2F156_passing-10b981?style=flat-square&labelColor=09090b" alt="156/156 Tests Passing">
  <img src="https://img.shields.io/badge/ARCH-0_depcruise_violations-10b981?style=flat-square&labelColor=09090b" alt="0 depcruise violations">
  <img src="https://img.shields.io/badge/AIR--GAPPED-100%25_Offline_Lock-18181b?style=flat-square&labelColor=09090b" alt="100% Offline Lock">
  <img src="https://img.shields.io/badge/LICENSE-private-18181b?style=flat-square&labelColor=09090b" alt="License Private">
</p>

<p>
  <a href="https://blastyaml.sohaan-dev.workers.dev">Live Demo</a> &middot;
  <a href="#screenshots">Screenshots</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#whats-inside-v301">65-Rule Coverage</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#4-ways-to-use-blastyaml">CLI &amp; MCP</a> &middot;
  <a href="#4-github-action">GitHub Action</a>
</p>

<img src="screenshots/v3-01-workbench.png" alt="BlastYAML v3.0.1 Workbench showing Issue Comment Bot, Attack DAG, Defense-in-Depth bar, What-If toggles, and finding proof cards" width="100%">

</div>

---

## Screenshots

<table align="center">
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/v3-02-breach-replay.png" alt="2026 Breach Preset TanStack Cache OIDC Chain with Attack Replay and What-If reachability" width="100%"><br>
      <sub><b>Before / Attack Path:</b> 2026 Breach Preset (TanStack Cache &rarr; OIDC) with step-by-step Attack Replay and What-If reachability.</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/02-hardened.png" alt="Hardened workflow after deterministic CST Auto-Patch showing 0 findings" width="100%"><br>
      <sub><b>After / Hardened:</b> Deterministic CST patch pins SHAs, sets <code>persist-credentials: false</code>, binds <code>env:</code>, and drops findings to <code>0</code>.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/v3-03-exports-heatmap.png" alt="Secret by Permission Blast-Radius Heatmap across workflow jobs and modern token scopes" width="100%"><br>
      <sub><b>Secret &times; Permission Heatmap:</b> Risk matrix plotting jobs against secrets, <code>id-token</code> OIDC, <code>cache-mode</code>, and modern <code>GITHUB_TOKEN</code> scopes.</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/v3-04-toolkit-gate.png" alt="Share Card SVG export preview and Gate Breaker shell injection PoC tester" width="100%"><br>
      <sub><b>Share Card &amp; Gate Breaker:</b> Zero-backend SVG summary card download alongside the interactive <code>main";id;#</code> shell injection PoC tester.</sub>
    </td>
  </tr>
</table>

<p align="center">
  <img src="screenshots/v3-05-workflow-benchmarks.png" alt="BlastYAML /workflow engineering blueprint, pre-merge defect ledger, and v3.0 Engine Benchmarks table" width="100%"><br>
  <sub><b>Engineering Blueprint (<code>/workflow</code>):</b> Multi-lane AI review architecture, verification gates, Self-Audit CI preset, defect ledger, and engine benchmarks.</sub>
</p>

---

## Architecture

Every analysis pass executes locally with zero backend server, zero telemetry, and strict `dependency-cruiser` isolation between pure engine code (`src/engine/`), worker transport (`src/workers/`), and UI components (`src/app/`, `src/components/`).

### Zero-Backend System Architecture

```mermaid
flowchart LR
    subgraph Inputs["Inputs (Local Only)"]
        A1["Workflow YAML (.yml)"]
        A2["Local Repo Multi-File Drop"]
        A3["action.yml / dependabot.yml"]
    end

    subgraph Runtime["Execution Runtime"]
        B1["Browser Web Worker"]
        B2["Node CLI & Stdin Pipe"]
        B3["Stdio MCP Server (JSON-RPC 2.0)"]
    end

    subgraph Engine["Pure Engine (src/engine/)"]
        C1["YAML 1.2 CST Parser (yaml@^2.9.1)"]
        C2["65-Rule Engine (BY-001..BY-065)"]
        C3["Patch Guards (SAFE / REVIEW / MANUAL)"]
    end

    subgraph Analysis["Visualization & Remediation"]
        D1["Interactive Attack DAG & Replay"]
        D2["Defense-in-Depth & What-If Matrix"]
        D3["Surgical CST Span Patcher"]
    end

    subgraph Outputs["Deterministic Exports"]
        E1["SARIF 2.1.0 & PR Markdown"]
        E2["CycloneDX / SPDX CI SBOM"]
        E3["Share Card SVG & HTML Report"]
        E4["GitHub Ruleset JSON & SKILL.md"]
    end

    A1 --> Runtime
    A2 --> Runtime
    A3 --> Runtime
    B1 --> C1
    B2 --> C1
    B3 --> C1
    C1 --> C2
    C2 --> C3
    C3 --> D1
    C3 --> D2
    C3 --> D3
    D1 --> E1
    D2 --> E2
    D3 --> E3
    D3 --> E4
```

### Exploit Chain vs. Defense-in-Depth

```mermaid
flowchart TD
    T1["Untrusted Entry: pull_request_target / PR Comment / Mutable Tag"]
    S1["Step 1: Fork Checkout or Compromised Sub-Action"]
    S2["Step 2: Script / AI Prompt Injection or Cache Poisoning"]
    S3["Step 3: Token Escalation or Static Secret Access"]
    X1["Impact: Branch Takeover, Secret Exfiltration, Poisoned Release"]

    L1["Layer 1: YAML Hardening (triggers, env:, persist-credentials: false)"]
    L2["Layer 2: Org Rulesets (CODEOWNERS, workflow edit gates)"]
    L3["Layer 3: Actions Lockfile (40-char SHA pinning & drift check)"]
    L4["Layer 4: OIDC Trusted Publishing (drop static cloud/npm keys)"]
    L5["Layer 5: Egress Firewall (harden-runner egress-policy: block)"]

    T1 --> S1
    S1 --> S2
    S2 --> S3
    S3 --> X1

    L1 -. "Severs trigger & injection" .-> S1
    L2 -. "Blocks unreviewed edits" .-> S1
    L3 -. "Blocks mutable tag hijack" .-> S2
    L4 -. "Eliminates static tokens" .-> S3
    L5 -. "Blocks outbound exfiltration" .-> X1
```

---

## What's Inside v3.0.1

| Capability | Scope | Details |
| :--- | :--- | :--- |
| **Core & v2 Rule Engine** | `BY-001`–`BY-016` | `pull_request_target` fork checkout, `${{ }}` expression injection, unpinned actions, excessive permissions, `persist-credentials`, AI prompt injection, `secrets: inherit`, `workflow_run` artifacts, self-hosted runners, `$GITHUB_ENV`/`$GITHUB_PATH`, OIDC migration. |
| **Core 2026 Pack** | `BY-017`–`BY-028` | Modern 2026 platform risks, CLI-flag secret interpolation, artifact poisoning, compromised action watchlist. |
| **AI & Supply Chain 2026** | `BY-029`–`BY-039` | Prompt-to-script chains, impostor commit SHAs, spoofable `github.actor` checks, archived/nested actions, over-exposed AI/cloud tokens. |
| **Secrets & Publishing** | `BY-040`–`BY-046` | Bulk `toJSON(secrets)`, dynamic bracket access, unmasked derived secrets, GitHub App token hygiene, publishing provenance. |
| **Injection & Matrices** | `BY-047`–`BY-051` | `$GITHUB_OUTPUT` / `$GITHUB_STATE` delimiter clobbering, `$GITHUB_STEP_SUMMARY` Markdown phishing, dynamic matrix taint. |
| **Checkout & Triggers** | `BY-052`–`BY-056` | Checkout TOCTOU (`head.ref` vs `head.sha`), fork-guard bypasses, broken `if:` gate logic, trigger traps. |
| **Supply Chain & IoCs** | `BY-057`–`BY-065` | Offline GHSA/OSV lookup (+ optional live batch query), Damerau-Levenshtein typosquatting, unpinned tool installers, active breach IoCs. |
| **5 Breach Presets (2026)** | Interactive Replay | `tanstack-cache-oidc`, `hackerbot-claw`, `asyncapi-pwn-request`, `clinejection`, and `ghostaction-ai-hulud` with step-by-step replay frames. |
| **Surgical CST Span Patcher** | `SAFE` / `REVIEW` / `MANUAL` | Span-level edits powered by `yaml@^2.9.1` CST tokens. Preserves comments, quotes, anchors, and CRLF/LF line endings; marks `.lock.yml` and generated files read-only. |
| **Offline Air-Gapped Lock** | Zero Egress | `OfflineLockGuard` blocks non-local outbound `fetch` calls (GitHub raw loader & live SHA resolver) when enabled in the top bar. |
| **`Ctrl+K` Command Palette** | Keyboard Navigation | Fuzzy jump across all 65 rules (`BY-001`–`BY-065`), 2026 breach presets, core/v2 scenarios, and views with live `eli5` and `attackProof` previews (`Escape` closes globally). |
| **Pro Dev Toolkit** | 4-Tab Drawer | Whole-repo multi-file scanner (`A+`–`F` grade, cross-workflow chains, supply-chain X-ray), offline-guarded live SHA resolver, Gate Breaker PoC lab (`main";id;#`), CycloneDX/SPDX SBOM, GitHub Ruleset JSON/`gh api`, `SKILL.md`, pre-commit hook, `gh pr create`, hardened `dependabot.yml`, README badge, and Executive HTML audit report. |

---

## Benchmarks

Grounded in `WORKFLOW_BENCHMARK_ROWS` (`src/engine/trustErgonomics.ts`):

| Metric | BlastYAML v3.0.1 | Note |
| :--- | :--- | :--- |
| Static Rules Indexed | `65 (BY-001..BY-065)` | Covers pwn-request, cache poisoning, AI prompt injection, secrets, supply chain, and 2026 platform shifts. |
| YAML 1.2 CST Parse Latency | `< 5 ms / file` | Zero-backend in-browser parsing via `yaml@^2.9.1` with surgical span patching. |
| Hardened Baseline False Positives | `0 findings` | Verified across Hardened Baseline, Self-Audit CI, and Hardened Gold Standard fixtures. |
| Network Egress in Offline Mode | `0 bytes` | `OfflineLockGuard` blocks non-local fetch calls for air-gapped audits. |

---

## 4 Ways to Use BlastYAML

### 1. Web Workbench & Offline PWA

Open [https://blastyaml.sohaan-dev.workers.dev](https://blastyaml.sohaan-dev.workers.dev) in any modern browser. Install it as a standalone offline PWA (`manifest.webmanifest`), toggle **Offline Lock** for zero-egress audits, switch personas (`Standard` | `Strict` | `Auditor`), or press `Ctrl+K` / `Cmd+K` to jump straight to any rule or 2026 breach preset.

### 2. CLI & Stdin Pipe

Build the compiled Node binary with `npm run build:cli` (`./bin/blastyaml.cjs`):

```bash
# Scan workflows and emit SARIF 2.1.0
node bin/blastyaml.cjs scan .github/workflows --format sarif --fail-on high

# Dry-run unified diff preview without modifying files on disk
node bin/blastyaml.cjs scan .github/workflows/ci.yml --diff

# Auditor override bypassing inline # blastyaml: ignore[...] suppressions
node bin/blastyaml.cjs scan .github/workflows/ci.yml --no-ignores

# Pipe YAML directly over stdin (infers workflow, action, or dependabot)
cat .github/workflows/ci.yml | node bin/blastyaml.cjs - --diff

# Print Markdown PR comment report to a file with custom policy pack
node bin/blastyaml.cjs scan .github/workflows -f markdown -p policy.json -o report.md
```

Flags from `src/cli/core.ts`:

| Flag | Description |
| :--- | :--- |
| `-f, --format <text\|sarif\|markdown\|json>` | Output format (default: `text`) |
| `--fail-on <critical\|high\|medium\|low\|none>` | Exit non-zero threshold (default: `high`) |
| `--diff` | Dry-run unified diff preview (no disk writes) |
| `--no-ignores` | Auditor override bypassing inline suppressions |
| `-p, --policy <path>` | Path to custom PolicyPack JSON file |
| `-o, --output <path>` | Write output report to file |
| `-v, --version` | Print version (`3.0.1`) |
| `-h, --help` | Show help text |

### 3. Local Stdio MCP Server

Run BlastYAML as a zero-network JSON-RPC 2.0 stdio MCP server scoped to `process.cwd()`:

```json
{
  "mcpServers": {
    "blastyaml": {
      "command": "node",
      "args": ["bin/blastyaml.cjs", "mcp"]
    }
  }
}
```

Tools registered in `MCP_TOOLS` (`src/engine/mcpServer.ts`):

| Tool | Required Args | Purpose |
| :--- | :--- | :--- |
| `audit_workflow` | `yaml` | Analyze a single workflow YAML string against `BY-001`–`BY-065` (optional `filePath`, `persona`). |
| `audit_repo` | `files` | Whole-repo grading, cross-workflow chain detection, and supply-chain X-ray (path-allowlisted). |
| `explain_rule` | `ruleId` | Return `title`, `severity`, `tier`, `eli5`, and 3-line `attackProof` for a rule ID. |
| `preview_patch` | `yaml` | Return patchable/skipped finding IDs, tier summary, and unified diff without mutating files. |

### 4. GitHub Action

Composite action defined in `action.yml` (executes `bin/blastyaml.cjs` offline and appends Markdown reports to `$GITHUB_STEP_SUMMARY`):

```yaml
- name: Scan workflows with BlastYAML
  id: blastyaml
  uses: ./ # or pinned owner/blastyaml@<40-char-sha>
  with:
    path: '.github/workflows'
    format: 'sarif'        # text | sarif | markdown | json
    fail-on: 'high'        # critical | high | medium | low | none
    policy: ''             # optional PolicyPack JSON path
    output: 'blastyaml.sarif.json'
```

Outputs: `exit-code` (`${{ steps.blastyaml.outputs.exit-code }}`).

---

## Verification & Quality Gates

| Gate | Command | Result |
| :--- | :--- | :--- |
| Unit & Boundary Tests | `npm test` | `27/27` files, `156/156` tests passing |
| Architecture Boundaries | `npm run check:deps` | `0` violations (`104` modules, `224` dependencies cruised) |
| Lint | `npm run lint` | `0` errors, `0` warnings |
| CLI & Static Export Builds | `npm run build:cli` / `npm run build` | Clean build for `/`, `/_not-found`, `/workflow`, and `bin/blastyaml.cjs` (`3.0.1`) |
| Playwright E2E Audits | `npx playwright test` | `7/7` specs passing (desktop `1440×900` + mobile `390×844`, `0` overflow, `0` console/page/4xx-5xx errors) |

<details>
<summary>Local Development &amp; Verification Commands</summary>

```bash
npm install               # Install dependencies (Node 20+)
npm run dev               # Start Next.js dev server on http://localhost:3000
npm test                  # Vitest suite (27 files, 156 tests)
npm run check:deps        # dependency-cruiser boundary check (src/)
npm run lint              # ESLint + React 19 hook rules
npm run build:cli         # Compile standalone CLI & MCP binary (tsconfig.cli.json)
npm run build             # Next.js static export to ./out
npx playwright test       # Full Playwright E2E suite serving ./out on 127.0.0.1:4173
```

Static deployment uses `wrangler.jsonc` configured for Cloudflare Workers Static Assets (`./out`, `html_handling: "auto-trailing-slash"`, `not_found_handling: "404-page"`):

```bash
npm run build
npx wrangler deploy
```

</details>
