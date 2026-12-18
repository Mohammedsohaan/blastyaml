# BlastYAML Launch Kit (20-Second LinkedIn Demo)

## 20-Second Shot List

- **00:00-00:04 (Hook on `/`):** Open BlastYAML (`Comment2Shell` preset preloaded). Show the CodeMirror 6 YAML pane highlighting `${{ github.event.comment.body }}` and `contents: write` alongside the pulsing red taint path in the SVG DAG (`issue_comment -> respond -> Shell Command Execution`).
- **00:04-00:09 (Preset Switch & Trace):** Switch to `AI Triage Agent Hijack` or `Trivy-Style Tag Hijack`, click `BY-001` in the Findings drawer, and show the editor snapping directly to the untrusted `ref:` line while the DAG isolates the exploit chain.
- **00:09-00:14 (Deterministic Auto-Harden):** Open the **Hardening Diff** tab, toggle **Side-by-Side**, and click **Apply Patch**. Watch the Web Worker re-analyze in milliseconds and drop all counters to `HARDENED · 0`.
- **00:14-00:17 (SARIF Export):** Click **Export SARIF** to show zero-backend `blastyaml-report.sarif.json` generation ready for CI security gates.
- **00:17-00:20 (Blueprint & Self-Audit):** Click `/workflow`, show the **Multi-Lane AI Routing Architecture** and **Real Pre-Merge Defect Ledger**, and click **Self-Audit CI in Workbench** to prove BlastYAML's own CI passes cleanly.

## LinkedIn Caption

GitHub Actions workflows can turn a single issue comment or fork PR into repository takeover.

I built **BlastYAML**: a zero-backend CI attack simulator that runs YAML AST parsing, taint-path tracing, deterministic patching, and SARIF 2.1.0 export inside a browser Web Worker.

What it covers:
- **6 deterministic rules (`BY-001` to `BY-006`)**: `pull_request_target` untrusted checkouts, `run:` expression injection, unpinned action tags, excessive `GITHUB_TOKEN` permissions, persisted checkout credentials, and prompt-to-shell injection in AI agent steps.
- **Interactive attack DAG**: `@dagrejs/dagre` layout with GSAP taint pulses linking every exploit node directly to the offending YAML line range.
- **One-click deterministic hardening**: generates valid unified & side-by-side diffs without fabricating unknown third-party commit SHAs.
- **Built-in `/workflow` blueprint**: documents the multi-model voting panel, `dependency-cruiser` boundary gates, and real pre-merge defect ledger.

Try the presets (`Comment2Shell`, `Trivy-Style Tag Hijack`, `Mutable Tag Drift`, `AI Triage Agent Hijack`, and `Self-Audit This Repo's CI`) locally with zero data leaving your browser.
