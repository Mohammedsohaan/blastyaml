export interface WorkflowPreset {
  id:
    | 'comment2shell'
    | 'trivy-tag-hijack'
    | 'mutable-tag-drift'
    | 'ai-triage-hijack'
    | 'hardened-baseline'
    | 'self-audit-ci';
  name: string;
  tagline: string;
  description: string;
  severityBadge: 'critical' | 'high' | 'clean';
  expectedRules: string[];
  yaml: string;
}

export const WORKFLOW_PRESETS: WorkflowPreset[] = [
  {
    id: 'comment2shell',
    name: 'Comment2Shell',
    tagline: 'issue_comment expression injection + contents: write',
    description:
      'Any external GitHub user can post a crafted issue comment containing shell metacharacters that breaks out of echo quoting and executes commands with write token access.',
    severityBadge: 'critical',
    expectedRules: ['BY-002', 'BY-003', 'BY-004', 'BY-005'],
    yaml: `name: Issue Comment Bot

on:
  issue_comment:
    types: [created]

permissions:
  contents: write
  issues: write

jobs:
  respond:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Parse slash command
        run: |
          echo "Received comment: \${{ github.event.comment.body }}"
          if [[ "\${{ github.event.comment.body }}" == "/deploy"* ]]; then
            echo "Triggering deployment..."
          fi
`,
  },
  {
    id: 'trivy-tag-hijack',
    name: 'Trivy-Style Tag Hijack',
    tagline: 'pull_request_target + unpinned action + secret exposure',
    description:
      'Combines pull_request_target with an explicit PR head checkout, unpinned third-party scanner tag, persisted git credentials, and registry secret exposure.',
    severityBadge: 'critical',
    expectedRules: ['BY-001', 'BY-003', 'BY-004', 'BY-005'],
    yaml: `name: PR Security Scan

on:
  pull_request_target:
    types: [opened, synchronize]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout PR head
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}

      - name: Run container vulnerability scan
        uses: aquasecurity/trivy-action@0.20.0
        env:
          REGISTRY_TOKEN: \${{ secrets.REGISTRY_TOKEN }}
        with:
          scan-type: fs
          format: sarif
`,
  },
  {
    id: 'mutable-tag-drift',
    name: 'Mutable Tag Drift',
    tagline: 'tj-actions-style unpinned refs + secret access',
    description:
      'Uses mutable version tags and branch references alongside release secrets and broad write-all permissions, exposing CI runners to upstream tag hijacking.',
    severityBadge: 'critical',
    expectedRules: ['BY-003', 'BY-004', 'BY-005'],
    yaml: `name: Package Release Check

on:
  push:
    branches: [main]

permissions: write-all

jobs:
  release-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Detect changed packages
        id: changed
        uses: tj-actions/changed-files@v44

      - name: Setup Node.js
        uses: actions/setup-node@main
        with:
          node-version: 22

      - name: Verify publish credentials
        env:
          NPM_TOKEN: \${{ secrets.NPM_TOKEN }}
        run: npm whoami || true
`,
  },
  {
    id: 'ai-triage-hijack',
    name: 'AI Triage Agent Hijack',
    tagline: 'Untrusted issue body -> autonomous agent shell execution',
    description:
      'Forwards untrusted issue title and body directly into an AI coding agent configured with shell bypass flags and repository write permissions.',
    severityBadge: 'critical',
    expectedRules: ['BY-002', 'BY-003', 'BY-004', 'BY-005', 'BY-006'],
    yaml: `name: AI Issue Triage

on:
  issues:
    types: [opened, edited]

permissions:
  contents: write
  issues: write

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run AI triage agent
        env:
          ANTHROPIC_API_KEY: \${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          claude -p "Triage issue: \${{ github.event.issue.title }} - \${{ github.event.issue.body }}" --dangerously-skip-permissions
`,
  },
  {
    id: 'hardened-baseline',
    name: 'Hardened Baseline',
    tagline: 'SHA-pinned actions, least-privilege token, safe env binding',
    description:
      'Reference CI workflow using minimal contents: read permissions, 40-char commit SHA pins, persist-credentials: false, and safe static commands.',
    severityBadge: 'clean',
    expectedRules: [],
    yaml: `name: Hardened CI Baseline

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Setup Node.js
        uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: 22

      - name: Run test suite
        env:
          PR_TITLE: \${{ github.event.pull_request.title }}
        run: |
          echo "Checking PR metadata safely via env var"
          printf '%s\\n' "$PR_TITLE"
          npm ci
          npm test
`,
  },
  {
    id: 'self-audit-ci',
    name: "Self-Audit This Repo's CI",
    tagline: 'BlastYAML multi-job verification, depcruise & static export CI',
    description:
      "Models BlastYAML's own hardened CI pipeline with SHA-pinned actions, persist-credentials: false, least-privilege contents: read, dependency-cruiser boundary checks, and static export verification.",
    severityBadge: 'clean',
    expectedRules: [],
    yaml: `name: BlastYAML Verification CI

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  quality-and-boundaries:
    name: Quality & Boundary Gates
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Setup Node.js
        uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: 22
          cache: npm

      - name: Install dependencies
        run: npm ci

      - name: Run unit and boundary tests
        run: npm test

      - name: Run ESLint and TypeScript checks
        run: |
          npm run lint
          npx tsc --noEmit

      - name: Enforce dependency-cruiser boundaries
        run: npm run check:deps

  static-export-build:
    name: Static Export Build
    needs: quality-and-boundaries
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Setup Node.js
        uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: 22
          cache: npm

      - name: Install dependencies
        run: npm ci

      - name: Build static export bundle
        run: npm run build
`,
  },
];

export const PRESETS_BY_ID: Record<WorkflowPreset['id'], WorkflowPreset> =
  Object.fromEntries(
    WORKFLOW_PRESETS.map((preset) => [preset.id, preset]),
  ) as Record<WorkflowPreset['id'], WorkflowPreset>;

export {
  V2_FIXTURE_LIBRARY,
  V2_FIXTURES_BY_ID,
  type WorkflowFixture,
} from './fixtures';
