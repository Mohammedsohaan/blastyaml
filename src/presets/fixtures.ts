export interface WorkflowFixture {
  id:
    | 'pwn-request-pr-bot'
    | 'unpinned-docker-publish'
    | 'over-privileged-reusable-workflow'
    | 'legacy-cloud-deploy'
    | 'hardened-gold-standard';
  name: string;
  tagline: string;
  description: string;
  severityBadge: 'critical' | 'high' | 'clean';
  expectedRules: string[];
  yaml: string;
}

export const V2_FIXTURE_LIBRARY: WorkflowFixture[] = [
  {
    id: 'pwn-request-pr-bot',
    name: 'Pwn-Request PR Bot',
    tagline: 'pull_request_target + gh pr checkout + self-hosted + GITHUB_ENV write',
    description:
      'Executes untrusted PR head code via gh pr checkout on a self-hosted runner under pull_request_target while writing untrusted PR titles to $GITHUB_ENV.',
    severityBadge: 'critical',
    expectedRules: ['BY-004', 'BY-008', 'BY-009', 'BY-013', 'BY-014'],
    yaml: `name: Pwn-Request PR Bot

on:
  pull_request_target:
    types: [opened, synchronize]

jobs:
  pr-bot:
    runs-on: self-hosted
    steps:
      - name: Checkout base repo
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Checkout PR head via gh CLI
        env:
          GH_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          PR_TITLE: \${{ github.event.pull_request.title }}
        run: |
          gh pr checkout \${{ github.event.pull_request.number }}
          echo "PR_TITLE=$PR_TITLE" >> $GITHUB_ENV
          npm test
`,
  },
  {
    id: 'unpinned-docker-publish',
    name: 'Unpinned Docker Publish',
    tagline: 'Floating third-party tags + direct secret in run: + no harden-runner',
    description:
      'Builds and pushes container images using floating @v3/@v5 third-party action tags, interpolates DOCKER_PASSWORD directly in run:, and omits runtime egress monitoring.',
    severityBadge: 'critical',
    expectedRules: ['BY-003', 'BY-007', 'BY-011', 'BY-015'],
    yaml: `name: Unpinned Docker Publish

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  docker:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Login to Docker Hub
        uses: docker/login-action@v3
        with:
          username: ci-bot
          password: \${{ secrets.DOCKER_PASSWORD }}

      - name: Build and push image
        uses: docker/build-push-action@v5
        with:
          push: true
          tags: ghcr.io/acme/app:latest

      - name: Notify registry
        run: |
          curl -sS -H "Authorization: Bearer \${{ secrets.DOCKER_PASSWORD }}" https://registry.example.com/notify
`,
  },
  {
    id: 'over-privileged-reusable-workflow',
    name: 'Over-Privileged Reusable Workflow',
    tagline: 'secrets: inherit + unpinned reusable call + missing permissions',
    description:
      'Calls an unpinned @main reusable workflow with secrets: inherit and omits top-level permissions, exposing every repository secret.',
    severityBadge: 'critical',
    expectedRules: ['BY-004', 'BY-007', 'BY-009', 'BY-010'],
    yaml: `name: Over-Privileged Reusable Caller

on:
  workflow_call:

jobs:
  call-shared-build:
    uses: acme-org/shared-workflows/.github/workflows/build.yml@main
    secrets: inherit

  downstream-verify:
    needs: call-shared-build
    runs-on: ubuntu-latest
    steps:
      - name: Print summary
        run: echo "Downstream job finished"
`,
  },
  {
    id: 'legacy-cloud-deploy',
    name: 'Legacy Cloud Deploy',
    tagline: 'Static AWS keys instead of OIDC + direct secret in run:',
    description:
      'Authenticates to AWS using long-lived static AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY secrets instead of short-lived OIDC federation.',
    severityBadge: 'high',
    expectedRules: ['BY-003', 'BY-007', 'BY-011', 'BY-015', 'BY-016'],
    yaml: `name: Legacy Cloud Deploy

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Configure AWS Credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: \${{ secrets.AWS_ACCESS_KEY_ID }}
          aws-secret-access-key: \${{ secrets.AWS_SECRET_ACCESS_KEY }}
          aws-region: us-east-1

      - name: Sync S3 bucket
        run: |
          echo "Deploying with key \${{ secrets.AWS_ACCESS_KEY_ID }}"
          aws s3 sync ./dist s3://acme-prod-bucket
`,
  },
  {
    id: 'hardened-gold-standard',
    name: 'Hardened Gold Standard',
    tagline: 'SHA-pinned actions, harden-runner, OIDC federation, env-bound secrets',
    description:
      'Reference production deployment workflow with SHA-pinned actions, step-security/harden-runner egress auditing, persist-credentials: false, and OIDC id-token: write.',
    severityBadge: 'clean',
    expectedRules: [],
    yaml: `name: Hardened Gold Standard

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  build-and-deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Harden Runner
        uses: step-security/harden-runner@ec9f2d5744a09debf3a187a3f4f6740d80912357 # v2.10.2
        with:
          egress-policy: audit

      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Configure AWS OIDC
        uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502 # v4.0.2
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-oidc-deploy
          aws-region: us-east-1

      - name: Deploy artifact
        env:
          DEPLOY_ENV: production
        run: |
          echo "Deploying to $DEPLOY_ENV via OIDC"
`,
  },
];

export const V2_FIXTURES_BY_ID: Record<
  WorkflowFixture['id'],
  WorkflowFixture
> = Object.fromEntries(
  V2_FIXTURE_LIBRARY.map((fixture) => [fixture.id, fixture]),
) as Record<WorkflowFixture['id'], WorkflowFixture>;
