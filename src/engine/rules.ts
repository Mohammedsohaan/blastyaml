import { classifyUntrustedExpression } from './parser';
import type {
  ExpressionRef,
  Finding,
  ParsedJob,
  ParsedStep,
  ParsedWorkflow,
  PatchEdit,
  RuleId,
  SarifReportingDescriptor,
  Severity,
  SourceRange,
  WorkflowPermissions,
} from './types';

export const RULE_DEFINITIONS: Record<RuleId, SarifReportingDescriptor> = {
  'BY-001': {
    id: 'BY-001',
    name: 'PullRequestTargetUntrustedCheckout',
    shortDescription: {
      text: 'pull_request_target checks out untrusted PR head code',
    },
    fullDescription: {
      text: 'Workflows triggered by pull_request_target run with base-repository secrets and write-capable GITHUB_TOKEN. Checking out untrusted pull request head commits allows arbitrary code execution in a privileged context.',
    },
    helpUri:
      'https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'github-actions', 'pwn-request'],
      'security-severity': '9.8',
    },
  },
  'BY-002': {
    id: 'BY-002',
    name: 'UntrustedExpressionInjection',
    shortDescription: {
      text: 'Untrusted GitHub context interpolated directly in run script',
    },
    fullDescription: {
      text: 'Interpolating attacker-controlled values such as comment bodies, issue titles, or PR branch names via ${{ ... }} inside a run: block allows arbitrary shell command injection before bash parses the script.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'github-actions', 'injection'],
      'security-severity': '9.3',
    },
  },
  'BY-003': {
    id: 'BY-003',
    name: 'UnpinnedActionRef',
    shortDescription: {
      text: 'Third-party or reusable action is not pinned to a 40-char commit SHA',
    },
    fullDescription: {
      text: 'Action version tags and branch references (such as @v4 or @main) are mutable and can be retargeted to malicious commits during a supply-chain compromise. Pin actions to an immutable 40-character commit SHA.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'supply-chain', 'github-actions'],
      'security-severity': '7.8',
    },
  },
  'BY-004': {
    id: 'BY-004',
    name: 'ExcessiveTokenPermissions',
    shortDescription: {
      text: 'GITHUB_TOKEN has excessive or unspecified permissions',
    },
    fullDescription: {
      text: 'Workflows or jobs without an explicit least-privilege permissions block, or with write-all / write scopes like contents: write, expose a wider blast radius if any step or dependency is compromised.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'least-privilege', 'github-actions'],
      'security-severity': '7.5',
    },
  },
  'BY-005': {
    id: 'BY-005',
    name: 'CheckoutPersistCredentialsEnabled',
    shortDescription: {
      text: 'actions/checkout leaves GITHUB_TOKEN persisted in git config',
    },
    fullDescription: {
      text: 'By default, actions/checkout writes the GITHUB_TOKEN into .git/config, allowing subsequent build scripts or compromised dependencies to exfiltrate or abuse the token. Set persist-credentials: false.',
    },
    helpUri:
      'https://github.com/actions/checkout#usage',
    defaultConfiguration: { level: 'warning' },
    properties: {
      tags: ['security', 'credentials', 'github-actions'],
      'security-severity': '6.1',
    },
  },
  'BY-006': {
    id: 'BY-006',
    name: 'AIAgentPromptInjection',
    shortDescription: {
      text: 'Untrusted external input reaches an AI agent step with repo/tool access',
    },
    fullDescription: {
      text: 'Passing untrusted issue, PR, or comment text into an AI coding or triage agent step enables indirect prompt injection, which can hijack agent tool calls into executing arbitrary shell commands or modifying repository contents.',
    },
    helpUri: 'https://genai.owasp.org/llmrisk/llm01-prompt-injection/',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'ai-agent', 'prompt-injection'],
      'security-severity': '9.1',
    },
  },
  'BY-007': {
    id: 'BY-007',
    name: 'UnpinnedThirdPartyAction',
    shortDescription: {
      text: 'Third-party action or reusable workflow uses mutable tag/branch ref',
    },
    fullDescription: {
      text: 'Third-party actions and reusable workflows referenced by mutable branches (@main, @master) or floating tags (@v1) can be silently retargeted to malicious commits. Pin to an immutable 40-character commit SHA.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'supply-chain', 'github-actions'],
      'security-severity': '8.2',
    },
  },
  'BY-008': {
    id: 'BY-008',
    name: 'PullRequestTargetPwnRequest',
    shortDescription: {
      text: 'pull_request_target checks out or fetches untrusted PR head code',
    },
    fullDescription: {
      text: 'Workflows triggered by pull_request_target that check out PR head repositories or fetch PR head refs via gh/git CLI execute untrusted fork code with base-repository secrets and write tokens.',
    },
    helpUri:
      'https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'github-actions', 'pwn-request'],
      'security-severity': '9.8',
    },
  },
  'BY-009': {
    id: 'BY-009',
    name: 'OverPermissiveWorkflowPermissions',
    shortDescription: {
      text: 'Missing or over-permissive GITHUB_TOKEN permissions on privileged workflow',
    },
    fullDescription: {
      text: 'Reusable workflows, workflow_run pipelines, or jobs combining multiple write scopes (such as contents: write with id-token: write or packages: write) violate least privilege and expand compromise blast radius.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'least-privilege', 'github-actions'],
      'security-severity': '7.6',
    },
  },
  'BY-010': {
    id: 'BY-010',
    name: 'SecretsBlastRadiusExposure',
    shortDescription: {
      text: 'toJson(secrets) or secrets: inherit exposes all repository secrets',
    },
    fullDescription: {
      text: 'Serializing the entire secrets context with toJson(secrets) or forwarding all secrets via secrets: inherit violates least privilege and exposes every repository/environment secret to downstream steps or reusable workflows.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'secrets', 'blast-radius'],
      'security-severity': '9.0',
    },
  },
  'BY-011': {
    id: 'BY-011',
    name: 'SecretInterpolationInRun',
    shortDescription: {
      text: 'Direct ${{ secrets.* }} interpolation inside shell run: block',
    },
    fullDescription: {
      text: 'Interpolating ${{ secrets.* }} directly inside a run: script can leak secret values in process arguments, shell xtrace logs, or fail unexpectedly on special characters. Bind secrets via env: instead.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'secrets', 'github-actions'],
      'security-severity': '7.4',
    },
  },
  'BY-012': {
    id: 'BY-012',
    name: 'UnsafeWorkflowRunOrigin',
    shortDescription: {
      text: 'workflow_run consumes untrusted artifacts or PR head without origin checks',
    },
    fullDescription: {
      text: 'Workflows triggered by workflow_run execute with base-repo write tokens and secrets. Downloading artifacts or checking out code from an untrusted fork PR workflow_run without verifying origin/conclusion enables artifact poisoning.',
    },
    helpUri:
      'https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'artifact-poisoning', 'github-actions'],
      'security-severity': '8.9',
    },
  },
  'BY-013': {
    id: 'BY-013',
    name: 'SelfHostedRunnerExternalTrigger',
    shortDescription: {
      text: 'Self-hosted runner exposed to external PRs, comments, or fork events',
    },
    fullDescription: {
      text: 'Running jobs on persistent self-hosted runners for externally triggered events allows untrusted fork contributors to achieve persistent RCE on internal build infrastructure and pivot to lateral network targets.',
    },
    helpUri:
      'https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/about-self-hosted-runners#self-hosted-runner-security',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'self-hosted', 'rce'],
      'security-severity': '9.1',
    },
  },
  'BY-014': {
    id: 'BY-014',
    name: 'UntrustedGitHubEnvPathWrite',
    shortDescription: {
      text: 'Untrusted input written to $GITHUB_ENV or $GITHUB_PATH',
    },
    fullDescription: {
      text: 'Writing attacker-controlled values to $GITHUB_ENV or $GITHUB_PATH allows injecting arbitrary environment variables (such as LD_PRELOAD or NODE_OPTIONS) or hijacking PATH binaries in subsequent steps.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections',
    defaultConfiguration: { level: 'error' },
    properties: {
      tags: ['security', 'injection', 'github-actions'],
      'security-severity': '9.3',
    },
  },
  'BY-015': {
    id: 'BY-015',
    name: 'MissingHardenRunnerAdvisory',
    shortDescription: {
      text: 'Advisory: add step-security/harden-runner for egress and runtime telemetry',
    },
    fullDescription: {
      text: 'Jobs executing third-party actions or outbound network/package-publish commands on GitHub-hosted runners benefit from step-security/harden-runner to detect unexpected outbound connections and credential exfiltration.',
    },
    helpUri: 'https://github.com/step-security/harden-runner',
    defaultConfiguration: { level: 'note' },
    properties: {
      tags: ['security', 'advisory', 'egress-monitoring'],
      'security-severity': '3.5',
    },
  },
  'BY-016': {
    id: 'BY-016',
    name: 'StaticCloudCredentialsInsteadOfOidc',
    shortDescription: {
      text: 'Long-lived static cloud credentials used instead of OIDC federation',
    },
    fullDescription: {
      text: 'Using static cloud secrets (AWS_ACCESS_KEY_ID, AZURE_CREDENTIALS, GCP_SA_KEY) increases credential sprawl and rotation risk. Prefer short-lived OIDC federation with permissions: id-token: write.',
    },
    helpUri:
      'https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect',
    defaultConfiguration: { level: 'warning' },
    properties: {
      tags: ['security', 'oidc', 'cloud-credentials'],
      'security-severity': '6.8',
    },
  },
};

const EXTERNALLY_TRIGGERED_EVENTS = new Set([
  'issue_comment',
  'pull_request_target',
  'pull_request',
  'pull_request_review',
  'pull_request_review_comment',
  'issues',
  'discussion',
  'discussion_comment',
  'workflow_run',
]);

const WRITE_SCOPES_FLAGGED = new Set([
  'contents',
  'packages',
  'id-token',
  'actions',
  'security-events',
  'deployments',
  'statuses',
  'pages',
  'checks',
  'issues',
  'pull-requests',
  'discussions',
]);

const MUTABLE_BRANCH_REFS = new Set([
  'main',
  'master',
  'head',
  'latest',
  'dev',
  'develop',
  'trunk',
]);

/**
 * Verified canonical 40-char commit SHAs for common first-party actions.
 * Unknown third-party actions are intentionally NOT fabricated.
 */
const VERIFIED_ACTION_SHAS: Record<string, { sha: string; tagComment: string }> =
  {
    'actions/checkout@v4': {
      sha: '11bd71901bbe5b1630ceea73d27597364c9af683',
      tagComment: 'v4.2.2',
    },
    'actions/checkout@v3': {
      sha: 'f43a0e5ff2bd294095638e18286ca9a3d1956744',
      tagComment: 'v3.6.0',
    },
    'actions/setup-node@v4': {
      sha: '49933ea5288caeca8642d1e84afbd3f7d6820020',
      tagComment: 'v4.4.0',
    },
    'actions/upload-artifact@v4': {
      sha: 'ea165f8d65b6e75b540449e92b4886f43607fa02',
      tagComment: 'v4.6.2',
    },
    'actions/download-artifact@v4': {
      sha: 'd3f86a106a0bac45b974a628896c90dbdf5c8093',
      tagComment: 'v4.3.0',
    },
    'actions/cache@v4': {
      sha: '5a3ec84eff668545956fd18022155c47e93e2684',
      tagComment: 'v4.2.3',
    },
  };

const SHA40_REGEX = /^[0-9a-f]{40}$/i;
const UNTRUSTED_CHECKOUT_REF_REGEX =
  /(github\.event\.pull_request\.head\.(?:sha|ref|label)|github\.head_ref|refs\/pull\/)/i;

const AI_ACTION_REGEX =
  /(anthropics\/claude|openai\/|coderabbit|qodo|sweepai|github\/models|ai-triage|ai-review|claude-code-action|gemini-cli|gemini-action)/i;

const AI_CLI_REGEX =
  /(?:^|[;&|\s])(claude|codex|aider|opencode)\b|\bnpx\s+(@anthropic-ai|@openai|@google\/gemini-cli)\b|\b(anthropic|openai)\.messages\.create\b/im;

const DANGEROUS_AI_FLAG_REGEX =
  /\s*(?:--dangerously-skip-permissions|--yolo|--allow-all-tools)\b/g;

function detectEol(rawYaml: string): string {
  return rawYaml.includes('\r\n') ? '\r\n' : '\n';
}

function getLineIndent(rawYaml: string, offset: number): string {
  const lineStart = rawYaml.lastIndexOf('\n', Math.max(0, offset - 1)) + 1;
  let idx = lineStart;
  while (idx < rawYaml.length && (rawYaml[idx] === ' ' || rawYaml[idx] === '\t')) {
    idx++;
  }
  return rawYaml.slice(lineStart, idx);
}

function getLineStartOffset(rawYaml: string, offset: number): number {
  return rawYaml.lastIndexOf('\n', Math.max(0, offset - 1)) + 1;
}

function getLineEndOffset(rawYaml: string, offset: number): number {
  const idx = rawYaml.indexOf('\n', offset);
  if (idx === -1) return rawYaml.length;
  if (idx > 0 && rawYaml[idx - 1] === '\r') return idx - 1;
  return idx;
}

function getLastContentLineEndOffset(
  rawYaml: string,
  endOffset: number,
  minOffset = 0,
): number {
  let cursor = Math.min(endOffset, rawYaml.length);
  while (
    cursor > minOffset &&
    (rawYaml[cursor - 1] === '\n' || rawYaml[cursor - 1] === '\r')
  ) {
    cursor--;
  }
  return getLineEndOffset(rawYaml, cursor);
}

function getStepPropertyIndent(step: ParsedStep, rawYaml: string): string {
  const anchorOffset =
    step.usesRange?.start.offset ??
    step.runRange?.start.offset ??
    step.withRange?.start.offset ??
    step.envRange?.start.offset ??
    step.range.start.offset;
  const lineStart = getLineStartOffset(rawYaml, anchorOffset);
  const linePrefix = rawYaml.slice(lineStart, anchorOffset);
  const dashMatch = linePrefix.match(/^(\s*-\s+)/);
  if (dashMatch) {
    return ' '.repeat(dashMatch[1].length);
  }
  return getLineIndent(rawYaml, anchorOffset);
}

function buildFlowMapInsertionEdit(
  rawYaml: string,
  mapRange: SourceRange,
  entriesText: string,
  id: string,
  description: string,
): PatchEdit | undefined {
  const rawSlice = rawYaml.slice(mapRange.start.offset, mapRange.end.offset);
  const colonIdx = rawSlice.indexOf(':');
  if (colonIdx === -1) return undefined;
  const valuePart = rawSlice.slice(colonIdx + 1).trimStart();
  if (!valuePart.startsWith('{') || valuePart.startsWith('${{')) {
    return undefined;
  }
  const openRel = rawSlice.indexOf('{', colonIdx + 1);
  const closeRel = rawSlice.lastIndexOf('}');
  if (openRel === -1 || closeRel === -1 || closeRel <= openRel) {
    return undefined;
  }
  const inner = rawSlice.slice(openRel + 1, closeRel).trim();
  const absClose = mapRange.start.offset + closeRel;
  const replacementText = inner.length > 0 ? `, ${entriesText}` : ` ${entriesText} `;
  return {
    id,
    description,
    startOffset: absClose,
    endOffset: absClose,
    replacementText,
    range: {
      start: mapRange.end,
      end: mapRange.end,
    },
  };
}

function hasWritePermissions(
  wfPerms: WorkflowPermissions,
  jobPerms: WorkflowPermissions,
): boolean {
  const effective = jobPerms.mode !== 'unset' ? jobPerms : wfPerms;
  if (effective.mode === 'write-all' || effective.mode === 'unset') {
    return true;
  }
  if (effective.mode === 'map') {
    return Object.values(effective.scopes).some((lvl) => lvl === 'write');
  }
  return false;
}

function isCheckoutStep(step: ParsedStep): boolean {
  if (!step.uses) return false;
  const base = step.uses.split('@')[0].trim().toLowerCase();
  return base === 'actions/checkout';
}

function makeEnvVarName(
  exprPath: string,
  usedNames: Set<string>,
): string {
  const cleaned = exprPath
    .replace(/^github\.event\./, '')
    .replace(/^github\./, '')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  const base = `UNTRUSTED_${cleaned || 'INPUT'}`;
  let candidate = base;
  let counter = 2;
  while (usedNames.has(candidate)) {
    candidate = `${base}_${counter}`;
    counter++;
  }
  usedNames.add(candidate);
  return candidate;
}

function hasTrustedAuthorGate(
  workflow: ParsedWorkflow,
  job: ParsedJob,
  step: ParsedStep,
): boolean {
  const combinedIf = `${job.ifCondition ?? ''} ${step.ifCondition ?? ''}`;
  if (/author_association/i.test(combinedIf)) {
    return /OWNER|MEMBER|COLLABORATOR/i.test(combinedIf);
  }
  // If workflow only triggers on push/schedule/workflow_dispatch, no external PR/issue author
  if (
    workflow.triggers.length > 0 &&
    workflow.triggers.every((t) => !EXTERNALLY_TRIGGERED_EVENTS.has(t.event))
  ) {
    return true;
  }
  return false;
}

function getAuthorAssociationField(workflow: ParsedWorkflow): string | undefined {
  for (const t of workflow.triggers) {
    if (t.event === 'issue_comment') return 'github.event.comment.author_association';
    if (t.event === 'issues') return 'github.event.issue.author_association';
    if (t.event === 'pull_request' || t.event === 'pull_request_target') {
      return 'github.event.pull_request.author_association';
    }
    if (t.event === 'discussion' || t.event === 'discussion_comment') {
      return 'github.event.discussion.author_association';
    }
  }
  return undefined;
}

function checkBy001(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const prtTrigger = workflow.triggers.find(
    (t) => t.event === 'pull_request_target',
  );
  if (!prtTrigger) return findings;

  for (const job of workflow.jobs) {
    for (const step of job.steps) {
      if (!isCheckoutStep(step)) continue;
      const refParam = step.withParams['ref'];
      if (!refParam) continue;
      const refStr = String(refParam.value);
      if (!UNTRUSTED_CHECKOUT_REF_REGEX.test(refStr)) continue;

      const patchEdits: PatchEdit[] = [];
      const rawStart = prtTrigger.range.start.offset;
      const trigStart =
        workflow.rawYaml[rawStart] === '"' || workflow.rawYaml[rawStart] === "'"
          ? rawStart + 1
          : rawStart;
      const keyLen = 'pull_request_target'.length;
      if (
        workflow.rawYaml.slice(trigStart, trigStart + keyLen) ===
        'pull_request_target'
      ) {
        patchEdits.push({
          id: `patch-by001-${job.id}-${step.index}`,
          description:
            'Downgrade pull_request_target trigger to pull_request so fork PRs cannot access base secrets or write tokens.',
          startOffset: trigStart,
          endOffset: trigStart + keyLen,
          replacementText: 'pull_request',
          range: {
            start: prtTrigger.range.start,
            end: {
              line: prtTrigger.range.start.line,
              col: prtTrigger.range.start.col + keyLen,
              offset: trigStart + keyLen,
            },
          },
        });
      }

      findings.push({
        id: `BY-001:${job.id}:${step.index}`,
        ruleId: 'BY-001',
        title: 'pull_request_target with untrusted PR head checkout',
        severity: 'critical',
        cvssLikeScore: 9.8,
        cwe: 'CWE-829',
        description: `Trigger "pull_request_target" runs in the privileged base-repo context while job "${job.id}" checks out untrusted PR code via ref "${refStr}".`,
        remediation:
          'Use the "pull_request" trigger for untrusted code builds/scans, or omit the untrusted PR head ref when running under pull_request_target.',
        jobId: job.id,
        stepIndex: step.index,
        range: refParam.range,
        evidence: `on: pull_request_target -> checkout ref: ${refStr}`,
        patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
      });
    }
  }

  return findings;
}

function checkBy002(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const eol = detectEol(workflow.rawYaml);
  const externalTrigger = workflow.triggers.some((t) =>
    EXTERNALLY_TRIGGERED_EVENTS.has(t.event),
  );

  for (const job of workflow.jobs) {
    for (const step of job.steps) {
      const untrustedRunExprs = step.expressions.filter(
        (e) => e.locationKind === 'run' && e.isUntrusted,
      );
      if (untrustedRunExprs.length === 0) continue;

      const usedEnvNames = new Set<string>([
        ...Object.keys(workflow.env),
        ...Object.keys(job.env),
        ...Object.keys(step.env),
      ]);

      const envAssignments: Array<{ envKey: string; rawExpr: string }> = [];
      const exprToEnvKey = new Map<string, string>();
      const stepPatchEdits: PatchEdit[] = [];

      for (const expr of untrustedRunExprs) {
        let envKey = exprToEnvKey.get(expr.raw);
        if (!envKey) {
          envKey = makeEnvVarName(expr.path, usedEnvNames);
          exprToEnvKey.set(expr.raw, envKey);
          envAssignments.push({ envKey, rawExpr: expr.raw });
        }

        const start = expr.range.start.offset;
        const end = expr.range.end.offset;
        if (workflow.rawYaml.slice(start, end) === expr.raw) {
          const alreadyDoubleQuoted =
            start > 0 &&
            end < workflow.rawYaml.length &&
            workflow.rawYaml[start - 1] === '"' &&
            workflow.rawYaml[end] === '"';
          stepPatchEdits.push({
            id: `patch-by002-expr-${job.id}-${step.index}-${start}`,
            description: `Replace inline ${expr.raw} in run: with safe environment variable $${envKey}.`,
            startOffset: start,
            endOffset: end,
            replacementText: alreadyDoubleQuoted ? `$${envKey}` : `"$${envKey}"`,
            range: expr.range,
          });
        }
      }

      // Insert env assignments safely
      const propIndent = getStepPropertyIndent(step, workflow.rawYaml);
      if (step.envRange) {
        const flowEdit = buildFlowMapInsertionEdit(
          workflow.rawYaml,
          step.envRange,
          envAssignments
            .map((a) => `${a.envKey}: '${a.rawExpr.replace(/'/g, "''")}'`)
            .join(', '),
          `patch-by002-env-${job.id}-${step.index}`,
          'Bind untrusted context values in step env:.',
        );
        if (flowEdit) {
          stepPatchEdits.push(flowEdit);
        } else {
          const envInsertOffset = getLastContentLineEndOffset(
            workflow.rawYaml,
            step.envRange.end.offset,
            step.envRange.start.offset,
          );
          const childIndent = `${propIndent}  `;
          const lines = envAssignments
            .map((a) => `${eol}${childIndent}${a.envKey}: ${a.rawExpr}`)
            .join('');
          stepPatchEdits.push({
            id: `patch-by002-env-${job.id}-${step.index}`,
            description: 'Bind untrusted context values in step env:.',
            startOffset: envInsertOffset,
            endOffset: envInsertOffset,
            replacementText: lines,
            range: {
              start: step.envRange.end,
              end: step.envRange.end,
            },
          });
        }
      } else {
        const insertOffset = getLastContentLineEndOffset(
          workflow.rawYaml,
          step.range.end.offset,
          step.range.start.offset,
        );
        const childIndent = `${propIndent}  `;
        const envLines = [
          `${eol}${propIndent}env:`,
          ...envAssignments.map(
            (a) => `${eol}${childIndent}${a.envKey}: ${a.rawExpr}`,
          ),
        ].join('');
        stepPatchEdits.push({
          id: `patch-by002-env-${job.id}-${step.index}`,
          description: 'Add step env: block for untrusted context values.',
          startOffset: insertOffset,
          endOffset: insertOffset,
          replacementText: envLines,
          range: {
            start: step.range.end,
            end: step.range.end,
          },
        });
      }

      // Emit one finding per untrusted expression in run: (attaching the shared step patch edits to the first one so edits aren't duplicated)
      untrustedRunExprs.forEach((expr, idx) => {
        findings.push({
          id: `BY-002:${job.id}:${step.index}:${idx}`,
          ruleId: 'BY-002',
          title: `Expression injection via ${expr.path} in run:`,
          severity: externalTrigger ? 'critical' : 'high',
          cvssLikeScore: externalTrigger ? 9.3 : 8.1,
          cwe: 'CWE-78',
          description: `${expr.raw} is interpolated directly inside a shell run: block. ${expr.trustReason ?? 'Attacker-controlled characters can break out of shell quoting and execute arbitrary commands.'}`,
          remediation:
            'Pass the untrusted expression through an intermediate env: variable and reference it double-quoted ("$VAR") inside run:.',
          jobId: job.id,
          stepIndex: step.index,
          range: expr.range,
          evidence: expr.raw,
          patchEdits: idx === 0 ? stepPatchEdits : undefined,
        });
      });
    }
  }

  return findings;
}

function checkBy003(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];

  for (const job of workflow.jobs) {
    const jobHasPrivilegedContext =
      job.secretsReferenced.length > 0 ||
      hasWritePermissions(workflow.permissions, job.permissions) ||
      workflow.triggers.some((t) => t.event === 'pull_request_target');

    for (const step of job.steps) {
      if (!step.uses || !step.usesRange) continue;
      const uses = step.uses.trim();
      if (uses.startsWith('./') || uses.startsWith('../')) continue;

      if (uses.startsWith('docker://')) {
        if (!/@sha256:[0-9a-f]{64}/i.test(uses)) {
          findings.push({
            id: `BY-003:${job.id}:${step.index}`,
            ruleId: 'BY-003',
            title: `Unpinned Docker image ref: ${uses}`,
            severity: 'high',
            cvssLikeScore: 7.8,
            cwe: 'CWE-829',
            description: `Container image "${uses}" is not pinned to an immutable sha256 digest.`,
            remediation:
              'Pin the Docker image to an immutable @sha256:<64-hex> digest.',
            jobId: job.id,
            stepIndex: step.index,
            range: step.usesRange,
            evidence: uses,
          });
        }
        continue;
      }

      const atIdx = uses.lastIndexOf('@');
      const actionSlug = atIdx === -1 ? uses : uses.slice(0, atIdx);
      const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1);

      if (SHA40_REGEX.test(ref)) {
        continue;
      }

      const isMutableBranch = MUTABLE_BRANCH_REFS.has(ref.toLowerCase());
      const isThirdParty = !actionSlug.toLowerCase().startsWith('actions/');
      const severity: Severity =
        isMutableBranch || isThirdParty || jobHasPrivilegedContext
          ? 'high'
          : 'medium';

      const verified = VERIFIED_ACTION_SHAS[uses];
      const patchEdits: PatchEdit[] = [];
      if (verified) {
        const lineEnd = getLineEndOffset(
          workflow.rawYaml,
          step.usesRange.end.offset,
        );
        const start = step.usesRange.start.offset;
        patchEdits.push({
          id: `patch-by003-${job.id}-${step.index}`,
          description: `Pin ${uses} to immutable commit SHA ${verified.sha}.`,
          startOffset: start,
          endOffset: lineEnd,
          replacementText: `${actionSlug}@${verified.sha} # ${verified.tagComment}`,
          range: step.usesRange,
        });
      }

      findings.push({
        id: `BY-003:${job.id}:${step.index}`,
        ruleId: 'BY-003',
        title: `Unpinned action reference: ${uses}`,
        severity,
        cvssLikeScore: severity === 'high' ? 7.8 : 5.9,
        cwe: 'CWE-829',
        description: `Action "${uses}" uses a mutable ${isMutableBranch ? 'branch ref' : 'version tag'} ("${ref || 'none'}") instead of an immutable 40-character commit SHA. Supply-chain compromise of the tag would execute attacker code.`,
        remediation: verified
          ? `Pin "${actionSlug}" to full commit SHA ${verified.sha} (# ${verified.tagComment}).`
          : `Resolve and pin "${actionSlug}" to a verified 40-character commit SHA (e.g., git ls-remote https://github.com/${actionSlug.split('/').slice(0, 2).join('/')} refs/tags/${ref || 'v1'}).`,
        jobId: job.id,
        stepIndex: step.index,
        range: step.usesRange,
        evidence: uses,
        patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
      });
    }
  }

  return findings;
}

function buildPermissionsReplacement(
  perms: WorkflowPermissions,
  rawYaml: string,
  eol: string,
  id: string,
): PatchEdit[] {
  if (!perms.range) return [];
  const start = perms.range.start.offset;
  let end = perms.range.end.offset;
  while (
    end > start &&
    (rawYaml[end - 1] === '\n' || rawYaml[end - 1] === '\r')
  ) {
    end--;
  }
  const indent = getLineIndent(rawYaml, start);
  return [
    {
      id,
      description: 'Restrict GITHUB_TOKEN permissions to minimal contents: read.',
      startOffset: start,
      endOffset: end,
      replacementText: `permissions:${eol}${indent}  contents: read`,
      range: perms.range,
    },
  ];
}

function checkBy004(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const eol = detectEol(workflow.rawYaml);
  const wfPerms = workflow.permissions;
  const hasHighRiskTrigger = workflow.triggers.some(
    (t) => t.event === 'issue_comment' || t.event === 'pull_request_target',
  );

  if (wfPerms.mode === 'write-all') {
    findings.push({
      id: 'BY-004:workflow:write-all',
      ruleId: 'BY-004',
      title: 'Workflow grants permissions: write-all to GITHUB_TOKEN',
      severity: 'critical',
      cvssLikeScore: 8.8,
      cwe: 'CWE-250',
      description:
        'Top-level "permissions: write-all" grants read/write access across all repository scopes, maximizing blast radius on compromise.',
      remediation:
        'Replace "permissions: write-all" with explicit least-privilege scopes (e.g., "permissions: { contents: read }").',
      range: wfPerms.range ?? {
        start: { line: 1, col: 1, offset: 0 },
        end: { line: 1, col: 1, offset: 0 },
      },
      evidence: 'permissions: write-all',
      patchEdits: buildPermissionsReplacement(
        wfPerms,
        workflow.rawYaml,
        eol,
        'patch-by004-wf-write-all',
      ),
    });
  } else if (wfPerms.mode === 'read-all') {
    findings.push({
      id: 'BY-004:workflow:read-all',
      ruleId: 'BY-004',
      title: 'Workflow grants overly broad permissions: read-all',
      severity: 'medium',
      cvssLikeScore: 5.3,
      cwe: 'CWE-250',
      description:
        'Top-level "permissions: read-all" grants read access to every scope instead of explicitly declaring needed scopes.',
      remediation:
        'Replace "permissions: read-all" with explicit scopes such as "contents: read".',
      range: wfPerms.range ?? {
        start: { line: 1, col: 1, offset: 0 },
        end: { line: 1, col: 1, offset: 0 },
      },
      evidence: 'permissions: read-all',
      patchEdits: buildPermissionsReplacement(
        wfPerms,
        workflow.rawYaml,
        eol,
        'patch-by004-wf-read-all',
      ),
    });
  } else if (wfPerms.mode === 'map') {
    const writeScopes = Object.entries(wfPerms.scopes)
      .filter(([scope, level]) => level === 'write' && WRITE_SCOPES_FLAGGED.has(scope))
      .map(([scope]) => scope);

    if (writeScopes.length > 0) {
      const severity: Severity =
        hasHighRiskTrigger || writeScopes.includes('contents')
          ? 'high'
          : 'medium';
      findings.push({
        id: 'BY-004:workflow:write-scopes',
        ruleId: 'BY-004',
        title: `Excessive workflow GITHUB_TOKEN write scopes: ${writeScopes.join(', ')}`,
        severity,
        cvssLikeScore: severity === 'high' ? 7.9 : 6.2,
        cwe: 'CWE-250',
        description: `Workflow grants write permissions (${writeScopes.map((s) => `${s}: write`).join(', ')}) globally across all jobs.`,
        remediation:
          'Set top-level "permissions: { contents: read }" and scope any required write access only to the narrowest job.',
        range: wfPerms.range ?? {
          start: { line: 1, col: 1, offset: 0 },
          end: { line: 1, col: 1, offset: 0 },
        },
        evidence: writeScopes.map((s) => `${s}: write`).join(', '),
        patchEdits: buildPermissionsReplacement(
          wfPerms,
          workflow.rawYaml,
          eol,
          'patch-by004-wf-scopes',
        ),
      });
    }
  } else if (wfPerms.mode === 'unset') {
    const anyJobUnset = workflow.jobs.some(
      (j) => j.permissions.mode === 'unset',
    );
    if (workflow.jobs.length > 0 && anyJobUnset) {
      const anchor = workflow.jobsRange ?? workflow.onRange;
      const patchEdits: PatchEdit[] = [];
      if (workflow.jobsRange) {
        const lineStart = getLineStartOffset(
          workflow.rawYaml,
          workflow.jobsRange.start.offset,
        );
        patchEdits.push({
          id: 'patch-by004-wf-insert',
          description:
            'Add top-level least-privilege permissions: contents: read.',
          startOffset: lineStart,
          endOffset: lineStart,
          replacementText: `permissions:${eol}  contents: read${eol}${eol}`,
          range: {
            start: workflow.jobsRange.start,
            end: workflow.jobsRange.start,
          },
        });
      }

      findings.push({
        id: 'BY-004:workflow:unset',
        ruleId: 'BY-004',
        title: 'Missing explicit least-privilege GITHUB_TOKEN permissions',
        severity: 'high',
        cvssLikeScore: 7.5,
        cwe: 'CWE-250',
        description:
          'No top-level "permissions:" block is declared. Repositories without restricted org defaults grant broad read/write token scopes to every job.',
        remediation:
          'Declare top-level "permissions:\\n  contents: read" (or "permissions: {}") and grant only minimal scopes per job.',
        range: anchor ?? {
          start: { line: 1, col: 1, offset: 0 },
          end: { line: 1, col: 1, offset: 0 },
        },
        evidence: 'Top-level permissions block omitted',
        patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
      });
    }
  }

  // Check job-level excessive permissions overrides
  for (const job of workflow.jobs) {
    const jp = job.permissions;
    if (jp.mode === 'write-all') {
      findings.push({
        id: `BY-004:${job.id}:write-all`,
        ruleId: 'BY-004',
        title: `Job "${job.id}" grants permissions: write-all`,
        severity: 'critical',
        cvssLikeScore: 8.8,
        cwe: 'CWE-250',
        description: `Job "${job.id}" overrides token permissions with "write-all".`,
        remediation: 'Restrict job permissions to minimal read-only scopes.',
        jobId: job.id,
        range: jp.range ?? job.range,
        evidence: 'permissions: write-all',
        patchEdits: buildPermissionsReplacement(
          jp,
          workflow.rawYaml,
          eol,
          `patch-by004-job-${job.id}`,
        ),
      });
    } else if (jp.mode === 'map') {
      const jobWrites = Object.entries(jp.scopes)
        .filter(([scope, level]) => {
          if (level !== 'write' || !WRITE_SCOPES_FLAGGED.has(scope)) {
            return false;
          }
          // Allow id-token: write for OIDC when contents is read-only and trigger is not externally abusable
          if (
            scope === 'id-token' &&
            !hasHighRiskTrigger &&
            jp.scopes['contents'] !== 'write'
          ) {
            return false;
          }
          return true;
        })
        .map(([scope]) => scope);
      if (jobWrites.length > 0) {
        findings.push({
          id: `BY-004:${job.id}:write-scopes`,
          ruleId: 'BY-004',
          title: `Job "${job.id}" grants write scopes: ${jobWrites.join(', ')}`,
          severity: hasHighRiskTrigger ? 'high' : 'medium',
          cvssLikeScore: hasHighRiskTrigger ? 7.9 : 6.0,
          cwe: 'CWE-250',
          description: `Job "${job.id}" grants write permissions (${jobWrites.map((s) => `${s}: write`).join(', ')}).`,
          remediation:
            'Remove unnecessary write scopes from job permissions or isolate privileged operations.',
          jobId: job.id,
          range: jp.range ?? job.range,
          evidence: jobWrites.map((s) => `${s}: write`).join(', '),
          patchEdits: buildPermissionsReplacement(
            jp,
            workflow.rawYaml,
            eol,
            `patch-by004-job-${job.id}`,
          ),
        });
      }
    }
  }

  return findings;
}

function checkBy005(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const eol = detectEol(workflow.rawYaml);

  for (const job of workflow.jobs) {
    const privileged = hasWritePermissions(
      workflow.permissions,
      job.permissions,
    );

    for (const step of job.steps) {
      if (!isCheckoutStep(step)) continue;

      const persistParam = step.withParams['persist-credentials'];
      const isDisabled =
        persistParam !== undefined &&
        (persistParam.value === false ||
          String(persistParam.value).toLowerCase() === 'false');

      if (isDisabled) continue;

      const patchEdits: PatchEdit[] = [];
      const propIndent = getStepPropertyIndent(step, workflow.rawYaml);

      if (persistParam) {
        const pStart = persistParam.range.start.offset;
        let pEnd = persistParam.range.end.offset;
        while (
          pEnd > pStart &&
          (workflow.rawYaml[pEnd - 1] === '\n' ||
            workflow.rawYaml[pEnd - 1] === '\r')
        ) {
          pEnd--;
        }
        patchEdits.push({
          id: `patch-by005-${job.id}-${step.index}`,
          description: 'Set persist-credentials: false on actions/checkout.',
          startOffset: pStart,
          endOffset: pEnd,
          replacementText: 'persist-credentials: false',
          range: persistParam.range,
        });
      } else if (step.withRange) {
        const flowEdit = buildFlowMapInsertionEdit(
          workflow.rawYaml,
          step.withRange,
          'persist-credentials: false',
          `patch-by005-${job.id}-${step.index}`,
          'Add persist-credentials: false under checkout with:.',
        );
        if (flowEdit) {
          patchEdits.push(flowEdit);
        } else {
          const insertAt = getLastContentLineEndOffset(
            workflow.rawYaml,
            step.withRange.end.offset,
            step.withRange.start.offset,
          );
          const childIndent = `${propIndent}  `;
          patchEdits.push({
            id: `patch-by005-${job.id}-${step.index}`,
            description: 'Add persist-credentials: false under checkout with:.',
            startOffset: insertAt,
            endOffset: insertAt,
            replacementText: `${eol}${childIndent}persist-credentials: false`,
            range: {
              start: step.withRange.end,
              end: step.withRange.end,
            },
          });
        }
      } else if (step.usesRange) {
        const insertAt = getLineEndOffset(
          workflow.rawYaml,
          step.usesRange.end.offset,
        );
        patchEdits.push({
          id: `patch-by005-${job.id}-${step.index}`,
          description:
            'Add with: persist-credentials: false to actions/checkout.',
          startOffset: insertAt,
          endOffset: insertAt,
          replacementText: `${eol}${propIndent}with:${eol}${propIndent}  persist-credentials: false`,
          range: {
            start: step.usesRange.end,
            end: step.usesRange.end,
          },
        });
      }

      findings.push({
        id: `BY-005:${job.id}:${step.index}`,
        ruleId: 'BY-005',
        title: 'actions/checkout does not set persist-credentials: false',
        severity: privileged ? 'high' : 'medium',
        cvssLikeScore: privileged ? 7.1 : 5.4,
        cwe: 'CWE-522',
        description:
          'actions/checkout defaults to persist-credentials: true, storing the workflow GITHUB_TOKEN in .git/config where later build steps or third-party scripts can read it.',
        remediation:
          'Add "with:\\n  persist-credentials: false" to every actions/checkout step.',
        jobId: job.id,
        stepIndex: step.index,
        range: persistParam?.range ?? step.usesRange ?? step.range,
        evidence: step.uses ?? 'actions/checkout',
        patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
      });
    }
  }

  return findings;
}

function isAiAgentStep(step: ParsedStep): boolean {
  if (step.uses && AI_ACTION_REGEX.test(step.uses)) {
    return true;
  }
  if (step.run && AI_CLI_REGEX.test(step.run)) {
    return true;
  }
  // Heuristic: custom action step that accepts prompt/direct_prompt/instructions with model/ai context
  if (
    step.uses &&
    (step.withParams['direct_prompt'] !== undefined ||
      (step.withParams['prompt'] !== undefined &&
        /ai|llm|agent|gpt|claude|gemini|triage/i.test(
          `${step.name ?? ''} ${step.uses}`,
        )))
  ) {
    return true;
  }
  return false;
}

function collectTaintedEnvVars(
  workflow: ParsedWorkflow,
  job: ParsedJob,
  step: ParsedStep,
): Map<string, ExpressionRef> {
  const tainted = new Map<string, ExpressionRef>();

  const scanEnvRecord = (
    envMap: Record<string, { value: string; range: SourceRange }>,
  ) => {
    for (const [k, entry] of Object.entries(envMap)) {
      const exprMatches = entry.value.matchAll(/\$\{\{([\s\S]*?)\}\}/g);
      for (const m of exprMatches) {
        const cls = classifyUntrustedExpression(m[1]);
        if (cls.isUntrusted) {
          tainted.set(k, {
            raw: m[0],
            expression: m[1].trim(),
            path: cls.path,
            isUntrusted: true,
            trustReason: cls.reason,
            locationKind: 'env',
            envKey: k,
            range: entry.range,
          });
        }
      }
    }
  };

  scanEnvRecord(workflow.env);
  scanEnvRecord(job.env);
  scanEnvRecord(step.env);
  return tainted;
}

function checkBy006(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const eol = detectEol(workflow.rawYaml);

  for (const job of workflow.jobs) {
    for (const step of job.steps) {
      if (!isAiAgentStep(step)) continue;

      // Direct untrusted expressions in step with:/run:
      const directUntrusted = step.expressions.filter(
        (e) =>
          e.isUntrusted &&
          (e.locationKind === 'run' || e.locationKind === 'with'),
      );

      // Indirect untrusted inputs via env:
      const taintedEnv = collectTaintedEnvVars(workflow, job, step);
      const envReferencesUsed: Array<{ envKey: string; expr: ExpressionRef }> =
        [];

      for (const [envKey, expr] of taintedEnv.entries()) {
        const envRefPattern = new RegExp(
          `(?:\\$\\{?${envKey}\\}?|\\benv\\.${envKey}\\b|process\\.env\\.${envKey}\\b|os\\.environ\\b[^\\n]*${envKey})`,
        );
        const usedInRun = step.run ? envRefPattern.test(step.run) : false;
        const usedInWith = Object.values(step.withParams).some(
          (p) =>
            typeof p.value === 'string' &&
            new RegExp(`\\benv\\.${envKey}\\b`).test(p.value),
        );
        if (usedInRun || usedInWith) {
          envReferencesUsed.push({ envKey, expr });
        }
      }

      if (directUntrusted.length === 0 && envReferencesUsed.length === 0) {
        continue;
      }

      const toolConfigValues = [
        step.withParams['allowed_tools']?.value,
        step.withParams['allowedTools']?.value,
        step.withParams['tools']?.value,
      ]
        .filter((v) => v !== undefined)
        .map((v) => String(v))
        .join(' ');

      const hasDangerousToolBypass =
        /--dangerously-skip-permissions|--yolo|--allow-all-tools/i.test(
          step.run ?? '',
        ) ||
        /\b(?:Bash|Shell|Write|Edit)\b/i.test(toolConfigValues) ||
        /--allowedTools\s+[^\n]*\b(?:Bash|Shell|Write|Edit)\b/i.test(
          step.run ?? '',
        );
      const hasGate = hasTrustedAuthorGate(workflow, job, step);

      if (hasGate && !hasDangerousToolBypass) {
        continue;
      }

      const privileged = hasWritePermissions(
        workflow.permissions,
        job.permissions,
      );
      const severity: Severity =
        hasDangerousToolBypass || privileged ? 'critical' : 'high';

      const firstDirect = directUntrusted[0];
      const firstEnv = envReferencesUsed[0];
      const primaryRange =
        firstDirect?.range ??
        (firstEnv ? step.runRange ?? step.withRange ?? step.range : step.range);

      const sources = [
        ...directUntrusted.map((d) => d.path),
        ...envReferencesUsed.map((e) => `${e.expr.path} (via env.${e.envKey})`),
      ];

      const patchEdits: PatchEdit[] = [];

      // 1. Strip dangerous CLI bypass flags if present in run:
      if (step.runRange && DANGEROUS_AI_FLAG_REGEX.test(step.run ?? '')) {
        const rawSlice = workflow.rawYaml.slice(
          step.runRange.start.offset,
          step.runRange.end.offset,
        );
        DANGEROUS_AI_FLAG_REGEX.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = DANGEROUS_AI_FLAG_REGEX.exec(rawSlice)) !== null) {
          const absStart = step.runRange.start.offset + match.index;
          const absEnd = absStart + match[0].length;
          patchEdits.push({
            id: `patch-by006-flag-${job.id}-${step.index}-${absStart}`,
            description: `Remove dangerous AI agent permission bypass flag (${match[0].trim()}).`,
            startOffset: absStart,
            endOffset: absEnd,
            replacementText: '',
            range: step.runRange,
          });
        }
      }

      // 2. Add trusted author_association gate if missing
      const authField = getAuthorAssociationField(workflow);
      if (!hasGate && authField && !step.ifCondition) {
        const propIndent = getStepPropertyIndent(step, workflow.rawYaml);
        const anchorEnd =
          step.usesRange?.end.offset ??
          step.range.end.offset;
        const anchorStart =
          step.usesRange?.start.offset ??
          step.range.start.offset;
        const insertAt = getLastContentLineEndOffset(
          workflow.rawYaml,
          anchorEnd,
          anchorStart,
        );
        patchEdits.push({
          id: `patch-by006-gate-${job.id}-${step.index}`,
          description:
            'Restrict AI agent step execution to trusted repository maintainers (OWNER/MEMBER/COLLABORATOR).',
          startOffset: insertAt,
          endOffset: insertAt,
          replacementText: `${eol}${propIndent}if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), ${authField})`,
          range: {
            start: step.range.start,
            end: step.range.start,
          },
        });
      }

      findings.push({
        id: `BY-006:${job.id}:${step.index}`,
        ruleId: 'BY-006',
        title: 'Untrusted input reaches AI agent step (Prompt-to-Shell Hijack)',
        severity,
        cvssLikeScore: severity === 'critical' ? 9.4 : 8.0,
        cwe: 'CWE-77',
        description: `Untrusted external input (${Array.from(new Set(sources)).join(', ')}) flows into AI agent step "${step.name ?? step.uses ?? `step #${step.index + 1}`}"${hasDangerousToolBypass ? ' with unrestricted shell/tool permissions' : ''}.`,
        remediation:
          'Gate AI agent execution to trusted maintainers (author_association), disable unrestricted shell/tool flags (--dangerously-skip-permissions / Bash), and isolate untrusted text in read-only sandboxes.',
        jobId: job.id,
        stepIndex: step.index,
        range: primaryRange,
        evidence: Array.from(new Set(sources)).join(', '),
        patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
      });
    }
  }

  return findings;
}

const FLOATING_VERSION_TAG_REGEX = /^v?\d+(?:\.\d+)?$/i;
const STATIC_CLOUD_SECRET_REGEX =
  /^(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CREDENTIALS|AZURE_CLIENT_SECRET|GCP_SA_KEY|GOOGLE_CREDENTIALS|GOOGLE_APPLICATION_CREDENTIALS|CLOUDFLARE_API_KEY)$/i;
const GITHUB_ENV_PATH_WRITE_REGEX =
  /(?:>>|>|tee\s+(?:-a\s+)?)\s*["']?\$\{?(?:GITHUB_ENV|GITHUB_PATH)\}?["']?/i;
const NETWORK_OR_PUBLISH_CMD_REGEX =
  /\b(?:curl|wget|docker\s+push|npm\s+publish|twine\s+upload|gh\s+release|aws\s+s3|gsutil)\b/i;

function isSelfHostedRunner(runsOn: string | string[] | undefined): boolean {
  if (!runsOn) return false;
  const list = Array.isArray(runsOn) ? runsOn : [runsOn];
  return list.some(
    (item) =>
      /\bself-hosted\b/i.test(item) || /\$\{\{[\s\S]*?\}\}/.test(item),
  );
}

function hasIdTokenWritePermission(
  wfPerms: WorkflowPermissions,
  jobPerms: WorkflowPermissions,
): boolean {
  const effective = jobPerms.mode !== 'unset' ? jobPerms : wfPerms;
  if (effective.mode === 'write-all') return true;
  if (effective.mode === 'map') {
    return effective.scopes['id-token'] === 'write';
  }
  return false;
}

function checkBy007(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];

  for (const job of workflow.jobs) {
    // 1. Job-level reusable workflow calls (uses: org/repo/.github/workflows/ci.yml@v1)
    if (job.uses && job.usesRange) {
      const uses = job.uses.trim();
      if (!uses.startsWith('./') && !uses.startsWith('../')) {
        const atIdx = uses.lastIndexOf('@');
        const slug = atIdx === -1 ? uses : uses.slice(0, atIdx);
        const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1);
        if (!SHA40_REGEX.test(ref)) {
          findings.push({
            id: `BY-007:${job.id}:reusable`,
            ruleId: 'BY-007',
            title: `Unpinned reusable workflow reference: ${uses}`,
            severity: 'high',
            cvssLikeScore: 8.2,
            cwe: 'CWE-829',
            description: `Job "${job.id}" calls reusable workflow "${uses}" using a mutable ref ("${ref || 'none'}") instead of an immutable 40-character commit SHA.`,
            remediation: `Pin "${slug}" to a verified 40-character commit SHA.`,
            jobId: job.id,
            range: job.usesRange,
            evidence: uses,
          });
        }
      }
    }

    // 2. Step-level third-party actions using mutable branch refs or floating major/minor tags
    for (const step of job.steps) {
      if (!step.uses || !step.usesRange) continue;
      const uses = step.uses.trim();
      if (
        uses.startsWith('./') ||
        uses.startsWith('../') ||
        uses.startsWith('docker://')
      ) {
        continue;
      }
      const atIdx = uses.lastIndexOf('@');
      const slug = atIdx === -1 ? uses : uses.slice(0, atIdx);
      const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1);
      if (SHA40_REGEX.test(ref)) continue;

      const lowerSlug = slug.toLowerCase();
      if (lowerSlug.startsWith('actions/') || lowerSlug.startsWith('github/')) {
        continue;
      }

      const isMutableBranch = MUTABLE_BRANCH_REFS.has(ref.toLowerCase());
      const isFloatingTag = FLOATING_VERSION_TAG_REGEX.test(ref);
      if (!isMutableBranch && !isFloatingTag && ref !== '') {
        continue;
      }

      findings.push({
        id: `BY-007:${job.id}:${step.index}`,
        ruleId: 'BY-007',
        title: `Unpinned third-party action (${ref || 'no ref'}): ${uses}`,
        severity: isMutableBranch ? 'critical' : 'high',
        cvssLikeScore: isMutableBranch ? 9.0 : 8.2,
        cwe: 'CWE-829',
        description: `Third-party action "${uses}" is pinned to a mutable ${isMutableBranch ? 'branch' : 'floating tag'} ("${ref || 'none'}"), exposing the workflow to upstream tag/branch hijacking.`,
        remediation: `Resolve "${slug}" to an immutable 40-character commit SHA.`,
        jobId: job.id,
        stepIndex: step.index,
        range: step.usesRange,
        evidence: uses,
      });
    }
  }

  return findings;
}

function checkBy008(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const prtTrigger = workflow.triggers.find(
    (t) => t.event === 'pull_request_target',
  );
  if (!prtTrigger) return findings;

  const rawStart = prtTrigger.range.start.offset;
  const trigStart =
    workflow.rawYaml[rawStart] === '"' || workflow.rawYaml[rawStart] === "'"
      ? rawStart + 1
      : rawStart;
  const keyLen = 'pull_request_target'.length;
  const canPatchTrigger =
    workflow.rawYaml.slice(trigStart, trigStart + keyLen) ===
    'pull_request_target';

  for (const job of workflow.jobs) {
    for (const step of job.steps) {
      let matched = false;
      let evidence = '';
      let range = step.range;

      if (isCheckoutStep(step)) {
        const repoParam = step.withParams['repository'];
        if (
          repoParam &&
          /pull_request\.head\.repo/i.test(String(repoParam.value))
        ) {
          matched = true;
          evidence = `repository: ${String(repoParam.value)}`;
          range = repoParam.range;
        }
      }

      if (!matched && step.run) {
        const cliMatch = step.run.match(
          /(?:\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull\/[^\n]*\/head\b|\bgit\s+checkout\b[^\n]*(?:FETCH_HEAD|pull_request\.head))/i,
        );
        if (cliMatch) {
          matched = true;
          evidence = cliMatch[0].trim();
          range = step.runRange ?? step.range;
        }
      }

      if (!matched) continue;

      const patchEdits: PatchEdit[] = [];
      if (canPatchTrigger) {
        patchEdits.push({
          id: `patch-by008-${job.id}-${step.index}`,
          description:
            'Downgrade pull_request_target trigger to pull_request to prevent pwn-request execution.',
          startOffset: trigStart,
          endOffset: trigStart + keyLen,
          replacementText: 'pull_request',
          range: {
            start: prtTrigger.range.start,
            end: {
              line: prtTrigger.range.start.line,
              col: prtTrigger.range.start.col + keyLen,
              offset: trigStart + keyLen,
            },
          },
        });
      }

      findings.push({
        id: `BY-008:${job.id}:${step.index}`,
        ruleId: 'BY-008',
        title: 'Pwn-Request: pull_request_target checks out PR head code',
        severity: 'critical',
        cvssLikeScore: 9.8,
        cwe: 'CWE-829',
        description: `Workflow runs under privileged pull_request_target and fetches/checks out untrusted PR head code (${evidence}) in job "${job.id}".`,
        remediation:
          'Switch trigger to pull_request or never check out / execute untrusted PR head code inside pull_request_target.',
        jobId: job.id,
        stepIndex: step.index,
        range,
        evidence: `on: pull_request_target -> ${evidence}`,
        patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
      });
    }
  }

  return findings;
}

function checkBy009(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const eol = detectEol(workflow.rawYaml);
  const isPrivilegedTrigger =
    Boolean(workflow.isReusableWorkflow) ||
    workflow.triggers.some(
      (t) => t.event === 'workflow_run' || t.event === 'pull_request_target',
    );
  const hasReusableCallJob = workflow.jobs.some((j) => Boolean(j.uses));

  if (
    workflow.permissions.mode === 'unset' &&
    (isPrivilegedTrigger || hasReusableCallJob)
  ) {
    const anchor = workflow.jobsRange ?? workflow.onRange;
    const patchEdits: PatchEdit[] = [];
    if (workflow.jobsRange) {
      const lineStart = getLineStartOffset(
        workflow.rawYaml,
        workflow.jobsRange.start.offset,
      );
      patchEdits.push({
        id: 'patch-by009-wf-insert',
        description:
          'Add explicit least-privilege permissions: contents: read.',
        startOffset: lineStart,
        endOffset: lineStart,
        replacementText: `permissions:${eol}  contents: read${eol}${eol}`,
        range: {
          start: workflow.jobsRange.start,
          end: workflow.jobsRange.start,
        },
      });
    }

    findings.push({
      id: 'BY-009:workflow:missing-permissions',
      ruleId: 'BY-009',
      title: 'Privileged/reusable workflow omits explicit permissions: block',
      severity: 'high',
      cvssLikeScore: 7.6,
      cwe: 'CWE-250',
      description:
        'Reusable, workflow_run, or pull_request_target workflow lacks an explicit top-level permissions: block.',
      remediation:
        'Add top-level "permissions:\\n  contents: read" and grant narrow scopes per job.',
      range: anchor ?? {
        start: { line: 1, col: 1, offset: 0 },
        end: { line: 1, col: 1, offset: 0 },
      },
      evidence: 'permissions: omitted on privileged/reusable workflow',
      patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
    });
  }

  for (const job of workflow.jobs) {
    const jp = job.permissions;
    if (jp.mode === 'map') {
      const writes = Object.entries(jp.scopes)
        .filter(([, level]) => level === 'write')
        .map(([scope]) => scope);
      if (writes.length >= 2 && writes.includes('contents')) {
        findings.push({
          id: `BY-009:${job.id}:multi-write`,
          ruleId: 'BY-009',
          title: `Job "${job.id}" combines multiple write scopes (${writes.join(', ')})`,
          severity: 'high',
          cvssLikeScore: 7.6,
          cwe: 'CWE-250',
          description: `Job "${job.id}" grants multiple write scopes simultaneously (${writes.map((s) => `${s}: write`).join(', ')}).`,
          remediation:
            'Split privileged operations into separate jobs with single-purpose write permissions.',
          jobId: job.id,
          range: jp.range ?? job.range,
          evidence: writes.map((s) => `${s}: write`).join(', '),
        });
      }
    }
  }

  return findings;
}

function checkBy010(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const toJsonSecretsRegex = /\btoJSON\s*\(\s*secrets\s*\)/i;

  for (const job of workflow.jobs) {
    if (job.secretsMode === 'inherit') {
      findings.push({
        id: `BY-010:${job.id}:secrets-inherit`,
        ruleId: 'BY-010',
        title: `Reusable workflow job "${job.id}" uses secrets: inherit`,
        severity: 'critical',
        cvssLikeScore: 9.0,
        cwe: 'CWE-200',
        description: `Job "${job.id}" passes every repository and environment secret to "${job.uses ?? 'reusable workflow'}" via "secrets: inherit".`,
        remediation:
          'Replace "secrets: inherit" with explicit individual secret mappings under "secrets:".',
        jobId: job.id,
        range: job.secretsRange ?? job.range,
        evidence: 'secrets: inherit',
      });
    }

    for (const [envKey, entry] of Object.entries(job.env)) {
      if (toJsonSecretsRegex.test(entry.value)) {
        findings.push({
          id: `BY-010:${job.id}:job-env:${envKey}`,
          ruleId: 'BY-010',
          title: 'toJson(secrets) exposes entire secrets context',
          severity: 'critical',
          cvssLikeScore: 9.2,
          cwe: 'CWE-200',
          description: `Job "${job.id}" serializes all secrets via toJson(secrets) in env.${envKey}.`,
          remediation:
            'Reference only the specific secrets.${NAME} needed instead of toJson(secrets).',
          jobId: job.id,
          range: entry.range,
          evidence: entry.value,
        });
      }
    }

    for (const step of job.steps) {
      const hitExpr = step.expressions.find((e) =>
        toJsonSecretsRegex.test(e.expression),
      );
      if (hitExpr) {
        findings.push({
          id: `BY-010:${job.id}:${step.index}`,
          ruleId: 'BY-010',
          title: 'toJson(secrets) exposes entire secrets context',
          severity: 'critical',
          cvssLikeScore: 9.2,
          cwe: 'CWE-200',
          description: `Step serializes all repository secrets via "${hitExpr.raw}", maximizing secret exfiltration blast radius.`,
          remediation:
            'Pass only the exact required secret (e.g. ${{ secrets.API_KEY }}) via env:.',
          jobId: job.id,
          stepIndex: step.index,
          range: hitExpr.range,
          evidence: hitExpr.raw,
        });
      }
    }
  }

  return findings;
}

function checkBy011(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const eol = detectEol(workflow.rawYaml);
  const directSecretExpr = /^secrets\.([A-Za-z_][A-Za-z0-9_]*)$/i;

  for (const job of workflow.jobs) {
    for (const step of job.steps) {
      const secretRunExprs = step.expressions.filter(
        (e) =>
          e.locationKind === 'run' &&
          /\bsecrets\.[A-Za-z_][A-Za-z0-9_]*\b/i.test(e.expression) &&
          !/\btoJSON\s*\(\s*secrets\s*\)/i.test(e.expression),
      );
      if (secretRunExprs.length === 0) continue;

      const usedEnvNames = new Set<string>([
        ...Object.keys(workflow.env),
        ...Object.keys(job.env),
        ...Object.keys(step.env),
      ]);
      const envAssignments: Array<{ envKey: string; rawExpr: string }> = [];
      const exprToEnvKey = new Map<string, string>();
      const stepPatchEdits: PatchEdit[] = [];

      for (const expr of secretRunExprs) {
        const simpleMatch = expr.expression.match(directSecretExpr);
        if (!simpleMatch) continue;
        const secretName = simpleMatch[1];

        let envKey = exprToEnvKey.get(expr.raw);
        if (!envKey) {
          // Reuse existing step.env key if already bound to the same secret
          const existingKey = Object.entries(step.env).find(
            ([, v]) => v.value.trim() === expr.raw,
          )?.[0];
          if (existingKey) {
            envKey = existingKey;
          } else {
            let candidate = secretName.toUpperCase();
            let counter = 2;
            while (usedEnvNames.has(candidate)) {
              candidate = `${secretName.toUpperCase()}_${counter}`;
              counter++;
            }
            usedEnvNames.add(candidate);
            envKey = candidate;
            envAssignments.push({ envKey, rawExpr: expr.raw });
          }
          exprToEnvKey.set(expr.raw, envKey);
        }

        const start = expr.range.start.offset;
        const end = expr.range.end.offset;
        if (workflow.rawYaml.slice(start, end) === expr.raw) {
          const alreadyDoubleQuoted =
            start > 0 &&
            end < workflow.rawYaml.length &&
            workflow.rawYaml[start - 1] === '"' &&
            workflow.rawYaml[end] === '"';
          stepPatchEdits.push({
            id: `patch-by011-expr-${job.id}-${step.index}-${start}`,
            description: `Replace inline ${expr.raw} in run: with "$${envKey}".`,
            startOffset: start,
            endOffset: end,
            replacementText: alreadyDoubleQuoted ? `$${envKey}` : `"$${envKey}"`,
            range: expr.range,
          });
        }
      }

      if (envAssignments.length > 0) {
        const propIndent = getStepPropertyIndent(step, workflow.rawYaml);
        const childIndent = `${propIndent}  `;
        const by002CreatesEnv =
          !step.envRange &&
          step.expressions.some((e) => e.locationKind === 'run' && e.isUntrusted);

        if (step.envRange) {
          const flowEdit = buildFlowMapInsertionEdit(
            workflow.rawYaml,
            step.envRange,
            envAssignments
              .map((a) => `${a.envKey}: '${a.rawExpr.replace(/'/g, "''")}'`)
              .join(', '),
            `patch-by011-env-${job.id}-${step.index}`,
            'Bind secret values in step env:.',
          );
          if (flowEdit) {
            stepPatchEdits.push(flowEdit);
          } else {
            const envInsertOffset = getLastContentLineEndOffset(
              workflow.rawYaml,
              step.envRange.end.offset,
              step.envRange.start.offset,
            );
            const lines = envAssignments
              .map((a) => `${eol}${childIndent}${a.envKey}: ${a.rawExpr}`)
              .join('');
            stepPatchEdits.push({
              id: `patch-by011-env-${job.id}-${step.index}`,
              description: 'Bind secret values in step env:.',
              startOffset: envInsertOffset,
              endOffset: envInsertOffset,
              replacementText: lines,
              range: {
                start: step.envRange.end,
                end: step.envRange.end,
              },
            });
          }
        } else {
          const insertOffset = getLastContentLineEndOffset(
            workflow.rawYaml,
            step.range.end.offset,
            step.range.start.offset,
          );
          const envLines = [
            ...(by002CreatesEnv ? [] : [`${eol}${propIndent}env:`]),
            ...envAssignments.map(
              (a) => `${eol}${childIndent}${a.envKey}: ${a.rawExpr}`,
            ),
          ].join('');
          stepPatchEdits.push({
            id: `patch-by011-env-${job.id}-${step.index}`,
            description: 'Add step env: block for secret references.',
            startOffset: insertOffset,
            endOffset: insertOffset,
            replacementText: envLines,
            range: {
              start: step.range.end,
              end: step.range.end,
            },
          });
        }
      }

      secretRunExprs.forEach((expr, idx) => {
        findings.push({
          id: `BY-011:${job.id}:${step.index}:${idx}`,
          ruleId: 'BY-011',
          title: 'Direct ${{ secrets.* }} interpolation inside run:',
          severity: 'high',
          cvssLikeScore: 7.4,
          cwe: 'CWE-214',
          description: `Secret expression "${expr.raw}" is interpolated directly in a shell run: block instead of being passed via env:.`,
          remediation:
            'Bind the secret in step env: and reference it double-quoted ("$SECRET_NAME") in run:.',
          jobId: job.id,
          stepIndex: step.index,
          range: expr.range,
          evidence: expr.raw,
          patchEdits:
            idx === 0 && stepPatchEdits.length > 0 ? stepPatchEdits : undefined,
        });
      });
    }
  }

  return findings;
}

function checkBy012(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const wrTrigger = workflow.triggers.find((t) => t.event === 'workflow_run');
  if (!wrTrigger) return findings;

  for (const job of workflow.jobs) {
    const combinedIf = job.ifCondition ?? '';
    const hasOriginGuard =
      /workflow_run\.conclusion/i.test(combinedIf) &&
      (/workflow_run\.event/i.test(combinedIf) ||
        /head_repository\.fork/i.test(combinedIf));

    if (hasOriginGuard) continue;

    for (const step of job.steps) {
      const stepIf = `${combinedIf} ${step.ifCondition ?? ''}`;
      const stepHasGuard =
        /workflow_run\.conclusion/i.test(stepIf) &&
        (/workflow_run\.event/i.test(stepIf) ||
          /head_repository\.fork/i.test(stepIf));
      if (stepHasGuard) continue;

      const isArtifactDownload =
        (step.uses &&
          /^(?:actions\/download-artifact|dawidd6\/action-download-artifact)\b/i.test(
            step.uses,
          )) ||
        (step.run && /\bgh\s+run\s+download\b/i.test(step.run));

      const checksOutWorkflowRunHead =
        isCheckoutStep(step) &&
        step.withParams['ref'] !== undefined &&
        /workflow_run\.(?:head_sha|head_branch)/i.test(
          String(step.withParams['ref'].value),
        );

      if (!isArtifactDownload && !checksOutWorkflowRunHead) continue;

      findings.push({
        id: `BY-012:${job.id}:${step.index}`,
        ruleId: 'BY-012',
        title: 'Unsafe workflow_run artifact/head consumption without origin check',
        severity: 'critical',
        cvssLikeScore: 8.9,
        cwe: 'CWE-494',
        description: `Job "${job.id}" runs under privileged workflow_run and ${checksOutWorkflowRunHead ? 'checks out workflow_run head' : 'downloads untrusted artifacts'} without verifying workflow_run.event / fork origin and conclusion == 'success'.`,
        remediation:
          "Guard the job with if: ${{ github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event != 'pull_request' }} and treat downloaded artifacts as untrusted data.",
        jobId: job.id,
        stepIndex: step.index,
        range: step.usesRange ?? step.runRange ?? step.range,
        evidence: step.uses ?? 'gh run download',
      });
    }
  }

  return findings;
}

function checkBy013(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const externalTriggers = workflow.triggers.filter((t) =>
    EXTERNALLY_TRIGGERED_EVENTS.has(t.event),
  );
  if (externalTriggers.length === 0) return findings;

  const hasHighRiskTrigger = externalTriggers.some(
    (t) => t.event === 'pull_request_target' || t.event === 'issue_comment',
  );

  for (const job of workflow.jobs) {
    if (!isSelfHostedRunner(job.runsOn)) continue;
    const hasMaintainerGate =
      job.ifCondition !== undefined &&
      /author_association/i.test(job.ifCondition) &&
      /OWNER|MEMBER|COLLABORATOR/i.test(job.ifCondition);
    if (hasMaintainerGate) continue;

    findings.push({
      id: `BY-013:${job.id}`,
      ruleId: 'BY-013',
      title: `Self-hosted runner exposed to external trigger (${externalTriggers.map((t) => t.event).join(', ')})`,
      severity: hasHighRiskTrigger ? 'critical' : 'high',
      cvssLikeScore: hasHighRiskTrigger ? 9.4 : 8.6,
      cwe: 'CWE-284',
      description: `Job "${job.id}" targets self-hosted runner "${Array.isArray(job.runsOn) ? job.runsOn.join(', ') : String(job.runsOn)}" on externally triggerable event(s).`,
      remediation:
        'Use ephemeral GitHub-hosted runners (ubuntu-latest) for external PR/issue/comment triggers.',
      jobId: job.id,
      range: job.range,
      evidence: `runs-on: ${Array.isArray(job.runsOn) ? job.runsOn.join(', ') : String(job.runsOn)}`,
    });
  }

  return findings;
}

function checkBy014(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];

  for (const job of workflow.jobs) {
    for (const step of job.steps) {
      if (!step.run || !GITHUB_ENV_PATH_WRITE_REGEX.test(step.run)) continue;

      const taintedEnv = collectTaintedEnvVars(workflow, job, step);
      const untrustedDirect = step.expressions.filter(
        (e) => e.locationKind === 'run' && e.isUntrusted,
      );
      const usedTaintedVars: Array<{ envKey: string; expr: ExpressionRef }> = [];
      for (const [envKey, expr] of taintedEnv.entries()) {
        if (new RegExp(`\\$\\{?${envKey}\\}?\\b`).test(step.run)) {
          usedTaintedVars.push({ envKey, expr });
        }
      }

      if (untrustedDirect.length === 0 && usedTaintedVars.length === 0) {
        continue;
      }

      const sources = [
        ...untrustedDirect.map((e) => e.path),
        ...usedTaintedVars.map((v) => `${v.expr.path} (via $${v.envKey})`),
      ];

      findings.push({
        id: `BY-014:${job.id}:${step.index}`,
        ruleId: 'BY-014',
        title: 'Untrusted input written to $GITHUB_ENV / $GITHUB_PATH',
        severity: 'critical',
        cvssLikeScore: 9.3,
        cwe: 'CWE-74',
        description: `Step writes untrusted external input (${Array.from(new Set(sources)).join(', ')}) into $GITHUB_ENV or $GITHUB_PATH, enabling arbitrary environment/PATH hijacking across subsequent steps.`,
        remediation:
          'Never write untrusted PR/issue/comment values to $GITHUB_ENV or $GITHUB_PATH; validate against a strict allowlist first.',
        jobId: job.id,
        stepIndex: step.index,
        range: untrustedDirect[0]?.range ?? step.runRange ?? step.range,
        evidence: Array.from(new Set(sources)).join(', '),
      });
    }
  }

  return findings;
}

function checkBy015(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];
  const eol = detectEol(workflow.rawYaml);

  for (const job of workflow.jobs) {
    if (job.uses || job.steps.length === 0) continue;
    if (isSelfHostedRunner(job.runsOn)) continue;

    const hasHardenRunner = job.steps.some(
      (s) =>
        s.uses &&
        s.uses.toLowerCase().startsWith('step-security/harden-runner'),
    );
    if (hasHardenRunner) continue;

    const hasOutboundExposure = job.steps.some((s) => {
      if (s.uses) {
        const uses = s.uses.trim();
        if (uses.startsWith('docker://')) return true;
        const atIdx = uses.lastIndexOf('@');
        const slug = (atIdx === -1 ? uses : uses.slice(0, atIdx)).toLowerCase();
        const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1).toLowerCase();
        if (
          !slug.startsWith('actions/') &&
          !slug.startsWith('github/') &&
          !slug.startsWith('./') &&
          !slug.startsWith('../') &&
          MUTABLE_BRANCH_REFS.has(ref)
        ) {
          return true;
        }
      }
      if (s.run && NETWORK_OR_PUBLISH_CMD_REGEX.test(s.run)) {
        return true;
      }
      return false;
    });

    if (!hasOutboundExposure) continue;

    const patchEdits: PatchEdit[] = [];
    const jobSlice = workflow.rawYaml.slice(
      job.range.start.offset,
      job.range.end.offset,
    );
    const stepsMatch = jobSlice.match(/^([ \t]*)steps:[ \t]*(?:\r?\n|$)/m);
    if (stepsMatch && stepsMatch.index !== undefined) {
      const stepsLineEndRel = stepsMatch.index + stepsMatch[0].length;
      const absInsert = job.range.start.offset + stepsLineEndRel;
      const firstStep = job.steps[0];
      const stepLineStart = getLineStartOffset(
        workflow.rawYaml,
        firstStep.range.start.offset,
      );
      const stepPrefixMatch = workflow.rawYaml
        .slice(stepLineStart, firstStep.range.start.offset + 2)
        .match(/^([ \t]*)/);
      const stepIndent = stepPrefixMatch
        ? stepPrefixMatch[1]
        : `${stepsMatch[1]}  `;
      const propIndent = `${stepIndent}  `;
      const insertion = [
        `${stepIndent}- name: Harden Runner`,
        `${propIndent}uses: step-security/harden-runner@ec9f2d5744a09debf3a187a3f4f6740d80912357 # v2.10.2`,
        `${propIndent}with:`,
        `${propIndent}  egress-policy: audit`,
      ].join(eol);
      patchEdits.push({
        id: `patch-by015-${job.id}`,
        description:
          'Add step-security/harden-runner at start of job steps for egress monitoring.',
        startOffset: absInsert,
        endOffset: absInsert,
        replacementText: `${insertion}${eol}`,
        range: {
          start: firstStep.range.start,
          end: firstStep.range.start,
        },
      });
    }

    findings.push({
      id: `BY-015:${job.id}`,
      ruleId: 'BY-015',
      title: `Advisory: add step-security/harden-runner to job "${job.id}"`,
      severity: 'low',
      cvssLikeScore: 3.5,
      cwe: 'CWE-693',
      description: `Job "${job.id}" executes third-party actions or outbound network/publish commands without step-security/harden-runner runtime egress monitoring.`,
      remediation:
        'Add step-security/harden-runner (egress-policy: audit or block) as the first step in the job.',
      jobId: job.id,
      range: job.range,
      evidence: 'step-security/harden-runner not configured',
      patchEdits: patchEdits.length > 0 ? patchEdits : undefined,
    });
  }

  return findings;
}

function checkBy016(workflow: ParsedWorkflow): Finding[] {
  const findings: Finding[] = [];

  for (const job of workflow.jobs) {
    if (hasIdTokenWritePermission(workflow.permissions, job.permissions)) {
      continue;
    }

    const staticCloudSecrets = job.secretsReferenced.filter((name) =>
      STATIC_CLOUD_SECRET_REGEX.test(name),
    );
    if (staticCloudSecrets.length === 0) continue;

    // Locate the first step or job range referencing one of these secrets
    let targetStep: ParsedStep | undefined;
    for (const step of job.steps) {
      if (
        step.secretsReferenced.some((s) => STATIC_CLOUD_SECRET_REGEX.test(s))
      ) {
        targetStep = step;
        break;
      }
    }

    findings.push({
      id: `BY-016:${job.id}`,
      ruleId: 'BY-016',
      title: `Static cloud credentials used instead of OIDC (${staticCloudSecrets.join(', ')})`,
      severity: 'medium',
      cvssLikeScore: 6.8,
      cwe: 'CWE-798',
      description: `Job "${job.id}" authenticates using long-lived static cloud secret(s) (${staticCloudSecrets.join(', ')}) without OIDC federation (permissions: id-token: write).`,
      remediation:
        'Migrate to short-lived OIDC federation (permissions: id-token: write) with aws-actions/configure-aws-credentials, google-github-actions/auth, or azure/login.',
      jobId: job.id,
      stepIndex: targetStep?.index,
      range: targetStep?.range ?? job.range,
      evidence: staticCloudSecrets.join(', '),
    });
  }

  return findings;
}

export function evaluateRules(workflow: ParsedWorkflow): Finding[] {
  return [
    ...checkBy001(workflow),
    ...checkBy002(workflow),
    ...checkBy003(workflow),
    ...checkBy004(workflow),
    ...checkBy005(workflow),
    ...checkBy006(workflow),
    ...checkBy007(workflow),
    ...checkBy008(workflow),
    ...checkBy009(workflow),
    ...checkBy010(workflow),
    ...checkBy011(workflow),
    ...checkBy012(workflow),
    ...checkBy013(workflow),
    ...checkBy014(workflow),
    ...checkBy015(workflow),
    ...checkBy016(workflow),
  ];
}
