import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
  type PatchTier,
} from './cstPatcher';

export type EffectiveShell =
  | 'bash'
  | 'sh'
  | 'pwsh'
  | 'powershell'
  | 'cmd'
  | 'unknown';

const KNOWN_SHELLS = new Set<Exclude<EffectiveShell, 'unknown'>>([
  'bash',
  'sh',
  'pwsh',
  'powershell',
  'cmd',
]);

const GIT_PERSIST_RE =
  /\b(?:git\s+(?:push|tag|fetch|submodule\s+update|worktree)|semantic-release)\b/i;
const CREDENTIAL_ACTION_RE =
  /claude-code-action|auto-commit|create-pull-request/i;

const SINGLE_QUOTED_EXPR_RE = /'[^']*\$\{\{/;
const BASH_BRACE_EXPANSION_RE = /\{[^$\s{}]+,[^$\s{}]+\}/;

const ILLEGAL_REUSABLE_WITH_PATH_RE = /^jobs\.[^.\s]+\.with(?:\.|$)/i;

const FIRST_PARTY_ACTION_PREFIXES = ['actions/', 'github/'];

export function guardPersistCredentials(
  jobSteps: Array<{ uses?: string; run?: string }>,
  jobPermissions?: Record<string, string>,
): PatchTier {
  if (jobPermissions?.contents === 'write') {
    return 'REVIEW';
  }

  for (const step of jobSteps) {
    if (step.run && GIT_PERSIST_RE.test(step.run)) {
      return 'REVIEW';
    }
    if (step.uses && CREDENTIAL_ACTION_RE.test(step.uses)) {
      return 'REVIEW';
    }
  }

  return 'SAFE';
}

function normalizeShellToken(raw?: string): EffectiveShell | undefined {
  if (!raw) return undefined;
  const normalized = raw.trim().toLowerCase();
  if (!normalized) return undefined;
  if (normalized.includes('${{')) return 'unknown';
  if (KNOWN_SHELLS.has(normalized as Exclude<EffectiveShell, 'unknown'>)) {
    return normalized as Exclude<EffectiveShell, 'unknown'>;
  }
  return 'unknown';
}

export function resolveEffectiveShell(
  stepShell?: string,
  jobShell?: string,
  workflowShell?: string,
  runsOn?: string,
): EffectiveShell {
  const fromStep = normalizeShellToken(stepShell);
  if (fromStep) return fromStep;

  const fromJob = normalizeShellToken(jobShell);
  if (fromJob) return fromJob;

  const fromWorkflow = normalizeShellToken(workflowShell);
  if (fromWorkflow) return fromWorkflow;

  if (runsOn) {
    const os = runsOn.trim().toLowerCase();
    if (os.includes('${{')) return 'unknown';
    if (os.startsWith('windows-')) return 'pwsh';
    if (os.startsWith('ubuntu-') || os.startsWith('macos-')) return 'bash';
  }

  return 'unknown';
}

export function formatEnvVarForShell(
  varName: string,
  shell: ReturnType<typeof resolveEffectiveShell>,
  runCommand?: string,
): { expr: string; tier: PatchTier; reason?: string } {
  if (shell === 'bash' || shell === 'sh') {
    const expr = `"\${${varName}}"`;
    if (runCommand) {
      if (SINGLE_QUOTED_EXPR_RE.test(runCommand)) {
        return {
          expr,
          tier: 'REVIEW',
          reason:
            'run command contains single-quoted ${{ expression; verify quoting before replacing.',
        };
      }
      if (BASH_BRACE_EXPANSION_RE.test(runCommand)) {
        return {
          expr,
          tier: 'REVIEW',
          reason:
            'run command contains bash brace expansion; verify env var substitution semantics.',
        };
      }
    }
    return { expr, tier: 'SAFE' };
  }

  if (shell === 'pwsh' || shell === 'powershell') {
    return { expr: `$env:${varName}`, tier: 'SAFE' };
  }

  return {
    expr: '',
    tier: 'REVIEW',
    reason: 'Ambiguous or unsupported shell dialect',
  };
}

export function isIllegalEnvContext(yamlPath: string): boolean {
  return ILLEGAL_REUSABLE_WITH_PATH_RE.test(yamlPath.trim());
}

export function inferMinimumJobPermissions(job: {
  steps?: Array<{ uses?: string; run?: string }>;
  uses?: string;
}): { permissions: Record<string, 'read' | 'write'>; tier: PatchTier } {
  const permissions: Record<string, 'read' | 'write'> = {};
  let tier: PatchTier = job.uses ? 'REVIEW' : 'SAFE';

  for (const step of job.steps ?? []) {
    const usesRaw = step.uses?.trim();
    const usesLower = usesRaw ? usesRaw.split('@')[0].toLowerCase() : '';
    const runText = step.run ?? '';
    let recognized = false;

    if (usesLower === 'actions/checkout') {
      permissions.contents ??= 'read';
      recognized = true;
    }
    if (
      usesLower === 'github/codeql-action/upload-sarif' ||
      usesLower.includes('upload-sarif')
    ) {
      permissions['security-events'] = 'write';
      recognized = true;
    }
    if (
      usesLower === 'peter-evans/create-or-update-comment' ||
      /\bgh\s+pr\s+comment\b/i.test(runText)
    ) {
      permissions['pull-requests'] = 'write';
      if (usesLower === 'peter-evans/create-or-update-comment') {
        recognized = true;
      }
    }
    if (
      usesLower.includes('configure-aws-credentials') ||
      (usesLower.includes('/auth') && /oidc|google-github-actions/i.test(usesLower)) ||
      usesLower.includes('create-github-app-token')
    ) {
      permissions['id-token'] = 'write';
      recognized = true;
    }

    if (usesLower && !recognized) {
      const isFirstParty = FIRST_PARTY_ACTION_PREFIXES.some((prefix) =>
        usesLower.startsWith(prefix),
      );
      if (!isFirstParty) {
        tier = 'REVIEW';
      }
    }
  }

  return { permissions, tier };
}

export function preflightValidateYaml(patchedSource: string): {
  valid: boolean;
  errors: string[];
} {
  const { doc, errors: parseErrors } = parseWorkflowCst(patchedSource);
  const errors = parseErrors.map((err) => err.message);

  if (!isMap(doc.contents)) {
    return { valid: errors.length === 0, errors };
  }

  const jobsPair = doc.contents.items.find(
    (item) => isScalar(item.key) && String(item.key.value) === 'jobs',
  );
  if (!jobsPair || !isMap(jobsPair.value)) {
    return { valid: errors.length === 0, errors };
  }

  const seenJobIds = new Set<string>();
  for (const jobItem of jobsPair.value.items) {
    if (!isScalar(jobItem.key)) continue;
    const jobId = String(jobItem.key.value);
    const lowerId = jobId.toLowerCase();
    if (seenJobIds.has(lowerId)) {
      errors.push(`Duplicate case-insensitive job ID detected: "${jobId}".`);
    } else {
      seenJobIds.add(lowerId);
    }

    if (!isMap(jobItem.value)) continue;
    const stepsPair = jobItem.value.items.find(
      (item) => isScalar(item.key) && String(item.key.value) === 'steps',
    );
    if (!stepsPair || !isSeq(stepsPair.value)) continue;

    for (const stepNode of stepsPair.value.items) {
      if (!isMap(stepNode)) continue;
      const usesPair = stepNode.items.find(
        (item) => isScalar(item.key) && String(item.key.value) === 'uses',
      );
      const usesVal =
        usesPair && isScalar(usesPair.value)
          ? String(usesPair.value.value ?? '')
          : '';
      if (!usesVal.toLowerCase().startsWith('actions/checkout')) continue;

      const withPair = stepNode.items.find(
        (item) => isScalar(item.key) && String(item.key.value) === 'with',
      );
      if (!withPair || !isMap(withPair.value)) continue;

      for (const withItem of withPair.value.items) {
        if (!isScalar(withItem.key)) continue;
        const paramKey = String(withItem.key.value);
        if (paramKey === 'fetch-depht') {
          errors.push(
            `Job "${jobId}": typo in actions/checkout input "fetch-depht" (did you mean "fetch-depth"?).`,
          );
        }
        if (paramKey === 'persist-credential') {
          errors.push(
            `Job "${jobId}": typo in actions/checkout input "persist-credential" (did you mean "persist-credentials"?).`,
          );
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}
