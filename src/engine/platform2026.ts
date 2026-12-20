import { parse as parseYaml } from 'yaml';

export const MODERN_PERMISSION_SCOPES = [
  'actions',
  'attestations',
  'artifact-metadata',
  'checks',
  'code-quality',
  'contents',
  'copilot-requests',
  'deployments',
  'discussions',
  'id-token',
  'issues',
  'models',
  'packages',
  'pages',
  'pull-requests',
  'repository-projects',
  'security-events',
  'statuses',
  'vulnerability-alerts',
] as const;

const MODERN_SCOPE_SET = new Set<string>(MODERN_PERMISSION_SCOPES);
const VALID_LEVELS = new Set<string>(['read', 'write', 'none']);

export function validatePermissionScope(scope: string, level: string): boolean {
  const s = scope.trim().toLowerCase();
  const l = level.trim().toLowerCase();
  if (!MODERN_SCOPE_SET.has(s) || !VALID_LEVELS.has(l)) {
    return false;
  }
  if (s === 'models' && l === 'write') {
    return false;
  }
  return true;
}

export type ActionsLockMap = Record<string, { ref: string; sha: string }>;

export function parseActionsLock(lockSource: string): ActionsLockMap {
  const result: ActionsLockMap = {};
  if (!lockSource || !lockSource.trim()) {
    return result;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(lockSource);
  } catch {
    try {
      parsed = parseYaml(lockSource);
    } catch {
      return result;
    }
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return result;
  }

  const root = parsed as Record<string, unknown>;
  const entries =
    root.actions && typeof root.actions === 'object' && !Array.isArray(root.actions)
      ? (root.actions as Record<string, unknown>)
      : root;

  for (const [key, val] of Object.entries(entries)) {
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      const rec = val as Record<string, unknown>;
      const ref = typeof rec.ref === 'string' ? rec.ref : '';
      const sha = typeof rec.sha === 'string' ? rec.sha : '';
      if (ref || sha) {
        result[key] = { ref, sha };
      }
    }
  }

  return result;
}

export function checkActionsLockDrift(
  usesRef: string,
  lockMap: ActionsLockMap,
): {
  locked: boolean;
  drift: boolean;
  blindSpot?: 'reusable-workflow' | 'composite-action' | 'docker-image';
} {
  const trimmed = usesRef.trim();
  const lower = trimmed.toLowerCase();

  if (lower.startsWith('docker://')) {
    return { locked: false, drift: false, blindSpot: 'docker-image' };
  }
  if (
    /^\.\/\.github\/workflows\/.+\.ya?ml$/i.test(trimmed) ||
    /\.ya?ml@/i.test(trimmed) ||
    (lower.includes('/.github/workflows/') && /\.ya?ml$/i.test(trimmed))
  ) {
    return { locked: false, drift: false, blindSpot: 'reusable-workflow' };
  }
  if (
    (trimmed.startsWith('./') || trimmed.startsWith('../') || trimmed.startsWith('$/')) &&
    /(?:action\.ya?ml$|^(\.|\$)\/)/i.test(trimmed)
  ) {
    return { locked: false, drift: false, blindSpot: 'composite-action' };
  }

  const atIdx = trimmed.lastIndexOf('@');
  const actionSlug = atIdx === -1 ? trimmed : trimmed.slice(0, atIdx);
  const currentRef = atIdx === -1 ? '' : trimmed.slice(atIdx + 1);
  const entry = lockMap[trimmed] ?? lockMap[actionSlug];

  if (!entry) {
    return { locked: false, drift: false };
  }

  const matchesSha = Boolean(entry.sha && currentRef === entry.sha);
  const matchesRef = Boolean(entry.ref && currentRef === entry.ref);
  return {
    locked: true,
    drift: !matchesSha && !matchesRef,
  };
}

const HIGH_RISK_CACHE_TRIGGERS = new Set([
  'pull_request_target',
  'issue_comment',
  'workflow_run',
]);

export function evaluateCacheMode(
  workflowCacheMode?: string,
  jobCacheMode?: string,
  triggers: string[] = [],
): {
  effective: 'read' | 'write' | 'write-only' | 'none';
  risk: 'none' | 'low' | 'critical';
  note?: string;
} {
  const raw = (jobCacheMode ?? workflowCacheMode ?? 'write').trim().toLowerCase();
  const effective: 'read' | 'write' | 'write-only' | 'none' =
    raw === 'none' || raw === 'read' || raw === 'write-only' ? raw : 'write';

  if (effective === 'none') {
    return {
      effective,
      risk: 'none',
      note: 'Cache access disabled.',
    };
  }

  const hasRiskyTrigger = triggers.some((t) =>
    HIGH_RISK_CACHE_TRIGGERS.has(t.trim().toLowerCase()),
  );
  if (
    hasRiskyTrigger &&
    (effective === 'write' || effective === 'write-only')
  ) {
    return {
      effective,
      risk: 'critical',
      note: `cache-mode: ${effective} combined with privileged external trigger enables cache poisoning.`,
    };
  }

  if (effective === 'read') {
    return { effective, risk: 'low' };
  }

  return { effective, risk: 'low' };
}

export function isSelfRepoDollarSyntax(usesRef: string): boolean {
  return usesRef.trim().startsWith('$/');
}

const PARALLEL_KEYWORDS = [
  'background',
  'wait',
  'wait-all',
  'parallel',
  'cancel',
] as const;

export function detectParallelSteps(
  steps: Array<Record<string, unknown>>,
  filePath?: string,
): {
  hasParallel: boolean;
  parallelKeywordsFound: string[];
  copilotSetupConflict: boolean;
} {
  const found = new Set<string>();
  for (const step of steps) {
    for (const kw of PARALLEL_KEYWORDS) {
      if (Object.prototype.hasOwnProperty.call(step, kw)) {
        found.add(kw);
      }
    }
  }
  const parallelKeywordsFound = Array.from(found);
  const isCopilotSetup = Boolean(
    filePath && /copilot-setup-steps\.ya?ml$/i.test(filePath),
  );
  return {
    hasParallel: parallelKeywordsFound.length > 0,
    parallelKeywordsFound,
    copilotSetupConflict: isCopilotSetup && found.has('parallel'),
  };
}

const LEGACY_ACTION_MAX_MAJORS: Record<string, number> = {
  'actions/checkout': 4,
  'actions/setup-node': 5,
  'actions/setup-python': 5,
  'actions/cache': 4,
  'actions/upload-artifact': 5,
  'actions/download-artifact': 6,
};

const DEPRECATED_RUNNERS: Record<string, { severity: 'warn' | 'error'; note: string }> = {
  'macos-13': { severity: 'error', note: 'retired runner image' },
  'windows-2019': { severity: 'error', note: 'retired runner image' },
  'macos-14': { severity: 'warn', note: 'deprecating runner image' },
  'ubuntu-22.04': { severity: 'warn', note: 'deprecating runner image' },
};

export function check2026Deprecations(
  source: string,
  docMeta?: {
    runsOn?: string[];
    uses?: string[];
    runUsing?: string;
    envKeys?: string[];
  },
): Array<{ code: string; message: string; severity: 'warn' | 'error' }> {
  const findings: Array<{
    code: string;
    message: string;
    severity: 'warn' | 'error';
  }> = [];

  // 1. runs.using node20 / node16 / node12
  const runUsing = docMeta?.runUsing?.trim().toLowerCase();
  if (runUsing && /^(?:node12|node16|node20)$/.test(runUsing)) {
    findings.push({
      code: 'DEP-NODE-RUNTIME',
      message: `runs.using "${runUsing}" is deprecated/removed (Node 20 removed Sep 2026). Upgrade to node24.`,
      severity: 'error',
    });
  } else if (/\busing\s*:\s*['"]?(?:node12|node16|node20)['"]?\b/i.test(source)) {
    findings.push({
      code: 'DEP-NODE-RUNTIME',
      message: 'Deprecated Node runtime (node12/node16/node20) detected in runs.using.',
      severity: 'error',
    });
  }

  // 2. Dead env flag ACTIONS_ALLOW_USE_UNSECURE_NODE_VERSION
  if (
    docMeta?.envKeys?.includes('ACTIONS_ALLOW_USE_UNSECURE_NODE_VERSION') ||
    source.includes('ACTIONS_ALLOW_USE_UNSECURE_NODE_VERSION')
  ) {
    findings.push({
      code: 'DEP-UNSECURE-NODE-FLAG',
      message: 'ACTIONS_ALLOW_USE_UNSECURE_NODE_VERSION is a dead/deprecated flag.',
      severity: 'warn',
    });
  }

  // 3. Retired / deprecating runners
  const runners = docMeta?.runsOn ?? [];
  for (const r of runners) {
    const key = r.trim().toLowerCase();
    const info = DEPRECATED_RUNNERS[key];
    if (info) {
      findings.push({
        code: 'DEP-RUNNER',
        message: `Runner "${key}" is a ${info.note}.`,
        severity: info.severity,
      });
    }
  }
  if (runners.length === 0) {
    for (const [runner, info] of Object.entries(DEPRECATED_RUNNERS)) {
      if (new RegExp(`\\bruns-on\\s*:\\s*[^\\r\\n]*\\b${runner.replace('.', '\\.')}\\b`, 'i').test(source)) {
        findings.push({
          code: 'DEP-RUNNER',
          message: `Runner "${runner}" is a ${info.note}.`,
          severity: info.severity,
        });
      }
    }
  }

  // 4. Legacy first-party action majors
  const usesList = docMeta?.uses ?? [];
  const extractedUses =
    usesList.length > 0
      ? usesList
      : Array.from(source.matchAll(/\buses\s*:\s*['"]?([^\s'"#]+)/g)).map(
          (m) => m[1],
        );

  for (const usesRef of extractedUses) {
    const atIdx = usesRef.lastIndexOf('@');
    if (atIdx === -1) continue;
    const slug = usesRef.slice(0, atIdx).toLowerCase();
    const ref = usesRef.slice(atIdx + 1);
    const maxLegacyMajor = LEGACY_ACTION_MAX_MAJORS[slug];
    if (maxLegacyMajor === undefined) continue;
    const majorMatch = ref.match(/^v?(\d+)(?:\.\d+)*$/i);
    if (majorMatch && Number(majorMatch[1]) <= maxLegacyMajor) {
      findings.push({
        code: 'DEP-ACTION-MAJOR',
        message: `Action "${usesRef}" uses a legacy major version (<= v${maxLegacyMajor}).`,
        severity: 'warn',
      });
    }
  }

  // 5. Legacy workflow commands
  if (source.includes('::set-output')) {
    findings.push({
      code: 'DEP-SET-OUTPUT',
      message: 'Legacy ::set-output command detected; use $GITHUB_OUTPUT instead.',
      severity: 'error',
    });
  }
  if (source.includes('::save-state')) {
    findings.push({
      code: 'DEP-SAVE-STATE',
      message: 'Legacy ::save-state command detected; use $GITHUB_STATE instead.',
      severity: 'error',
    });
  }

  return findings;
}
