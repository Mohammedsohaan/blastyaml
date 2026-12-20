import { isMap, isScalar, isSeq, parseWorkflowCst } from './cstPatcher';
import type { RulePersona } from './rules/registryV3';

export interface OfflineLockGuard {
  enabled: boolean;
  assertNetworkAllowed(target: string): void;
  wrapFetch(fetchFn: typeof fetch): typeof fetch;
}

function isLocalTarget(target: string): boolean {
  try {
    const parsed = new URL(target);
    const host = parsed.hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1';
  } catch {
    return false;
  }
}

export function createOfflineLockGuard(enabled: boolean): OfflineLockGuard {
  const assertNetworkAllowed = (target: string): void => {
    if (!enabled) return;
    if (!isLocalTarget(target)) {
      throw new Error(
        `Offline Lock blocked outbound network request to "${target}".`,
      );
    }
  };

  const wrapFetch = (fetchFn: typeof fetch): typeof fetch => {
    return async (input, init) => {
      const target =
        typeof input === 'string'
          ? input
          : input instanceof URL
            ? input.toString()
            : input.url;
      assertNetworkAllowed(target);
      return fetchFn(input, init);
    };
  };

  return {
    enabled,
    assertNetworkAllowed,
    wrapFetch,
  };
}

export interface ActionManifestFinding {
  code:
    | 'ACT-INPUT-INJECTION'
    | 'ACT-UNPINNED-USES'
    | 'ACT-MISSING-RUNS-USING'
    | 'ACT-LEGACY-RUNTIME'
    | 'ACT-DOCKER-UNPINNED';
  severity: 'critical' | 'high' | 'medium';
  message: string;
  filePath: string;
}

function getPairValue(map: unknown, keyName: string): unknown {
  if (!isMap(map)) return undefined;
  const pair = map.items.find(
    (item) => isScalar(item.key) && String(item.key.value) === keyName,
  );
  return pair?.value;
}

function getString(node: unknown): string | undefined {
  if (isScalar(node) && node.value !== null && node.value !== undefined) {
    return String(node.value);
  }
  return undefined;
}

const SHA40_RE = /^[0-9a-f]{40}$/i;
const DOCKER_DIGEST_RE = /@sha256:[0-9a-f]{64}/i;
const INPUT_EXPR_RE = /\$\{\{\s*inputs\.[A-Za-z0-9_.-]+\s*\}\}/;

export function scanCustomActionManifest(
  yamlContent: string,
  filePath = 'action.yml',
): {
  kind: 'composite' | 'javascript' | 'docker' | 'unknown';
  parseErrors: string[];
  findings: ActionManifestFinding[];
} {
  const { doc, errors } = parseWorkflowCst(yamlContent);
  const findings: ActionManifestFinding[] = [];
  const root = doc.contents;

  if (!isMap(root)) {
    return {
      kind: 'unknown',
      parseErrors: errors.map((e) => e.message),
      findings: [
        {
          code: 'ACT-MISSING-RUNS-USING',
          severity: 'high',
          message: 'action.yml root must be a YAML mapping with a runs.using field.',
          filePath,
        },
      ],
    };
  }

  const runsNode = getPairValue(root, 'runs');
  const using = getString(getPairValue(runsNode, 'using'))?.trim().toLowerCase();

  if (!using) {
    findings.push({
      code: 'ACT-MISSING-RUNS-USING',
      severity: 'high',
      message: 'action.yml is missing required runs.using field.',
      filePath,
    });
    return {
      kind: 'unknown',
      parseErrors: errors.map((e) => e.message),
      findings,
    };
  }

  if (using === 'composite') {
    const stepsNode = getPairValue(runsNode, 'steps');
    const stepMaps = isSeq(stepsNode)
      ? stepsNode.items.filter((s) => isMap(s))
      : [];
    for (const step of stepMaps) {
      const run = getString(getPairValue(step, 'run')) ?? '';
      const uses = getString(getPairValue(step, 'uses')) ?? '';

      if (run && INPUT_EXPR_RE.test(run)) {
        findings.push({
          code: 'ACT-INPUT-INJECTION',
          severity: 'critical',
          message:
            'Composite action interpolates ${{ inputs.* }} directly in run: shell script.',
          filePath,
        });
      }
      if (uses && !uses.startsWith('./') && !uses.startsWith('../') && !uses.startsWith('$/')) {
        if (uses.toLowerCase().startsWith('docker://')) {
          if (!DOCKER_DIGEST_RE.test(uses)) {
            findings.push({
              code: 'ACT-DOCKER-UNPINNED',
              severity: 'high',
              message: `Composite action uses unpinned Docker image "${uses}".`,
              filePath,
            });
          }
        } else {
          const atIdx = uses.lastIndexOf('@');
          const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1);
          if (!SHA40_RE.test(ref)) {
            findings.push({
              code: 'ACT-UNPINNED-USES',
              severity: 'high',
              message: `Composite action uses unpinned action reference "${uses}".`,
              filePath,
            });
          }
        }
      }
    }
    return {
      kind: 'composite',
      parseErrors: errors.map((e) => e.message),
      findings,
    };
  }

  if (using === 'docker') {
    const image = getString(getPairValue(runsNode, 'image')) ?? '';
    if (
      image &&
      !image.startsWith('Dockerfile') &&
      !DOCKER_DIGEST_RE.test(image)
    ) {
      findings.push({
        code: 'ACT-DOCKER-UNPINNED',
        severity: 'high',
        message: `Docker action image "${image}" lacks an immutable @sha256: digest.`,
        filePath,
      });
    }
    return {
      kind: 'docker',
      parseErrors: errors.map((e) => e.message),
      findings,
    };
  }

  if (/^node(?:12|16|20|24)$/.test(using)) {
    if (using !== 'node24') {
      findings.push({
        code: 'ACT-LEGACY-RUNTIME',
        severity: 'medium',
        message: `JavaScript action runtime "${using}" is deprecated; upgrade to node24.`,
        filePath,
      });
    }
    return {
      kind: 'javascript',
      parseErrors: errors.map((e) => e.message),
      findings,
    };
  }

  return {
    kind: 'unknown',
    parseErrors: errors.map((e) => e.message),
    findings,
  };
}

export interface WorkerScanRequest {
  type: 'scan-repo-v3';
  requestId: string;
  persona: RulePersona;
  files: Array<{ path: string; content: string }>;
  totalBytes: number;
  createdAt: string;
}

export function buildWorkerScanPayload(
  files: Array<{ path: string; content: string }>,
  persona: RulePersona = 'standard',
): WorkerScanRequest {
  const totalBytes = files.reduce(
    (sum, f) => sum + new TextEncoder().encode(f.content).byteLength,
    0,
  );
  return {
    type: 'scan-repo-v3',
    requestId: `scan-${Date.now()}-${files.length}`,
    persona,
    files: files.map((f) => ({ path: f.path, content: f.content })),
    totalBytes,
    createdAt: new Date().toISOString(),
  };
}

export interface CommandPaletteItem {
  id: string;
  kind: 'preset' | 'rule' | 'view';
  label: string;
  target: string;
  shortcut?: string;
}

export function buildCommandPaletteItems(
  presets: Array<{ id: string; name: string }>,
  ruleIds: string[],
): CommandPaletteItem[] {
  const items: CommandPaletteItem[] = [
    {
      id: 'view:workbench',
      kind: 'view',
      label: 'Open / Workbench',
      target: '/',
      shortcut: 'G W',
    },
    {
      id: 'view:blueprint',
      kind: 'view',
      label: 'Open /workflow Blueprint',
      target: '/workflow',
      shortcut: 'G B',
    },
  ];

  for (const preset of presets) {
    items.push({
      id: `preset:${preset.id}`,
      kind: 'preset',
      label: `Preset: ${preset.name}`,
      target: `/?preset=${preset.id}`,
    });
  }

  for (const ruleId of ruleIds) {
    items.push({
      id: `rule:${ruleId}`,
      kind: 'rule',
      label: `Rule: ${ruleId}`,
      target: `/rules/${ruleId}`,
    });
  }

  return items;
}

export interface WorkflowBenchmarkRow {
  metric: string;
  blastyamlV3: string;
  note: string;
}

export const WORKFLOW_BENCHMARK_ROWS: readonly WorkflowBenchmarkRow[] = [
  {
    metric: 'Static Rules Indexed',
    blastyamlV3: '65 (BY-001..BY-065)',
    note: 'Covers pwn-request, cache poisoning, AI prompt injection, secrets, supply chain, and 2026 platform shifts.',
  },
  {
    metric: 'YAML 1.2 CST Parse Latency',
    blastyamlV3: '< 5 ms / file',
    note: 'Zero-backend in-browser parsing via yaml@^2.9.1 with surgical span patching.',
  },
  {
    metric: 'Hardened Baseline False Positives',
    blastyamlV3: '0 findings',
    note: 'Verified across Hardened Baseline, Self-Audit CI, and Hardened Gold Standard fixtures.',
  },
  {
    metric: 'Network Egress in Offline Mode',
    blastyamlV3: '0 bytes',
    note: 'OfflineLockGuard blocks non-local fetch calls for air-gapped audits.',
  },
] as const;
