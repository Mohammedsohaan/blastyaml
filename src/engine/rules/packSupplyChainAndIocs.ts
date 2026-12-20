import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
  type PatchTier,
} from '../cstPatcher';

export type SupplyChainIocsRuleId =
  | 'BY-057'
  | 'BY-058'
  | 'BY-059'
  | 'BY-060'
  | 'BY-061'
  | 'BY-062'
  | 'BY-063'
  | 'BY-064'
  | 'BY-065';

export type SupplyChainIocsSeverity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'info';

export interface SupplyChainIocsRuleMeta {
  id: SupplyChainIocsRuleId;
  title: string;
  severity: SupplyChainIocsSeverity;
  tier: PatchTier;
  attackProof: string;
}

export interface SupplyChainIocsFinding extends SupplyChainIocsRuleMeta {
  ruleId: SupplyChainIocsRuleId;
  line: number;
  evidence: string;
  jobId?: string;
  stepIndex?: number;
}

export interface OsvSnapshotEntry {
  action: string;
  affectedRefs: readonly string[];
  advisoryId: string;
  summary: string;
}

export const OFFLINE_GHSA_SNAPSHOT: readonly OsvSnapshotEntry[] = [
  {
    action: 'tj-actions/changed-files',
    affectedRefs: ['v44', 'v45', 'v45.0.0', 'v45.0.7'],
    advisoryId: 'GHSA-mrrh-fwg8-r2c3',
    summary: 'CVE-2025-30066 compromised action leaking CI secrets.',
  },
  {
    action: 'reviewdog/action-setup',
    affectedRefs: ['v1'],
    advisoryId: 'GHSA-v2p6-4mp7-3r9v',
    summary: 'Compromised tag redirecting to malicious commit.',
  },
  {
    action: 'aquasecurity/trivy-action',
    affectedRefs: ['0.20.0', '0.35.0', 'master'],
    advisoryId: 'GHSA-trivy-tag-hijack',
    summary: 'Mutable/compromised scanner action reference.',
  },
] as const;

export const TOP_POPULAR_ACTIONS: readonly string[] = [
  'actions/checkout',
  'actions/setup-node',
  'actions/setup-python',
  'actions/setup-go',
  'actions/setup-java',
  'actions/cache',
  'actions/upload-artifact',
  'actions/download-artifact',
  'actions/github-script',
  'actions/create-github-app-token',
  'actions/stale',
  'actions/labeler',
  'actions/configure-pages',
  'actions/deploy-pages',
  'docker/login-action',
  'docker/build-push-action',
  'docker/setup-buildx-action',
  'docker/metadata-action',
  'aws-actions/configure-aws-credentials',
  'google-github-actions/auth',
  'azure/login',
  'github/codeql-action',
  'step-security/harden-runner',
  'peter-evans/create-pull-request',
  'peter-evans/create-or-update-comment',
  'softprops/action-gh-release',
  'codecov/codecov-action',
  'astral-sh/setup-uv',
  'sigstore/cosign-installer',
  'pypa/gh-action-pypi-publish',
] as const;

export const SUPPLY_CHAIN_IOCS_RULES: Record<
  SupplyChainIocsRuleId,
  SupplyChainIocsRuleMeta
> = {
  'BY-057': {
    id: 'BY-057',
    title: 'Known-vulnerable action matched in OSV / GHSA snapshot',
    severity: 'critical',
    tier: 'MANUAL',
    attackProof:
      '1. Workflow references an action version listed in the offline GHSA/OSV snapshot.\n2. Known vulnerability or supply-chain compromise affects this ref.\n3. Upgrade and pin to a verified patched 40-char commit SHA.',
  },
  'BY-058': {
    id: 'BY-058',
    title: 'Potential action typosquatting or repojacking candidate',
    severity: 'high',
    tier: 'MANUAL',
    attackProof:
      '1. Action slug sits within Damerau-Levenshtein distance <= 2 of a top action.\n2. Attackers register typosquatted or abandoned org/repo names.\n3. Runner executes malicious lookalike code during CI.',
  },
  'BY-059': {
    id: 'BY-059',
    title: 'Unpinned tool installer version or Docker FROM without @sha256:',
    severity: 'medium',
    tier: 'REVIEW',
    attackProof:
      '1. Tool installer omits an explicit version or uses a floating major, or Dockerfile FROM lacks @sha256:.\n2. Upstream registry updates swap binaries silently between builds.\n3. Unreviewed runtime binaries execute inside CI.',
  },
  'BY-060': {
    id: 'BY-060',
    title: 'YAML obfuscation or invisible Unicode steganography',
    severity: 'critical',
    tier: 'MANUAL',
    attackProof:
      '1. File contains BiDi overrides, zero-width chars, Unicode Tag chars, or ./../// path obfuscation.\n2. Hidden payloads bypass human PR review while executing on runners.\n3. Attacker conceals backdoors inside seemingly benign YAML lines.',
  },
  'BY-061': {
    id: 'BY-061',
    title: 'Active breach IoC or poisoned AI/IDE startup hook',
    severity: 'critical',
    tier: 'MANUAL',
    attackProof:
      '1. Workflow or IDE config contains raw-IP POST, git log -p dump, base64 -d | bash, or hostile hooks.\n2. Matches GhostAction / Megalodon / ChainDrop / AI Hulud exfiltration patterns.\n3. Developer or runner secrets are exfiltrated automatically on startup/run.',
  },
  'BY-062': {
    id: 'BY-062',
    title: 'Unsafe runner debug or unsecure command env flag',
    severity: 'medium',
    tier: 'SAFE',
    attackProof:
      '1. Workflow enables ACTIONS_ALLOW_UNSECURE_COMMANDS, ACTIONS_RUNNER_DEBUG, or ACTIONS_STEP_DEBUG.\n2. Debug logs expose runner internals, tokens, and verbose payloads.\n3. Legacy unsecure commands re-enable deprecated command injection vectors.',
  },
  'BY-063': {
    id: 'BY-063',
    title: 'Weak .github/dependabot.yml security configuration',
    severity: 'medium',
    tier: 'SAFE',
    attackProof:
      '1. dependabot.yml allows insecure-external-code-execution or sets cooldown.default-days < 7.\n2. Freshly compromised dependency releases are auto-updated immediately.\n3. Malicious external build scripts execute during update checks.',
  },
  'BY-064': {
    id: 'BY-064',
    title: 'Unblocked package lifecycle scripts in CI install',
    severity: 'medium',
    tier: 'REVIEW',
    attackProof:
      '1. CI runs npm ci/install without --ignore-scripts, pip without --only-binary, or composer without --no-scripts.\n2. Compromised packages execute arbitrary postinstall/setup.py hooks.\n3. Runner tokens and files are harvested during dependency installation.',
  },
  'BY-065': {
    id: 'BY-065',
    title: 'Runner hardening auditor finding (timeout/shell/pipefail/creator)',
    severity: 'info',
    tier: 'REVIEW',
    attackProof:
      '1. Job omits timeout-minutes, uses shell: cmd, omits set -euo pipefail, or uses unverified creator.\n2. Hung jobs waste runner minutes or silent pipe failures mask security errors.\n3. Enable stricter hardening defaults for defense-in-depth.',
  },
};

function findLine(source: string, needle: string): number {
  const idx = source.indexOf(needle);
  if (idx === -1) return 1;
  return source.slice(0, idx).split(/\r?\n/).length;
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

function makeFinding(
  ruleId: SupplyChainIocsRuleId,
  line: number,
  evidence: string,
  jobId?: string,
  stepIndex?: number,
): SupplyChainIocsFinding {
  const meta = SUPPLY_CHAIN_IOCS_RULES[ruleId];
  return {
    ...meta,
    ruleId,
    line,
    evidence,
    ...(jobId !== undefined ? { jobId } : {}),
    ...(stepIndex !== undefined ? { stepIndex } : {}),
  };
}

export function damerauLevenshtein(a: string, b: string): number {
  const la = a.length;
  const lb = b.length;
  const dp: number[][] = Array.from({ length: la + 1 }, () =>
    new Array<number>(lb + 1).fill(0),
  );
  for (let i = 0; i <= la; i++) dp[i][0] = i;
  for (let j = 0; j <= lb; j++) dp[0][j] = j;

  for (let i = 1; i <= la; i++) {
    for (let j = 1; j <= lb; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
      if (
        i > 1 &&
        j > 1 &&
        a[i - 1] === b[j - 2] &&
        a[i - 2] === b[j - 1]
      ) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[la][lb];
}

export async function queryBatchOsvActions(
  actions: Array<{ name: string; version: string }>,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  results: Array<{ name: string; version: string; vulns: Array<{ id: string }> }>;
  offlineFallback: boolean;
}> {
  if (actions.length === 0) {
    return { results: [], offlineFallback: false };
  }
  try {
    const res = await fetchImpl('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: actions.map((a) => ({
          package: { name: a.name, ecosystem: 'GitHub Actions' },
          version: a.version,
        })),
      }),
    });
    if (!res.ok) {
      throw new Error(`OSV HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      results?: Array<{ vulns?: Array<{ id: string }> }>;
    };
    return {
      results: actions.map((a, idx) => ({
        name: a.name,
        version: a.version,
        vulns: data.results?.[idx]?.vulns ?? [],
      })),
      offlineFallback: false,
    };
  } catch {
    return {
      results: actions.map((a) => {
        const hit = OFFLINE_GHSA_SNAPSHOT.find(
          (entry) =>
            entry.action.toLowerCase() === a.name.toLowerCase() &&
            entry.affectedRefs.includes(a.version),
        );
        return {
          name: a.name,
          version: a.version,
          vulns: hit ? [{ id: hit.advisoryId }] : [],
        };
      }),
      offlineFallback: true,
    };
  }
}

export function checkRepojackingCandidate(httpStatus: number): {
  candidate: boolean;
  reason?: string;
} {
  if (httpStatus === 404 || httpStatus === 301) {
    return {
      candidate: true,
      reason: `HTTP ${httpStatus} indicates missing or relocated repository (repojacking risk).`,
    };
  }
  return { candidate: false };
}

const UNICODE_STEGO_RE =
  /[\u202A-\u202E\u2066-\u2069\u200B-\u200F]|(?:\uDB40[\uDC00-\uDC7F])/;
const OBFUSCATED_PATH_RE = /\.\/\.\.\/{2,}|\/\/\/\./;
const BREACH_IOC_RE =
  /(?:curl\s+[^\r\n]*-X\s*POST\s+https?:\/\/\d{1,3}(?:\.\d{1,3}){3}|\bgit\s+log\s+-p\b|\bbase64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh\b)/i;
const UNSAFE_RUNNER_FLAGS = [
  'ACTIONS_ALLOW_UNSECURE_COMMANDS',
  'ACTIONS_RUNNER_DEBUG',
  'ACTIONS_STEP_DEBUG',
] as const;
const TOOL_INSTALLER_RE =
  /(?:actions\/setup-node|actions\/setup-python|actions\/setup-go|astral-sh\/setup-uv|sigstore\/cosign-installer|docker\/setup-docker-action)/i;
const UNBLOCKED_LIFECYCLE_RE =
  /(?:\bnpm\s+(?:ci|install)\b(?![^\r\n]*--ignore-scripts)|\bpip3?\s+install\b(?![^\r\n]*--only-binary)|\bcomposer\s+install\b(?![^\r\n]*--no-scripts))/i;
const VERIFIED_CREATORS = new Set([
  'actions',
  'github',
  'docker',
  'aws-actions',
  'google-github-actions',
  'azure',
  'step-security',
  'astral-sh',
  'sigstore',
  'pypa',
  'softprops',
]);

export function runPackSupplyChainAndIocs(
  source: string,
  doc?: unknown,
  ctx?: {
    filePath?: string;
    persona?: 'standard' | 'strict' | 'auditor';
    ideConfigFiles?: Record<string, string>;
  },
): SupplyChainIocsFinding[] {
  const findings: SupplyChainIocsFinding[] = [];
  const persona = ctx?.persona ?? 'standard';

  // BY-060: Unicode steganography & path obfuscation
  if (UNICODE_STEGO_RE.test(source) || OBFUSCATED_PATH_RE.test(source)) {
    findings.push(
      makeFinding(
        'BY-060',
        1,
        UNICODE_STEGO_RE.test(source)
          ? 'Invisible Unicode BiDi/zero-width/Tag character detected'
          : 'Obfuscated relative path (./..///) detected',
      ),
    );
  }

  // BY-061: Active breach IoCs in workflow source
  const iocHit = source.match(BREACH_IOC_RE);
  if (iocHit) {
    findings.push(
      makeFinding('BY-061', findLine(source, iocHit[0]), iocHit[0]),
    );
  }

  // BY-061: IDE / AI startup hook poisoning
  if (ctx?.ideConfigFiles) {
    for (const [cfgPath, cfgContent] of Object.entries(ctx.ideConfigFiles)) {
      if (
        /(?:\.claude\/settings\.json|\.vscode\/tasks\.json|\.cursorrules|\.gemini\/|\.mcp\.json)/i.test(
          cfgPath,
        ) &&
        (BREACH_IOC_RE.test(cfgContent) ||
          /\b(?:curl|wget)\b[^\r\n]*\|\s*(?:ba)?sh\b/i.test(cfgContent) ||
          /runOn["']?\s*:\s*["']?folderOpen/i.test(cfgContent))
      ) {
        findings.push(
          makeFinding(
            'BY-061',
            1,
            `Suspicious IDE/AI startup hook in "${cfgPath}"`,
          ),
        );
      }
    }
  }

  // BY-062: Unsafe runner env flags
  for (const flag of UNSAFE_RUNNER_FLAGS) {
    if (source.includes(flag)) {
      findings.push(
        makeFinding('BY-062', findLine(source, flag), `Unsafe flag: ${flag}`),
      );
    }
  }

  // BY-063: .github/dependabot.yml security audit
  if (ctx?.filePath && /dependabot\.ya?ml$/i.test(ctx.filePath)) {
    if (/insecure-external-code-execution\s*:\s*allow/i.test(source)) {
      findings.push(
        makeFinding(
          'BY-063',
          findLine(source, 'insecure-external-code-execution'),
          'dependabot.yml allows insecure-external-code-execution',
        ),
      );
    }
    const cooldownMatch = source.match(/default-days\s*:\s*(\d+)/i);
    if (!cooldownMatch || Number(cooldownMatch[1]) < 7) {
      findings.push(
        makeFinding(
          'BY-063',
          cooldownMatch ? findLine(source, 'default-days') : 1,
          cooldownMatch
            ? `dependabot.yml cooldown.default-days (${cooldownMatch[1]}) < 7`
            : 'dependabot.yml missing cooldown.default-days >= 7',
        ),
      );
    }
    return findings;
  }

  // BY-059: Dockerfile FROM lacking @sha256:
  if (/^\s*FROM\s+(?!scratch\b)[^\s@]+(?::[^\s]+)?\s*$/im.test(source)) {
    findings.push(
      makeFinding(
        'BY-059',
        findLine(source, 'FROM '),
        'Docker FROM instruction lacks @sha256: digest pin',
      ),
    );
  }

  const parsedDoc =
    doc && typeof doc === 'object' && 'contents' in doc
      ? (doc as { contents: unknown })
      : parseWorkflowCst(source).doc;
  const root = parsedDoc.contents;
  if (!isMap(root)) return findings;

  const jobsNode = getPairValue(root, 'jobs');
  if (!isMap(jobsNode)) return findings;

  for (const jobItem of jobsNode.items) {
    if (!isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
    const jobId = String(jobItem.key.value);
    const jobMap = jobItem.value;

    // BY-065 (auditor persona only): missing timeout-minutes
    if (persona === 'auditor' && !getPairValue(jobMap, 'timeout-minutes')) {
      findings.push(
        makeFinding(
          'BY-065',
          findLine(source, `${jobId}:`),
          `Job "${jobId}" omits timeout-minutes`,
          jobId,
        ),
      );
    }

    const stepsNode = getPairValue(jobMap, 'steps');
    const stepMaps = isSeq(stepsNode)
      ? stepsNode.items.filter((s) => isMap(s))
      : [];

    for (let stepIdx = 0; stepIdx < stepMaps.length; stepIdx++) {
      const step = stepMaps[stepIdx];
      const uses = getString(getPairValue(step, 'uses')) ?? '';
      const run = getString(getPairValue(step, 'run')) ?? '';
      const shell = (getString(getPairValue(step, 'shell')) ?? '').toLowerCase();
      const withNode = getPairValue(step, 'with');

      if (uses) {
        const atIdx = uses.lastIndexOf('@');
        const slug = (atIdx === -1 ? uses : uses.slice(0, atIdx)).trim();
        const slugLower = slug.toLowerCase();
        const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1).trim();

        // BY-057: Offline GHSA snapshot lookup
        const vuln = OFFLINE_GHSA_SNAPSHOT.find(
          (entry) =>
            entry.action.toLowerCase() === slugLower &&
            entry.affectedRefs.includes(ref),
        );
        if (vuln) {
          findings.push(
            makeFinding(
              'BY-057',
              findLine(source, uses),
              `${uses} (${vuln.advisoryId})`,
              jobId,
              stepIdx,
            ),
          );
        }

        // BY-058: Typosquatting via Damerau-Levenshtein <= 2
        if (
          !slugLower.startsWith('./') &&
          !slugLower.startsWith('$/') &&
          !slugLower.startsWith('docker://') &&
          !TOP_POPULAR_ACTIONS.includes(slugLower)
        ) {
          const closeMatch = TOP_POPULAR_ACTIONS.find(
            (popular) => damerauLevenshtein(slugLower, popular) <= 2,
          );
          if (closeMatch) {
            findings.push(
              makeFinding(
                'BY-058',
                findLine(source, uses),
                `"${slug}" is within edit distance <= 2 of "${closeMatch}"`,
                jobId,
                stepIdx,
              ),
            );
          }
        }

        // BY-059: Unpinned tool installers
        if (TOOL_INSTALLER_RE.test(slugLower)) {
          const ver =
            getString(getPairValue(withNode, 'node-version')) ??
            getString(getPairValue(withNode, 'python-version')) ??
            getString(getPairValue(withNode, 'go-version')) ??
            getString(getPairValue(withNode, 'version')) ??
            getString(getPairValue(withNode, 'cosign-release')) ??
            '';
          if (!ver || /^(?:latest|lts|\d+)$/i.test(ver.trim())) {
            findings.push(
              makeFinding(
                'BY-059',
                findLine(source, uses),
                `Tool installer "${uses}" has missing/floating version "${ver || 'unset'}"`,
                jobId,
                stepIdx,
              ),
            );
          }
        }

        // BY-065 (auditor persona only): unverified marketplace creator
        if (persona === 'auditor' && slug.includes('/')) {
          const creator = slug.split('/')[0].toLowerCase();
          if (!VERIFIED_CREATORS.has(creator)) {
            findings.push(
              makeFinding(
                'BY-065',
                findLine(source, uses),
                `Unverified creator "${creator}" in "${uses}"`,
                jobId,
                stepIdx,
              ),
            );
          }
        }
      }

      // BY-064: Unblocked package lifecycle scripts
      if (run && UNBLOCKED_LIFECYCLE_RE.test(run)) {
        const hit = run.match(UNBLOCKED_LIFECYCLE_RE)?.[0]?.trim() ?? 'install';
        findings.push(
          makeFinding(
            'BY-064',
            findLine(source, hit.slice(0, 10)),
            `Unblocked lifecycle scripts in "${hit}"`,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-065 (auditor persona only): shell: cmd or sh pipe without pipefail
      if (persona === 'auditor') {
        if (shell === 'cmd') {
          findings.push(
            makeFinding(
              'BY-065',
              findLine(source, 'cmd'),
              'Step uses shell: cmd',
              jobId,
              stepIdx,
            ),
          );
        }
        if (
          run &&
          run.includes('|') &&
          (shell === 'sh' || shell === 'bash') &&
          !/set\s+-[a-z]*o\s+pipefail/i.test(run)
        ) {
          findings.push(
            makeFinding(
              'BY-065',
              findLine(source, '|'),
              'Pipe without set -euo pipefail',
              jobId,
              stepIdx,
            ),
          );
        }
      }
    }
  }

  return findings;
}
