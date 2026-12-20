import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
  type PatchTier,
} from '../cstPatcher';
import { evaluateCacheMode } from '../platform2026';

export type Core2026RuleId =
  | 'BY-017'
  | 'BY-018'
  | 'BY-019'
  | 'BY-020'
  | 'BY-021'
  | 'BY-022'
  | 'BY-023'
  | 'BY-024'
  | 'BY-025'
  | 'BY-026'
  | 'BY-027'
  | 'BY-028';

export type Core2026Severity = 'critical' | 'high' | 'medium' | 'low';

export interface Core2026RuleMeta {
  id: Core2026RuleId;
  title: string;
  severity: Core2026Severity;
  tier: PatchTier;
  attackProof: string;
}

export interface Core2026Finding extends Core2026RuleMeta {
  ruleId: Core2026RuleId;
  line: number;
  evidence: string;
  jobId?: string;
  stepIndex?: number;
}

export interface CompromisedActionEntry {
  action: string;
  refs: readonly string[];
  reason: string;
}

export const COMPROMISED_ACTION_WATCHLIST: readonly CompromisedActionEntry[] = [
  {
    action: 'tj-actions/changed-files',
    refs: [
      'v44',
      'v45',
      'v45.0.0',
      'v45.0.1',
      'v45.0.2',
      'v45.0.3',
      'v45.0.4',
      'v45.0.5',
      'v45.0.6',
      'v45.0.7',
      '0e58ed8671d6b60d0890c21b07f88c5ace038e6b',
    ],
    reason: 'Known CVE-2025-30066 supply-chain compromise dumping runner memory secrets.',
  },
  {
    action: 'aquasecurity/trivy-action',
    refs: ['0.20.0', '0.35.0', 'master', 'main'],
    reason: 'Known tag/ref hijack exposure in Trivy-style supply-chain incidents.',
  },
] as const;

export const CORE_2026_RULES: Record<Core2026RuleId, Core2026RuleMeta> = {
  'BY-017': {
    id: 'BY-017',
    title: 'Unsafe pull_request_target + fork checkout',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Attacker opens a fork PR containing malicious build scripts.\n2. pull_request_target runs with base-repo secrets and write token.\n3. Checking out PR head executes attacker code in the privileged context.',
  },
  'BY-018': {
    id: 'BY-018',
    title: 'Untrusted write to $GITHUB_ENV / $GITHUB_PATH',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Attacker supplies crafted PR/issue/comment text with newlines.\n2. Workflow appends it to $GITHUB_ENV or $GITHUB_PATH.\n3. Later steps inherit attacker-controlled env vars (e.g. LD_PRELOAD) or PATH binaries.',
  },
  'BY-019': {
    id: 'BY-019',
    title: 'Artifact poisoning in privileged workflow_run job',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Untrusted fork PR uploads a poisoned build artifact.\n2. Privileged workflow_run job downloads it with actions/download-artifact.\n3. Extracting or executing the artifact achieves RCE with base secrets.',
  },
  'BY-020': {
    id: 'BY-020',
    title: 'Secret interpolated directly into run: CLI flag',
    severity: 'high',
    tier: 'SAFE',
    attackProof:
      '1. Secret expression ${{ secrets.* }} is expanded directly into shell text.\n2. Values appear in command arguments or can break shell quoting.\n3. Passing via env: avoids shell expansion and argument leakage.',
  },
  'BY-021': {
    id: 'BY-021',
    title: 'Self-hosted runner on public/PR-triggered workflow',
    severity: 'critical',
    tier: 'MANUAL',
    attackProof:
      '1. External contributor opens a PR or posts a comment.\n2. Workflow dispatches attacker-controlled code onto a persistent self-hosted runner.\n3. Attacker gains persistent access to internal runner hosts and credentials.',
  },
  'BY-022': {
    id: 'BY-022',
    title: 'Missing .github/CODEOWNERS protection for workflows',
    severity: 'low',
    tier: 'MANUAL',
    attackProof:
      '1. Repository has no .github/CODEOWNERS covering .github/workflows/.\n2. Any contributor with write access can alter CI pipelines unreviewed.\n3. Malicious workflow edits can exfiltrate secrets on subsequent runs.',
  },
  'BY-023': {
    id: 'BY-023',
    title: 'Missing or audit-only step-security/harden-runner',
    severity: 'medium',
    tier: 'REVIEW',
    attackProof:
      '1. A compromised dependency or action opens an outbound exfiltration connection.\n2. Without harden-runner egress-policy: block, traffic succeeds silently.\n3. Switching to block mode enforces allowlisted egress endpoints.',
  },
  'BY-024': {
    id: 'BY-024',
    title: 'Known compromised action reference on watchlist',
    severity: 'critical',
    tier: 'MANUAL',
    attackProof:
      '1. Workflow references an action tag/SHA on the offline compromised watchlist.\n2. Compromised action code executes directly inside the runner.\n3. Runner memory, tokens, and secrets can be exfiltrated to attacker servers.',
  },
  'BY-025': {
    id: 'BY-025',
    title: 'PR cache poisoning risk via actions/cache',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. PR workflow writes tainted build output into a shared actions/cache key.\n2. Default-branch or release workflow restores the poisoned cache.\n3. Attacker gains code execution during trusted release builds.',
  },
  'BY-026': {
    id: 'BY-026',
    title: 'Over-scoped cloud OIDC (id-token: write) on PR job',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. PR-triggered job grants id-token: write to untrusted code.\n2. Malicious code requests a signed GitHub OIDC JWT.\n3. Attacker attempts to assume cloud IAM roles trusting the repository claim.',
  },
  'BY-027': {
    id: 'BY-027',
    title: 'Unverified remote script execution (curl/wget piped to shell)',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Workflow pipes curl or wget output directly into bash/sh.\n2. No sha256sum -c checksum verification protects the download.\n3. Upstream compromise or MITM executes arbitrary code on the runner.',
  },
  'BY-028': {
    id: 'BY-028',
    title: 'Privileged Docker container or docker.sock mount',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Job launches a container with --privileged or mounts /var/run/docker.sock.\n2. Compromised step escapes container isolation to the host runner.\n3. Attacker gains root control over the runner and sibling containers.',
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

function getStringArray(node: unknown): string[] {
  if (isScalar(node) && node.value !== null && node.value !== undefined) {
    return [String(node.value)];
  }
  if (isSeq(node)) {
    return node.items
      .map((item) => getString(item))
      .filter((v): v is string => v !== undefined);
  }
  return [];
}

function extractTriggers(root: unknown): string[] {
  const onNode = getPairValue(root, 'on');
  if (isScalar(onNode) && onNode.value) return [String(onNode.value)];
  if (isSeq(onNode)) return getStringArray(onNode);
  if (isMap(onNode)) {
    return onNode.items
      .map((item) => (isScalar(item.key) ? String(item.key.value) : ''))
      .filter(Boolean);
  }
  return [];
}

function getPermissionLevel(permsNode: unknown, scope: string): string | undefined {
  if (isScalar(permsNode)) {
    const val = String(permsNode.value ?? '').trim().toLowerCase();
    if (val === 'write-all') return 'write';
    if (val === 'read-all') return 'read';
  }
  if (isMap(permsNode)) {
    const v = getString(getPairValue(permsNode, scope));
    return v?.trim().toLowerCase();
  }
  return undefined;
}

function makeFinding(
  ruleId: Core2026RuleId,
  line: number,
  evidence: string,
  jobId?: string,
  stepIndex?: number,
): Core2026Finding {
  const meta = CORE_2026_RULES[ruleId];
  return {
    ...meta,
    ruleId,
    line,
    evidence,
    ...(jobId !== undefined ? { jobId } : {}),
    ...(stepIndex !== undefined ? { stepIndex } : {}),
  };
}

const PR_OR_PUBLIC_TRIGGERS = new Set([
  'pull_request',
  'pull_request_target',
  'pull_request_review',
  'pull_request_review_comment',
  'issue_comment',
  'issues',
  'discussion',
  'discussion_comment',
]);

const UNTRUSTED_REF_RE =
  /(github\.event\.pull_request\.head\.|github\.head_ref)/i;
const GITHUB_ENV_PATH_WRITE_RE =
  /(?:>>|>|tee\s+(?:-a\s+)?)\s*["']?\$\{?(?:GITHUB_ENV|GITHUB_PATH)\}?["']?/i;
const UNTRUSTED_CONTEXT_RE =
  /\b(?:github\.event\.(?:comment\.body|issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label)))|github\.head_ref)\b/i;
const SECRET_CLI_FLAG_RE =
  /(?:--?[A-Za-z0-9_-]+\s+["']?\$\{\{\s*secrets\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}["']?|curl[^\n]*\$\{\{\s*secrets\.[A-Za-z_][A-Za-z0-9_]*\s*\}\})/i;
const UNVERIFIED_PIPE_RE =
  /\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|pwsh|powershell)\b/i;
const DOCKER_PRIVILEGED_RE = /(?:--privileged\b|\/var\/run\/docker\.sock)/i;
const ARTIFACT_EXEC_RE =
  /\b(?:tar\s+[^\r\n]*x|unzip\b|chmod\s+\+x|bash\s+|sh\s+|\.\/)/i;

export function runPackCore2026(
  source: string,
  doc?: unknown,
  ctx?: { filePath?: string; hasCodeowners?: boolean },
): Core2026Finding[] {
  const findings: Core2026Finding[] = [];
  const parsedDoc =
    doc && typeof doc === 'object' && 'contents' in doc
      ? (doc as { contents: unknown })
      : parseWorkflowCst(source).doc;
  const root = parsedDoc.contents;
  if (!isMap(root)) return findings;

  const triggers = extractTriggers(root);
  const triggerSet = new Set(triggers.map((t) => t.toLowerCase()));
  const hasPrt = triggerSet.has('pull_request_target');
  const hasWorkflowRun = triggerSet.has('workflow_run');
  const hasPrTrigger = triggers.some((t) =>
    PR_OR_PUBLIC_TRIGGERS.has(t.toLowerCase()),
  );

  const wfPerms = getPairValue(root, 'permissions');
  const wfCacheMode = getString(getPairValue(root, 'cache-mode'));

  // BY-022: Missing CODEOWNERS protection when explicitly reported absent
  if (ctx?.hasCodeowners === false) {
    findings.push(
      makeFinding('BY-022', 1, 'Repository missing .github/CODEOWNERS'),
    );
  }

  const jobsNode = getPairValue(root, 'jobs');
  if (!isMap(jobsNode)) return findings;

  for (const jobItem of jobsNode.items) {
    if (!isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
    const jobId = String(jobItem.key.value);
    const jobMap = jobItem.value;
    const jobPerms = getPairValue(jobMap, 'permissions');
    const jobCacheMode = getString(getPairValue(jobMap, 'cache-mode'));
    const runsOn = getStringArray(getPairValue(jobMap, 'runs-on'));

    // BY-021: runs-on: self-hosted on public/PR-triggered workflows
    if (
      hasPrTrigger &&
      runsOn.some((r) => r.toLowerCase().includes('self-hosted'))
    ) {
      findings.push(
        makeFinding(
          'BY-021',
          findLine(source, 'self-hosted'),
          `runs-on: ${runsOn.join(', ')}`,
          jobId,
        ),
      );
    }

    const stepsNode = getPairValue(jobMap, 'steps');
    const stepMaps = isSeq(stepsNode)
      ? stepsNode.items.filter((s) => isMap(s))
      : [];

    // Collect job-level facts for BY-019, BY-023, BY-026
    let hasDownloadArtifact = false;
    let hasHardenRunnerBlock = false;
    let hasHardenRunnerAudit = false;
    let hasFederatedAppTokenOnly = false;
    let oidcConsumerCount = 0;

    for (let stepIdx = 0; stepIdx < stepMaps.length; stepIdx++) {
      const step = stepMaps[stepIdx];
      const uses = getString(getPairValue(step, 'uses')) ?? '';
      const usesLower = uses.toLowerCase();
      const run = getString(getPairValue(step, 'run')) ?? '';
      const withNode = getPairValue(step, 'with');
      const envNode = getPairValue(step, 'env');

      // BY-017: pull_request_target + fork checkout
      if (hasPrt && usesLower.startsWith('actions/checkout')) {
        const refVal = getString(getPairValue(withNode, 'ref')) ?? '';
        if (UNTRUSTED_REF_RE.test(refVal)) {
          findings.push(
            makeFinding(
              'BY-017',
              findLine(source, refVal),
              `pull_request_target checkout ref: ${refVal}`,
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-018: Untrusted writes to $GITHUB_ENV / $GITHUB_PATH
      if (run && GITHUB_ENV_PATH_WRITE_RE.test(run)) {
        const envText = isMap(envNode)
          ? envNode.items
              .map((p) => `${getString(p.key) ?? ''}=${getString(p.value) ?? ''}`)
              .join(' ')
          : '';
        if (UNTRUSTED_CONTEXT_RE.test(run) || UNTRUSTED_CONTEXT_RE.test(envText)) {
          findings.push(
            makeFinding(
              'BY-018',
              findLine(source, 'GITHUB_'),
              'Untrusted data written to $GITHUB_ENV / $GITHUB_PATH',
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-019: Artifact poisoning in workflow_run
      if (hasWorkflowRun) {
        if (usesLower.startsWith('actions/download-artifact')) {
          hasDownloadArtifact = true;
        } else if (hasDownloadArtifact && run && ARTIFACT_EXEC_RE.test(run)) {
          findings.push(
            makeFinding(
              'BY-019',
              findLine(source, run.split(/\r?\n/)[0].trim()),
              'Executes/extracts artifact downloaded under workflow_run',
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-020: Secrets interpolated directly into run: CLI flags
      if (run && SECRET_CLI_FLAG_RE.test(run)) {
        const hit = run.match(SECRET_CLI_FLAG_RE)?.[0] ?? 'secrets.* in run:';
        findings.push(
          makeFinding(
            'BY-020',
            findLine(source, 'secrets.'),
            hit,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-023: Harden-runner tracking
      if (usesLower.startsWith('step-security/harden-runner')) {
        const policy = (
          getString(getPairValue(withNode, 'egress-policy')) ?? 'audit'
        ).toLowerCase();
        if (policy === 'block') {
          hasHardenRunnerBlock = true;
        } else {
          hasHardenRunnerAudit = true;
        }
      }

      // BY-024: Compromised Action Watchlist
      if (uses) {
        const atIdx = uses.lastIndexOf('@');
        const slug = (atIdx === -1 ? uses : uses.slice(0, atIdx)).toLowerCase();
        const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1).toLowerCase();
        const entry = COMPROMISED_ACTION_WATCHLIST.find(
          (w) =>
            w.action.toLowerCase() === slug &&
            w.refs.some((r) => r.toLowerCase() === ref),
        );
        if (entry) {
          findings.push(
            makeFinding(
              'BY-024',
              findLine(source, uses),
              `${uses} — ${entry.reason}`,
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-025: Cache poisoning (respects evaluateCacheMode)
      if (hasPrTrigger && usesLower.startsWith('actions/cache')) {
        const cacheEval = evaluateCacheMode(wfCacheMode, jobCacheMode, triggers);
        if (cacheEval.effective !== 'none') {
          findings.push(
            makeFinding(
              'BY-025',
              findLine(source, uses),
              `actions/cache in PR job (cache-mode: ${cacheEval.effective})`,
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // Track OIDC consumers for BY-026
      if (usesLower.startsWith('actions/create-github-app-token')) {
        const hasClientId = Boolean(getString(getPairValue(withNode, 'client-id')));
        if (hasClientId) {
          hasFederatedAppTokenOnly = true;
        } else {
          oidcConsumerCount++;
        }
      } else if (
        usesLower.includes('configure-aws-credentials') ||
        usesLower.includes('google-github-actions/auth') ||
        usesLower.includes('azure/login')
      ) {
        oidcConsumerCount++;
      }

      // BY-027: Unverified curl/wget piped to shell
      if (
        run &&
        UNVERIFIED_PIPE_RE.test(run) &&
        !/\bsha256sum\s+-c\b/i.test(run)
      ) {
        const hit = run.match(UNVERIFIED_PIPE_RE)?.[0] ?? 'curl/wget | sh';
        findings.push(
          makeFinding(
            'BY-027',
            findLine(source, hit.slice(0, 12)),
            hit,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-028: Privileged Docker / docker.sock
      const optionsVal = getString(getPairValue(getPairValue(jobMap, 'container'), 'options')) ?? '';
      if (
        (run && DOCKER_PRIVILEGED_RE.test(run)) ||
        (stepIdx === 0 && DOCKER_PRIVILEGED_RE.test(optionsVal))
      ) {
        const evidence = DOCKER_PRIVILEGED_RE.test(run)
          ? run.match(DOCKER_PRIVILEGED_RE)?.[0] ?? '--privileged'
          : optionsVal.match(DOCKER_PRIVILEGED_RE)?.[0] ?? '--privileged';
        findings.push(
          makeFinding(
            'BY-028',
            findLine(source, evidence),
            evidence,
            jobId,
            stepIdx,
          ),
        );
      }
    }

    // BY-023: Emit if job lacks harden-runner block mode
    if (stepMaps.length > 0 && !hasHardenRunnerBlock) {
      findings.push(
        makeFinding(
          'BY-023',
          findLine(source, `${jobId}:`),
          hasHardenRunnerAudit
            ? 'step-security/harden-runner uses egress-policy: audit instead of block'
            : 'step-security/harden-runner not configured',
          jobId,
        ),
      );
    }

    // BY-026: Over-scoped id-token: write on PR job
    const idTokenLevel =
      getPermissionLevel(jobPerms, 'id-token') ??
      getPermissionLevel(wfPerms, 'id-token');
    if (
      hasPrTrigger &&
      idTokenLevel === 'write' &&
      !(hasFederatedAppTokenOnly && oidcConsumerCount === 0)
    ) {
      findings.push(
        makeFinding(
          'BY-026',
          findLine(source, 'id-token'),
          'id-token: write on PR-triggered job',
          jobId,
        ),
      );
    }
  }

  return findings;
}
