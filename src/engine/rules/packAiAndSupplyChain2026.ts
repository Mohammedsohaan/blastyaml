import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
  type PatchTier,
} from '../cstPatcher';
import { evaluateCacheMode } from '../platform2026';

export type AiSupplyChainRuleId =
  | 'BY-029'
  | 'BY-030'
  | 'BY-031'
  | 'BY-032'
  | 'BY-033'
  | 'BY-034'
  | 'BY-035'
  | 'BY-036'
  | 'BY-037'
  | 'BY-038'
  | 'BY-039';

export type AiSupplyChainSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface AiSupplyChainRuleMeta {
  id: AiSupplyChainRuleId;
  title: string;
  severity: AiSupplyChainSeverity;
  tier: PatchTier;
  attackProof: string;
}

export interface AiSupplyChainFinding extends AiSupplyChainRuleMeta {
  ruleId: AiSupplyChainRuleId;
  line: number;
  evidence: string;
  jobId?: string;
  stepIndex?: number;
}

export const ARCHIVED_OR_DEAD_ACTIONS: readonly string[] = [
  'actions/create-release',
  'actions/upload-release-asset',
  'actions-rs/toolchain',
  'actions-rs/cargo',
  'marvinpinto/action-automatic-releases',
  'set-output-action',
] as const;

export const AI_SUPPLY_CHAIN_RULES: Record<
  AiSupplyChainRuleId,
  AiSupplyChainRuleMeta
> = {
  'BY-029': {
    id: 'BY-029',
    title: 'AI Agent prompt injection & prompt-to-script chain',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Attacker embeds malicious instructions in a PR/issue title, body, or comment.\n2. Untrusted text reaches an AI agent or LLM step in the workflow.\n3. Downstream shell run: step executes hijacked agent output with runner privileges.',
  },
  'BY-030': {
    id: 'BY-030',
    title: 'Impostor commit SHA or branch/tag ref confusion',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Workflow references a short/unverified SHA or ambiguous refs/heads/tags ref.\n2. Attacker exploits fork commit or branch/tag collision to substitute code.\n3. Runner executes unintended commit contents instead of the trusted release.',
  },
  'BY-031': {
    id: 'BY-031',
    title: 'Spoofable github.actor / user.login authorization check',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Job gates privileged actions on github.actor or comment user.login.\n2. Re-runs or spoofable bot conditions bypass the intended maintainer check.\n3. Unauthorized users trigger privileged deployments or secret access.',
  },
  'BY-032': {
    id: 'BY-032',
    title: 'Archived/dead action repo or unpinned nested sub-action',
    severity: 'medium',
    tier: 'MANUAL',
    attackProof:
      '1. Workflow relies on an archived/unmaintained action or nested sub-action without SHA pin.\n2. Security vulnerabilities go unpatched or ownership transfers to a malicious party.\n3. Compromised sub-action executes inside CI with job permissions.',
  },
  'BY-033': {
    id: 'BY-033',
    title: 'Over-exposed high-value AI or cloud token in env/logs',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Workflow exposes AWS_ACCESS_KEY_ID, OPENAI_API_KEY, ANTHROPIC_API_KEY, or App private key broadly.\n2. Any compromised step or debug log leaks the credential.\n3. Attacker abuses high-value AI quota, cloud infra, or GitHub App identity.',
  },
  'BY-034': {
    id: 'BY-034',
    title: 'Missing concurrency: limits (runner-minute billing DoS)',
    severity: 'low',
    tier: 'SAFE',
    attackProof:
      '1. Repeated pushes or PR updates queue parallel redundant workflow runs.\n2. No concurrency group cancels superseded runs or caps parallelism.\n3. Automated spam exhausts CI runner capacity and billing budget.',
  },
  'BY-035': {
    id: 'BY-035',
    title: 'Hidden cache poisoning on PR job (TanStack pattern)',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. PR workflow runs with cache-mode: write or unisolated cache key prefix.\n2. Crafted PR poisons shared dependency/build cache artifacts.\n3. Trusted default-branch jobs restore the poisoned cache and execute attacker code.',
  },
  'BY-036': {
    id: 'BY-036',
    title: 'Missing author_association check on issue_comment job',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Workflow triggers on issue_comment without checking author_association.\n2. Any external GitHub user can invoke slash commands on public repos.\n3. Attacker triggers privileged bots or workflows meant only for maintainers.',
  },
  'BY-037': {
    id: 'BY-037',
    title: 'Indirect shell or CLI argument injection after env: (HackerBot-Claw)',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Untrusted input is placed into an env: variable to avoid ${{ }} interpolation.\n2. Script passes the variable into eval, sh -c, child_process, or flag-accepting CLI tools.\n3. Leading dashes or embedded syntax execute arbitrary commands or options.',
  },
  'BY-038': {
    id: 'BY-038',
    title: 'Unpinned package install in CI',
    severity: 'medium',
    tier: 'SAFE',
    attackProof:
      '1. CI runs npm install, bun add, or gem install instead of lockfile-enforced install.\n2. Transitive or newly published package versions resolve dynamically at build time.\n3. A compromised dependency release slips straight into production builds.',
  },
  'BY-039': {
    id: 'BY-039',
    title: 'Unsafe cancel-in-progress: true on release/deploy/tag workflow',
    severity: 'medium',
    tier: 'REVIEW',
    attackProof:
      '1. Two release or deploy commits land close together.\n2. concurrency.cancel-in-progress: true kills an active deployment mid-flight.\n3. Infrastructure or package registries are left in a corrupted partial state.',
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

function makeFinding(
  ruleId: AiSupplyChainRuleId,
  line: number,
  evidence: string,
  jobId?: string,
  stepIndex?: number,
): AiSupplyChainFinding {
  const meta = AI_SUPPLY_CHAIN_RULES[ruleId];
  return {
    ...meta,
    ruleId,
    line,
    evidence,
    ...(jobId !== undefined ? { jobId } : {}),
    ...(stepIndex !== undefined ? { stepIndex } : {}),
  };
}

const UNTRUSTED_PROMPT_RE =
  /\b(?:github\.event\.(?:comment\.body|issue\.(?:title|body)|pull_request\.(?:title|body))|github\.head_ref)\b/i;
const AI_STEP_RE =
  /(?:claude|codex|openai|anthropic|gemini|ai-triage|copilot|llm|gpt)/i;
const SPOOFABLE_ACTOR_RE =
  /\b(?:github\.actor|github\.event\.comment\.user\.login|github\.event\.issue\.user\.login)\b/i;
const HIGH_VALUE_TOKEN_RE =
  /\b(?:AWS_ACCESS_KEY_ID|OPENAI_API_KEY|ANTHROPIC_API_KEY|APP_PRIVATE_KEY|GITHUB_APP_PRIVATE_KEY)\b/;
const SNEAKY_EXEC_RE =
  /\b(?:eval\s+|sh\s+-c\b|bash\s+-c\b|child_process\b|git\s+clone\s+[^\r\n]*\$|curl\s+[^\r\n]*\$|find\s+[^\r\n]*-exec\b|sed\s+[^\r\n]*\$)/i;
const UNPINNED_INSTALL_RE =
  /\b(?:npm\s+install(?!\s+(?:--help|-h)\b)(?:\s|$)|bun\s+add\b|gem\s+install\b)/i;
const RELEASE_DEPLOY_NAME_RE = /(?:release|deploy|publish|tag)/i;
const SHA40_RE = /^[0-9a-f]{40}$/i;
const SHORT_HEX_SHA_RE = /^[0-9a-f]{7,39}$/i;

export function runPackAiAndSupplyChain2026(
  source: string,
  doc?: unknown,
  ctx?: { filePath?: string },
): AiSupplyChainFinding[] {
  const findings: AiSupplyChainFinding[] = [];
  const parsedDoc =
    doc && typeof doc === 'object' && 'contents' in doc
      ? (doc as { contents: unknown })
      : parseWorkflowCst(source).doc;
  const root = parsedDoc.contents;
  if (!isMap(root)) return findings;

  const wfName = getString(getPairValue(root, 'name')) ?? '';
  const triggers = extractTriggers(root);
  const triggerSet = new Set(triggers.map((t) => t.toLowerCase()));
  const hasIssueComment = triggerSet.has('issue_comment');
  const hasPrTrigger =
    triggerSet.has('pull_request') || triggerSet.has('pull_request_target');

  const wfConcurrency = getPairValue(root, 'concurrency');
  const wfCacheMode = getString(getPairValue(root, 'cache-mode'));
  const onNode = getPairValue(root, 'on');
  const pushTags =
    isMap(onNode) &&
    isMap(getPairValue(onNode, 'push')) &&
    Boolean(getPairValue(getPairValue(onNode, 'push'), 'tags'));

  const isReleaseWorkflow =
    RELEASE_DEPLOY_NAME_RE.test(wfName) ||
    RELEASE_DEPLOY_NAME_RE.test(ctx?.filePath ?? '') ||
    pushTags;

  // BY-034: Missing concurrency: limits
  if (!wfConcurrency) {
    findings.push(
      makeFinding('BY-034', 1, 'Top-level concurrency: block is omitted'),
    );
  }

  // BY-039: Unsafe cancel-in-progress: true on release/deploy/tag workflows
  if (isReleaseWorkflow && isMap(wfConcurrency)) {
    const cancelVal = getPairValue(wfConcurrency, 'cancel-in-progress');
    if (isScalar(cancelVal) && String(cancelVal.value) === 'true') {
      findings.push(
        makeFinding(
          'BY-039',
          findLine(source, 'cancel-in-progress'),
          'concurrency.cancel-in-progress: true on release/deploy/tag workflow',
        ),
      );
    }
  }

  const jobsNode = getPairValue(root, 'jobs');
  if (!isMap(jobsNode)) return findings;

  for (const jobItem of jobsNode.items) {
    if (!isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
    const jobId = String(jobItem.key.value);
    const jobMap = jobItem.value;
    const jobIf = getString(getPairValue(jobMap, 'if')) ?? '';
    const jobCacheMode = getString(getPairValue(jobMap, 'cache-mode'));

    // BY-031: Spoofable github.actor authorization checks
    if (jobIf && SPOOFABLE_ACTOR_RE.test(jobIf)) {
      findings.push(
        makeFinding(
          'BY-031',
          findLine(source, jobIf.slice(0, 20)),
          jobIf,
          jobId,
        ),
      );
    }

    // BY-036: Missing author_association check on issue_comment jobs
    if (hasIssueComment && !/author_association/i.test(jobIf)) {
      findings.push(
        makeFinding(
          'BY-036',
          findLine(source, `${jobId}:`),
          `issue_comment job "${jobId}" lacks author_association gate`,
          jobId,
        ),
      );
    }

    // BY-035: Hidden cache poisoning on PR jobs (TanStack May 2026 pattern)
    if (hasPrTrigger) {
      const cacheEval = evaluateCacheMode(wfCacheMode, jobCacheMode, triggers);
      if (cacheEval.effective === 'write' || cacheEval.effective === 'write-only') {
        const hasCacheStep =
          source.includes('actions/cache') ||
          Boolean(wfCacheMode) ||
          Boolean(jobCacheMode);
        if (hasCacheStep) {
          findings.push(
            makeFinding(
              'BY-035',
              findLine(source, jobCacheMode ? 'cache-mode' : 'actions/cache'),
              `PR job "${jobId}" allows cache write (cache-mode: ${cacheEval.effective})`,
              jobId,
            ),
          );
        }
      }
    }

    const stepsNode = getPairValue(jobMap, 'steps');
    const stepMaps = isSeq(stepsNode)
      ? stepsNode.items.filter((s) => isMap(s))
      : [];

    let sawAiPromptInjection = false;
    for (let stepIdx = 0; stepIdx < stepMaps.length; stepIdx++) {
      const step = stepMaps[stepIdx];
      const uses = getString(getPairValue(step, 'uses')) ?? '';
      const run = getString(getPairValue(step, 'run')) ?? '';
      const stepIf = getString(getPairValue(step, 'if')) ?? '';
      const withNode = getPairValue(step, 'with');
      const envNode = getPairValue(step, 'env');

      const withText = isMap(withNode)
        ? withNode.items
            .map((p) => `${getString(p.key) ?? ''}=${getString(p.value) ?? ''}`)
            .join(' ')
        : '';
      const envText = isMap(envNode)
        ? envNode.items
            .map((p) => `${getString(p.key) ?? ''}=${getString(p.value) ?? ''}`)
            .join(' ')
        : '';

      // BY-029: AI Agent prompt injection & prompt-to-script
      if (
        (AI_STEP_RE.test(uses) || AI_STEP_RE.test(run)) &&
        (UNTRUSTED_PROMPT_RE.test(withText) ||
          UNTRUSTED_PROMPT_RE.test(run) ||
          UNTRUSTED_PROMPT_RE.test(envText))
      ) {
        sawAiPromptInjection = true;
      } else if (sawAiPromptInjection && run) {
        findings.push(
          makeFinding(
            'BY-029',
            findLine(source, run.split(/\r?\n/)[0].trim()),
            'Shell step executes after untrusted prompt reached AI agent step',
            jobId,
            stepIdx,
          ),
        );
        sawAiPromptInjection = false;
      }

      // BY-030: Impostor commit SHAs & ref confusion
      if (uses) {
        const atIdx = uses.lastIndexOf('@');
        const ref = atIdx === -1 ? '' : uses.slice(atIdx + 1).trim();
        if (
          SHORT_HEX_SHA_RE.test(ref) ||
          /^refs\/(?:heads|tags)\//i.test(ref)
        ) {
          findings.push(
            makeFinding(
              'BY-030',
              findLine(source, uses),
              `Unverified or ambiguous ref in "${uses}"`,
              jobId,
              stepIdx,
            ),
          );
        }

        // BY-032: Archived/dead action repos & unpinned nested sub-actions
        const slug = (atIdx === -1 ? uses : uses.slice(0, atIdx)).toLowerCase();
        const isArchived = ARCHIVED_OR_DEAD_ACTIONS.some(
          (dead) => slug === dead || slug.startsWith(`${dead}/`),
        );
        const isNestedSubAction = slug.split('/').length >= 3 && !SHA40_RE.test(ref);
        if (isArchived || isNestedSubAction) {
          findings.push(
            makeFinding(
              'BY-032',
              findLine(source, uses),
              isArchived
                ? `Archived/dead action "${uses}"`
                : `Unpinned nested sub-action "${uses}"`,
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-031 at step level
      if (stepIf && SPOOFABLE_ACTOR_RE.test(stepIf)) {
        findings.push(
          makeFinding(
            'BY-031',
            findLine(source, stepIf.slice(0, 20)),
            stepIf,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-033: Over-exposed high-value AI & cloud tokens
      const tokenBlob = `${envText} ${withText} ${run}`;
      const tokenMatch = tokenBlob.match(HIGH_VALUE_TOKEN_RE);
      if (tokenMatch) {
        findings.push(
          makeFinding(
            'BY-033',
            findLine(source, tokenMatch[0]),
            `High-value token "${tokenMatch[0]}" exposed in job "${jobId}"`,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-037: Sneaky shell & argument injection even after env:
      if (run && SNEAKY_EXEC_RE.test(run)) {
        const hit = run.match(SNEAKY_EXEC_RE)?.[0]?.trim() ?? 'indirect exec';
        findings.push(
          makeFinding(
            'BY-037',
            findLine(source, hit.slice(0, 12)),
            hit,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-038: Unpinned package installs in CI
      if (run && UNPINNED_INSTALL_RE.test(run)) {
        const hit = run.match(UNPINNED_INSTALL_RE)?.[0]?.trim() ?? 'unpinned install';
        findings.push(
          makeFinding(
            'BY-038',
            findLine(source, hit),
            `Unpinned install command: "${hit}"`,
            jobId,
            stepIdx,
          ),
        );
      }
    }

    if (sawAiPromptInjection) {
      findings.push(
        makeFinding(
          'BY-029',
          findLine(source, `${jobId}:`),
          'Untrusted input reaches AI agent step',
          jobId,
        ),
      );
    }
  }

  return findings;
}
