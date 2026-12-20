import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
  type PatchTier,
} from '../cstPatcher';

export type CheckoutTriggersRuleId =
  | 'BY-052'
  | 'BY-053'
  | 'BY-054'
  | 'BY-055'
  | 'BY-056';

export type CheckoutTriggersSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface CheckoutTriggersRuleMeta {
  id: CheckoutTriggersRuleId;
  title: string;
  severity: CheckoutTriggersSeverity;
  tier: PatchTier;
  attackProof: string;
}

export interface CheckoutTriggersFinding extends CheckoutTriggersRuleMeta {
  ruleId: CheckoutTriggersRuleId;
  line: number;
  evidence: string;
  jobId?: string;
  stepIndex?: number;
}

export const CHECKOUT_TRIGGERS_RULES: Record<
  CheckoutTriggersRuleId,
  CheckoutTriggersRuleMeta
> = {
  'BY-052': {
    id: 'BY-052',
    title: 'Untrusted checkout TOCTOU (mutable PR branch ref vs head.sha)',
    severity: 'high',
    tier: 'SAFE',
    attackProof:
      '1. pull_request_target checks out mutable github.head_ref / head.ref instead of head.sha.\n2. Attacker force-pushes new malicious commits after approval or gate checks.\n3. Workflow executes unreviewed attacker code under privileged base context.',
  },
  'BY-053': {
    id: 'BY-053',
    title: 'Checkout v7 fork-guard bypass or manual PR fetch',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Step enables allow-unsafe-pr-checkout: true or runs gh pr checkout / git fetch pull/$N/head.\n2. Action bypasses checkout fork-safety guards and fetches untrusted fork commits.\n3. Attacker code executes with base-repo secrets and write tokens.',
  },
  'BY-054': {
    id: 'BY-054',
    title: 'Broken if: gate logic (always-true expression / unsound contains)',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Job or step uses ${{ a }} && ${{ b }}, unsound contains(), or prefix match in if:.\n2. Non-empty strings evaluate truthy in GitHub Actions even when representing false.\n3. Security gate silently fails open and allows untrusted execution.',
  },
  'BY-055': {
    id: 'BY-055',
    title: 'Secondary trigger or dynamic environment bypass trap',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Workflow trusts repository_dispatch payload, workflow_dispatch inputs, release text, or empty environment fallback.\n2. Attacker supplies unexpected payloads or skips environment protection rules.\n3. Unprotected job accesses production credentials without required reviewers.',
  },
  'BY-056': {
    id: 'BY-056',
    title: 'AI Agent open-user trigger or excessive tool grants',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. AI agent step sets allowed_non_write_users: "*" or grants Bash/Write/Edit/WebFetch/*.\n2. Any external user triggers the agent with adversarial prompt instructions.\n3. Agent executes arbitrary shell commands or exfiltrates repository secrets.',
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

function serializeNodeValues(node: unknown): string {
  if (isScalar(node)) return String(node.value ?? '');
  if (isSeq(node)) return node.items.map(serializeNodeValues).join(' ');
  if (isMap(node)) {
    return node.items
      .map((p) => `${serializeNodeValues(p.key)}=${serializeNodeValues(p.value)}`)
      .join(' ');
  }
  return '';
}

function makeFinding(
  ruleId: CheckoutTriggersRuleId,
  line: number,
  evidence: string,
  jobId?: string,
  stepIndex?: number,
): CheckoutTriggersFinding {
  const meta = CHECKOUT_TRIGGERS_RULES[ruleId];
  return {
    ...meta,
    ruleId,
    line,
    evidence,
    ...(jobId !== undefined ? { jobId } : {}),
    ...(stepIndex !== undefined ? { stepIndex } : {}),
  };
}

const MUTABLE_PR_REF_RE =
  /(?:\bgithub\.head_ref\b|\bgithub\.event\.pull_request\.head\.ref\b)/i;
const MANUAL_PR_FETCH_RE =
  /(?:\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\r\n]*\bpull\/[^\r\n]*\/head\b)/i;
const BROKEN_IF_DOUBLE_EXPR_RE = /\$\{\{[^}]+\}\}\s*(?:&&|\|\|)\s*\$\{\{[^}]+\}\}/;
const UNSOUND_CONTAINS_RE = /\bcontains\s*\(\s*['"][^'"]+['"]\s*,/i;
const UNSOUND_PREFIX_MATCH_RE =
  /\bstartsWith\s*\(\s*github\.(?:head_ref|ref|event\.pull_request\.head\.ref)\s*,/i;
const SECONDARY_TRIGGER_PAYLOAD_RE =
  /\b(?:github\.event\.client_payload\.|github\.event\.inputs\.|github\.event\.release\.(?:name|body))/i;
const EMPTY_ENV_FALLBACK_RE = /\|\|\s*['"]['"]/;
const AI_DANGEROUS_TOOLS_RE =
  /\b(?:Bash|Write|Edit|WebFetch)\b|^\s*\*\s*$/i;

export function runPackCheckoutAndTriggers(
  source: string,
  doc?: unknown,
  ctx?: { filePath?: string },
): CheckoutTriggersFinding[] {
  void ctx;
  const findings: CheckoutTriggersFinding[] = [];
  const parsedDoc =
    doc && typeof doc === 'object' && 'contents' in doc
      ? (doc as { contents: unknown })
      : parseWorkflowCst(source).doc;
  const root = parsedDoc.contents;
  if (!isMap(root)) return findings;

  const triggers = extractTriggers(root);
  const triggerSet = new Set(triggers.map((t) => t.toLowerCase()));
  const hasPrt = triggerSet.has('pull_request_target');

  const jobsNode = getPairValue(root, 'jobs');
  if (!isMap(jobsNode)) return findings;

  for (const jobItem of jobsNode.items) {
    if (!isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
    const jobId = String(jobItem.key.value);
    const jobMap = jobItem.value;
    const jobIf = getString(getPairValue(jobMap, 'if')) ?? '';
    const jobEnvNode = getPairValue(jobMap, 'environment');
    const jobEnvText = serializeNodeValues(jobEnvNode);

    // BY-054: Broken job-level if: gate logic
    if (
      jobIf &&
      (BROKEN_IF_DOUBLE_EXPR_RE.test(jobIf) ||
        UNSOUND_CONTAINS_RE.test(jobIf) ||
        UNSOUND_PREFIX_MATCH_RE.test(jobIf))
    ) {
      findings.push(
        makeFinding(
          'BY-054',
          findLine(source, jobIf.slice(0, 18)),
          jobIf,
          jobId,
        ),
      );
    }

    // BY-055: Dynamic environment empty fallback
    if (jobEnvText && EMPTY_ENV_FALLBACK_RE.test(jobEnvText)) {
      findings.push(
        makeFinding(
          'BY-055',
          findLine(source, 'environment:'),
          `Dynamic environment fallback to empty string in job "${jobId}"`,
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
      const usesLower = uses.toLowerCase();
      const run = getString(getPairValue(step, 'run')) ?? '';
      const stepIf = getString(getPairValue(step, 'if')) ?? '';
      const withNode = getPairValue(step, 'with');
      const withText = serializeNodeValues(withNode);

      // BY-052: Untrusted checkout TOCTOU (mutable ref instead of head.sha)
      if (hasPrt && usesLower.startsWith('actions/checkout')) {
        const refVal = getString(getPairValue(withNode, 'ref')) ?? '';
        if (MUTABLE_PR_REF_RE.test(refVal)) {
          findings.push(
            makeFinding(
              'BY-052',
              findLine(source, refVal),
              `Mutable PR ref "${refVal}" in pull_request_target checkout (use head.sha)`,
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-053: Checkout v7 fork-guard bypass & manual PR fetch
      const allowUnsafe = getString(
        getPairValue(withNode, 'allow-unsafe-pr-checkout'),
      );
      if (
        allowUnsafe !== undefined &&
        (allowUnsafe.trim().toLowerCase() === 'true' ||
          allowUnsafe.includes('${{'))
      ) {
        findings.push(
          makeFinding(
            'BY-053',
            findLine(source, 'allow-unsafe-pr-checkout'),
            `allow-unsafe-pr-checkout: ${allowUnsafe}`,
            jobId,
            stepIdx,
          ),
        );
      } else if (run && MANUAL_PR_FETCH_RE.test(run)) {
        const hit = run.match(MANUAL_PR_FETCH_RE)?.[0] ?? 'manual PR fetch';
        findings.push(
          makeFinding(
            'BY-053',
            findLine(source, hit.slice(0, 12)),
            hit,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-054: Broken step-level if: gate logic
      if (
        stepIf &&
        (BROKEN_IF_DOUBLE_EXPR_RE.test(stepIf) ||
          UNSOUND_CONTAINS_RE.test(stepIf) ||
          UNSOUND_PREFIX_MATCH_RE.test(stepIf))
      ) {
        findings.push(
          makeFinding(
            'BY-054',
            findLine(source, stepIf.slice(0, 18)),
            stepIf,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-055: Secondary trigger payloads in run:/with:
      const payloadHit = `${run} ${withText}`.match(SECONDARY_TRIGGER_PAYLOAD_RE);
      if (payloadHit) {
        findings.push(
          makeFinding(
            'BY-055',
            findLine(source, payloadHit[0]),
            `Secondary trigger payload "${payloadHit[0]}" interpolated directly`,
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-056: AI Agent open-user triggers & excessive tool grants
      const allowedNonWrite = getString(
        getPairValue(withNode, 'allowed_non_write_users'),
      );
      const allowedTools =
        getString(getPairValue(withNode, 'allowed_tools')) ??
        getString(getPairValue(withNode, 'allowedTools')) ??
        getString(getPairValue(withNode, 'tools')) ??
        '';
      if (
        (allowedNonWrite && allowedNonWrite.trim() === '*') ||
        (allowedTools && AI_DANGEROUS_TOOLS_RE.test(allowedTools))
      ) {
        findings.push(
          makeFinding(
            'BY-056',
            findLine(
              source,
              allowedNonWrite?.trim() === '*'
                ? 'allowed_non_write_users'
                : 'allowed_tools',
            ),
            allowedNonWrite?.trim() === '*'
              ? 'allowed_non_write_users: "*"'
              : `Excessive AI agent tool grants: "${allowedTools}"`,
            jobId,
            stepIdx,
          ),
        );
      }
    }
  }

  return findings;
}
