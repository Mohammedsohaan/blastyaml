import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
  type PatchTier,
} from '../cstPatcher';

export type InjectionMatricesRuleId =
  | 'BY-047'
  | 'BY-048'
  | 'BY-049'
  | 'BY-050'
  | 'BY-051';

export type InjectionMatricesSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface InjectionMatricesRuleMeta {
  id: InjectionMatricesRuleId;
  title: string;
  severity: InjectionMatricesSeverity;
  tier: PatchTier;
  attackProof: string;
}

export interface InjectionMatricesFinding extends InjectionMatricesRuleMeta {
  ruleId: InjectionMatricesRuleId;
  line: number;
  evidence: string;
  jobId?: string;
  stepIndex?: number;
}

export const INJECTION_MATRICES_RULES: Record<
  InjectionMatricesRuleId,
  InjectionMatricesRuleMeta
> = {
  'BY-047': {
    id: 'BY-047',
    title: '$GITHUB_OUTPUT / $GITHUB_STATE output clobbering via static delimiter',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Step writes multiline data to $GITHUB_OUTPUT or $GITHUB_STATE using static <<EOF.\n2. Attacker-controlled input embeds a line containing EOF followed by key=evil.\n3. Downstream jobs consume forged step outputs or state values.',
  },
  'BY-048': {
    id: 'BY-048',
    title: '$GITHUB_STEP_SUMMARY Markdown phishing or image exfiltration',
    severity: 'medium',
    tier: 'REVIEW',
    attackProof:
      '1. Step writes untrusted PR/issue text or external image URLs to $GITHUB_STEP_SUMMARY.\n2. GitHub renders attacker-controlled Markdown or triggers outbound image fetches.\n3. Maintainers are phished or build metadata is exfiltrated via image URLs.',
  },
  'BY-049': {
    id: 'BY-049',
    title: 'Dynamic strategy.matrix taint injection',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Job constructs strategy.matrix using fromJSON(needs.*.outputs.*) or untrusted event context.\n2. Attacker injects extra matrix entries, runner labels, or shell payloads.\n3. Workflow fans out arbitrary tainted matrix combinations across runners.',
  },
  'BY-050': {
    id: 'BY-050',
    title: 'Non-shell injection sink or service container tampering',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Untrusted expressions enter github-script, container/services options, or plaintext passwords.\n2. Attacker injects arbitrary JavaScript or Docker container arguments.\n3. Code executes inside the privileged runner or service container context.',
  },
  'BY-051': {
    id: 'BY-051',
    title: 'Runner SSRF metadata access or unverified ssh-keyscan',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Step queries 169.254.169.254 / cloud metadata IPs or appends unverified ssh-keyscan output.\n2. Attacker steals runner instance credentials or poisons ~/.ssh/known_hosts (MITM).\n3. Subsequent SSH/cloud calls connect to attacker-controlled endpoints.',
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
  ruleId: InjectionMatricesRuleId,
  line: number,
  evidence: string,
  jobId?: string,
  stepIndex?: number,
): InjectionMatricesFinding {
  const meta = INJECTION_MATRICES_RULES[ruleId];
  return {
    ...meta,
    ruleId,
    line,
    evidence,
    ...(jobId !== undefined ? { jobId } : {}),
    ...(stepIndex !== undefined ? { stepIndex } : {}),
  };
}

const STATIC_HEREDOC_OUT_RE =
  /<<-?\s*['"]?(EOF|EOT|END|DELIMITER)['"]?[^\r\n]*>>?\s*["']?\$\{?(?:GITHUB_OUTPUT|GITHUB_STATE)\}?["']?/i;
const OUTPUT_STATE_WRITE_RE =
  />>\s*["']?\$\{?(?:GITHUB_OUTPUT|GITHUB_STATE)\}?["']?/i;
const STATIC_HEREDOC_MARKER_RE = /<<-?\s*['"]?(EOF|EOT|END|DELIMITER)['"]?/i;
const SUMMARY_WRITE_RE =
  /(?:>>?\s*["']?\$\{?GITHUB_STEP_SUMMARY\}?["']?|core\.summary\.addRaw\s*\()/i;
const UNTRUSTED_EXPR_RE =
  /\b(?:github\.event\.(?:comment\.body|issue\.(?:title|body)|pull_request\.(?:title|body|head\.))|github\.head_ref)\b/i;
const EXTERNAL_MD_IMAGE_RE = /!\[[^\]]*\]\(\s*https?:\/\//i;
const MATRIX_TAINT_RE =
  /(?:fromJSON\s*\(\s*needs\.[^)]*\.outputs\.|github\.event\.(?:comment|issue|pull_request)\.)/i;
const SSRF_RE =
  /\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)\b/i;
const SSH_KEYSCAN_RE =
  /\bssh-keyscan\b[^\r\n]*>>\s*["']?(?:~|\$HOME)\/\.ssh\/known_hosts/i;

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

export function runPackInjectionAndMatrices(
  source: string,
  doc?: unknown,
  ctx?: { filePath?: string },
): InjectionMatricesFinding[] {
  void ctx;
  const findings: InjectionMatricesFinding[] = [];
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

    // BY-049: Dynamic matrix taint injection
    const strategyNode = getPairValue(jobMap, 'strategy');
    const matrixNode = getPairValue(strategyNode, 'matrix');
    if (matrixNode) {
      const matrixText = serializeNodeValues(matrixNode);
      if (MATRIX_TAINT_RE.test(matrixText)) {
        findings.push(
          makeFinding(
            'BY-049',
            findLine(source, 'matrix:'),
            `Dynamic tainted strategy.matrix in job "${jobId}"`,
            jobId,
          ),
        );
      }
    }

    // BY-050: container / services options, entrypoint, or plaintext credentials.password
    for (const key of ['container', 'services'] as const) {
      const block = getPairValue(jobMap, key);
      if (!block) continue;
      const text = serializeNodeValues(block);
      const hasPlaintextPassword =
        /password=/i.test(text) && !/\bsecrets\./i.test(text);
      const hasUntrustedContainer = UNTRUSTED_EXPR_RE.test(text);
      if (hasPlaintextPassword || hasUntrustedContainer) {
        findings.push(
          makeFinding(
            'BY-050',
            findLine(source, `${key}:`),
            hasPlaintextPassword
              ? `Plaintext credentials.password in ${key} block`
              : `Untrusted expression in ${key} block`,
            jobId,
          ),
        );
      }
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
      const withNode = getPairValue(step, 'with');
      const withText = serializeNodeValues(withNode);

      // BY-047: $GITHUB_OUTPUT / $GITHUB_STATE static heredoc delimiter
      if (
        run &&
        (STATIC_HEREDOC_OUT_RE.test(run) ||
          (OUTPUT_STATE_WRITE_RE.test(run) &&
            STATIC_HEREDOC_MARKER_RE.test(run)))
      ) {
        findings.push(
          makeFinding(
            'BY-047',
            findLine(source, 'GITHUB_'),
            'Static heredoc delimiter (e.g. <<EOF) writing to $GITHUB_OUTPUT / $GITHUB_STATE',
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-048: $GITHUB_STEP_SUMMARY Markdown phishing / external image exfil
      const summarySource = `${run} ${withText}`;
      if (
        SUMMARY_WRITE_RE.test(summarySource) &&
        (UNTRUSTED_EXPR_RE.test(summarySource) ||
          EXTERNAL_MD_IMAGE_RE.test(summarySource))
      ) {
        findings.push(
          makeFinding(
            'BY-048',
            findLine(
              source,
              summarySource.includes('core.summary')
                ? 'core.summary'
                : 'GITHUB_STEP_SUMMARY',
            ),
            'Untrusted content or external image written to $GITHUB_STEP_SUMMARY',
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-050: actions/github-script with untrusted expression interpolation
      if (
        usesLower.startsWith('actions/github-script') &&
        UNTRUSTED_EXPR_RE.test(withText)
      ) {
        findings.push(
          makeFinding(
            'BY-050',
            findLine(source, uses),
            'Untrusted expression interpolated in actions/github-script',
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-051: Runner SSRF metadata IP & unverified ssh-keyscan
      if (run) {
        const ssrfHit = run.match(SSRF_RE);
        const keyscanHit = run.match(SSH_KEYSCAN_RE);
        if (ssrfHit || keyscanHit) {
          findings.push(
            makeFinding(
              'BY-051',
              findLine(source, (ssrfHit ?? keyscanHit)![0].slice(0, 12)),
              (ssrfHit ?? keyscanHit)![0],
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
