import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
  type PatchTier,
} from '../cstPatcher';

export type SecretsPublishingRuleId =
  | 'BY-040'
  | 'BY-041'
  | 'BY-042'
  | 'BY-043'
  | 'BY-044'
  | 'BY-045'
  | 'BY-046';

export type SecretsPublishingSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface SecretsPublishingRuleMeta {
  id: SecretsPublishingRuleId;
  title: string;
  severity: SecretsPublishingSeverity;
  tier: PatchTier;
  attackProof: string;
}

export interface SecretsPublishingFinding extends SecretsPublishingRuleMeta {
  ruleId: SecretsPublishingRuleId;
  line: number;
  evidence: string;
  jobId?: string;
  stepIndex?: number;
}

export const SECRETS_PUBLISHING_RULES: Record<
  SecretsPublishingRuleId,
  SecretsPublishingRuleMeta
> = {
  'BY-040': {
    id: 'BY-040',
    title: 'Reusable workflow secrets: inherit blast radius',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Caller job invokes a reusable workflow with secrets: inherit.\n2. Every repository and environment secret is forwarded to the callee.\n3. A single flaw or hijack in the callee exposes all org/repo secrets.',
  },
  'BY-041': {
    id: 'BY-041',
    title: 'Bulk or dynamic secrets exposure (toJSON(secrets) / secrets[...])',
    severity: 'critical',
    tier: 'REVIEW',
    attackProof:
      '1. Workflow calls toJSON(secrets) or indexes secrets[...] dynamically.\n2. Secret payloads become opaque to static least-privilege review.\n3. Downstream steps can dump or exfiltrate every available secret.',
  },
  'BY-042': {
    id: 'BY-042',
    title: 'Unmasked derived secret exposure without ::add-mask::',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Step decodes or transforms a secret via fromJSON(secrets.*), jq, cut, or base64 -d.\n2. The derived plaintext value is no longer masked by GitHub Actions log redaction.\n3. Subsequent command output prints the raw secret into build logs.',
  },
  'BY-043': {
    id: 'BY-043',
    title: 'Over-scoped or non-revoked GitHub App token',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. actions/create-github-app-token omits repositories: or permission-* scoping, or sets skip-token-revoke: true.\n2. The minted installation token carries broad org-wide write privileges or persists after job end.\n3. Any compromised step abuses the token across unrelated repositories.',
  },
  'BY-044': {
    id: 'BY-044',
    title: 'Static publishing token instead of OIDC Trusted Publishing',
    severity: 'high',
    tier: 'MANUAL',
    attackProof:
      '1. Publish step uses long-lived static tokens for PyPI, npm, RubyGems, or Crates.io.\n2. npm classic 2FA-bypass tokens sunset Feb 28, 2027 and static tokens resist rotation.\n3. Token leakage enables silent supply-chain package tampering.',
  },
  'BY-045': {
    id: 'BY-045',
    title: 'Broad artifact upload path risks leaking secrets',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. actions/upload-artifact uploads ., *, .env*, .git, ~/.docker, $RUNNER_TEMP, or hidden files.\n2. Credentials or tokens written during the build are bundled into the artifact.\n3. Anyone able to download CI artifacts recovers the leaked secrets.',
  },
  'BY-046': {
    id: 'BY-046',
    title: 'Manual token-in-Git-URL or static checkout credential',
    severity: 'high',
    tier: 'REVIEW',
    attackProof:
      '1. Workflow embeds a token inside a Git remote URL or passes ssh-key / static PAT to checkout.\n2. Tokens in URLs leak into .git/config, process lists, and error logs.\n3. Later steps or compromised dependencies reuse the credential persistently.',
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

function getPermissionLevel(
  permsNode: unknown,
  scope: string,
): string | undefined {
  if (isScalar(permsNode)) {
    const val = String(permsNode.value ?? '').trim().toLowerCase();
    if (val === 'write-all') return 'write';
    if (val === 'read-all') return 'read';
  }
  if (isMap(permsNode)) {
    return getString(getPairValue(permsNode, scope))?.trim().toLowerCase();
  }
  return undefined;
}

function makeFinding(
  ruleId: SecretsPublishingRuleId,
  line: number,
  evidence: string,
  jobId?: string,
  stepIndex?: number,
): SecretsPublishingFinding {
  const meta = SECRETS_PUBLISHING_RULES[ruleId];
  return {
    ...meta,
    ruleId,
    line,
    evidence,
    ...(jobId !== undefined ? { jobId } : {}),
    ...(stepIndex !== undefined ? { stepIndex } : {}),
  };
}

const BULK_SECRETS_RE = /\b(?:toJSON\s*\(\s*secrets\s*\)|secrets\s*\[)/i;
const DERIVED_SECRET_EXPR_RE = /\bfromJSON\s*\(\s*secrets\./i;
const DERIVED_SECRET_CMD_RE = /\b(?:jq|cut|base64\s+-d)\b/i;
const PUBLISH_CMD_RE = /\b(?:npm\s+publish|gem\s+push|cargo\s+publish)\b/i;
const BROAD_ARTIFACT_PATH_RE =
  /(?:^\s*(?:\.|\*|\/)\s*$|(?:\.env|\.git|~\/\.docker|\$RUNNER_TEMP|\$\{RUNNER_TEMP\}))/im;
const GIT_URL_TOKEN_RE =
  /\bgit\s+(?:config\s+remote\.[^\r\n]+\s+|clone\s+)[^\r\n]*https:\/\/[^\s:@]+:(?:\$\{?GITHUB_TOKEN\}?|\$\{\{\s*secrets\.[^}]+\s*\}\})@/i;

export function runPackSecretsAndPublishing(
  source: string,
  doc?: unknown,
  ctx?: { filePath?: string },
): SecretsPublishingFinding[] {
  void ctx;
  const findings: SecretsPublishingFinding[] = [];
  const parsedDoc =
    doc && typeof doc === 'object' && 'contents' in doc
      ? (doc as { contents: unknown })
      : parseWorkflowCst(source).doc;
  const root = parsedDoc.contents;
  if (!isMap(root)) return findings;

  const wfPerms = getPairValue(root, 'permissions');
  const jobsNode = getPairValue(root, 'jobs');
  if (!isMap(jobsNode)) return findings;

  for (const jobItem of jobsNode.items) {
    if (!isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
    const jobId = String(jobItem.key.value);
    const jobMap = jobItem.value;
    const jobPerms = getPairValue(jobMap, 'permissions');
    const jobUses = getString(getPairValue(jobMap, 'uses'));
    const jobSecrets = getPairValue(jobMap, 'secrets');

    // BY-040: Reusable workflow secrets: inherit
    if (
      jobUses &&
      isScalar(jobSecrets) &&
      String(jobSecrets.value ?? '').trim().toLowerCase() === 'inherit'
    ) {
      findings.push(
        makeFinding(
          'BY-040',
          findLine(source, 'inherit'),
          `Job "${jobId}" passes secrets: inherit to "${jobUses}"`,
          jobId,
        ),
      );
    }

    const idTokenLevel =
      getPermissionLevel(jobPerms, 'id-token') ??
      getPermissionLevel(wfPerms, 'id-token');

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
      const stepBlob = `${envText} ${withText} ${run}`;

      // BY-041: Bulk & dynamic secrets exposure
      const bulkHit = stepBlob.match(BULK_SECRETS_RE);
      if (bulkHit) {
        findings.push(
          makeFinding(
            'BY-041',
            findLine(source, bulkHit[0]),
            bulkHit[0],
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-042: Unmasked derived secret exposure without ::add-mask::
      const hasSecretEnv = isMap(envNode)
        ? envNode.items.some((p) =>
            /\bsecrets\./i.test(getString(p.value) ?? ''),
          )
        : false;
      const derivedFromJson = DERIVED_SECRET_EXPR_RE.test(stepBlob);
      const derivedByCmd =
        hasSecretEnv && run && DERIVED_SECRET_CMD_RE.test(run);
      if (
        (derivedFromJson || derivedByCmd) &&
        !run.includes('::add-mask::')
      ) {
        findings.push(
          makeFinding(
            'BY-042',
            findLine(source, derivedFromJson ? 'fromJSON' : 'secrets.'),
            'Derived secret transformed without ::add-mask:: in same step',
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-043: Over-scoped or non-revoked GitHub App tokens
      if (usesLower.startsWith('actions/create-github-app-token')) {
        const hasOwner = Boolean(getString(getPairValue(withNode, 'owner')));
        const hasRepos = Boolean(
          getString(getPairValue(withNode, 'repositories')),
        );
        const skipRevoke =
          String(
            getString(getPairValue(withNode, 'skip-token-revoke')) ?? '',
          ).toLowerCase() === 'true';
        const hasPermScope = isMap(withNode)
          ? withNode.items.some((p) =>
              (getString(p.key) ?? '').toLowerCase().startsWith('permission-'),
            )
          : false;

        if ((hasOwner && !hasRepos) || skipRevoke || !hasPermScope) {
          findings.push(
            makeFinding(
              'BY-043',
              findLine(source, uses),
              `Over-scoped GitHub App token in "${uses}"`,
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-044: Missing OIDC Trusted Publishing
      const isPypiPublish = usesLower.startsWith('pypa/gh-action-pypi-publish');
      const isCliPublish = Boolean(run && PUBLISH_CMD_RE.test(run));
      const passesStaticPublishToken =
        /\bsecrets\./i.test(withText) ||
        /\bsecrets\.(?:NPM_TOKEN|PYPI_TOKEN|GEM_HOST_API_KEY|CARGO_REGISTRY_TOKEN|NODE_AUTH_TOKEN)\b/i.test(
          envText,
        );
      if (
        (isPypiPublish || isCliPublish) &&
        passesStaticPublishToken &&
        idTokenLevel !== 'write'
      ) {
        findings.push(
          makeFinding(
            'BY-044',
            findLine(source, isPypiPublish ? uses : (run.match(PUBLISH_CMD_RE)?.[0] ?? 'publish')),
            'Static publishing token used instead of OIDC Trusted Publishing',
            jobId,
            stepIdx,
          ),
        );
      }

      // BY-045: Secrets stored in artifacts
      if (usesLower.startsWith('actions/upload-artifact')) {
        const artifactPath = getString(getPairValue(withNode, 'path')) ?? '';
        const includeHidden =
          String(
            getString(getPairValue(withNode, 'include-hidden-files')) ?? '',
          ).toLowerCase() === 'true';
        if (BROAD_ARTIFACT_PATH_RE.test(artifactPath) || includeHidden) {
          findings.push(
            makeFinding(
              'BY-045',
              findLine(source, uses),
              includeHidden
                ? 'include-hidden-files: true on actions/upload-artifact'
                : `Broad artifact upload path "${artifactPath}"`,
              jobId,
              stepIdx,
            ),
          );
        }
      }

      // BY-046: Manual token-in-Git-URL & static checkout credentials
      const gitUrlHit = run ? run.match(GIT_URL_TOKEN_RE) : null;
      const checkoutSsh =
        usesLower.startsWith('actions/checkout') &&
        Boolean(getString(getPairValue(withNode, 'ssh-key')));
      const checkoutStaticToken =
        usesLower.startsWith('actions/checkout') &&
        /\bsecrets\./i.test(getString(getPairValue(withNode, 'token')) ?? '');

      if (gitUrlHit || checkoutSsh || checkoutStaticToken) {
        findings.push(
          makeFinding(
            'BY-046',
            findLine(
              source,
              gitUrlHit ? 'https://' : checkoutSsh ? 'ssh-key' : 'token',
            ),
            gitUrlHit
              ? 'Manual token embedded in Git URL'
              : checkoutSsh
                ? 'Static ssh-key passed to actions/checkout'
                : 'Static secret PAT passed to actions/checkout token:',
            jobId,
            stepIdx,
          ),
        );
      }
    }
  }

  return findings;
}
