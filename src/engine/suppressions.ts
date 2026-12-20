export interface InlineIgnore {
  line: number;
  ruleId: string;
  source: 'blastyaml' | 'zizmor';
  rawRuleId: string;
  reason?: string;
  expires?: string;
}

const ZIZMOR_TO_BLASTYAML: Record<string, string> = {
  'unpinned-uses': 'BY-003',
  'excessive-permissions': 'BY-004',
  'template-injection': 'BY-002',
  artipacked: 'BY-005',
  'cache-poisoning': 'BY-017',
  'dangerous-triggers': 'BY-001',
  'self-hosted-runner': 'BY-013',
  'impostor-commit': 'BY-018',
  'github-env': 'BY-014',
  obfuscation: 'BY-019',
  'unsound-contains': 'BY-020',
  'unsound-condition': 'BY-021',
  'bot-conditions': 'BY-022',
  'ref-confusion': 'BY-023',
  'use-trusted-publishing': 'BY-024',
  'unredacted-secrets': 'BY-011',
  'secrets-inherit': 'BY-010',
  'dependabot-cooldown': 'BY-025',
};

const INLINE_IGNORE_RE =
  /#\s*(blastyaml|zizmor)\s*:\s*ignore\s*\[\s*([^\]]+)\s*\](?:\s*--\s*([^(\r\n]+?))?(?:\s*\(\s*expires\s*:\s*(\d{4}-\d{2}-\d{2})\s*\))?\s*$/i;

const BLOCK_SCALAR_IF_RE = /^if\s*:\s*[|>]-?\s*\r?\n([\s\S]*)$/;
const LOCALHOST_CURL_RE =
  /\bcurl\b[^\r\n]*(?:localhost|127\.0\.0\.1|\[\:\:1\])/i;
const VERIFIED_CURL_RE = /\bcurl\b/i;
const SHA256_CHECK_RE = /\bsha256sum\s+-c\b/i;
const MUTATING_CURL_RE =
  /(?:\|\s*(?:sh|bash|pwsh|powershell)\b|-X\s*(?:POST|PUT|PATCH|DELETE)|--data\b|\s-d\s)/i;

export function parseInlineIgnores(source: string): InlineIgnore[] {
  const results: InlineIgnore[] = [];
  const lines = source.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(INLINE_IGNORE_RE);
    if (!match) continue;

    const directiveSource = match[1].toLowerCase() as 'blastyaml' | 'zizmor';
    const rawIds = match[2]
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const reason = match[3]?.trim() || undefined;
    const expires = match[4]?.trim() || undefined;

    for (const rawRuleId of rawIds) {
      if (directiveSource === 'zizmor') {
        const mapped = ZIZMOR_TO_BLASTYAML[rawRuleId.toLowerCase()];
        if (!mapped) continue;
        results.push({
          line: i + 1,
          ruleId: mapped,
          source: 'zizmor',
          rawRuleId,
          ...(reason ? { reason } : {}),
          ...(expires ? { expires } : {}),
        });
      } else {
        results.push({
          line: i + 1,
          ruleId: rawRuleId.toUpperCase(),
          source: 'blastyaml',
          rawRuleId,
          ...(reason ? { reason } : {}),
          ...(expires ? { expires } : {}),
        });
      }
    }
  }

  return results;
}

export function evaluateSuppressors(ctx: {
  filePath?: string;
  source?: string;
  run?: string;
  ifExpr?: string;
  jobNeeds?: string[];
  jobIf?: string;
}): { suppress: boolean; reason?: string; tag?: string } {
  if (ctx.filePath && /copilot-setup-steps\.ya?ml$/i.test(ctx.filePath)) {
    return {
      suppress: true,
      tag: 'copilot-setup-steps',
      reason:
        'copilot-setup-steps.yml intentionally omits concurrency limits and uses anonymous setup definitions.',
    };
  }

  if (ctx.ifExpr) {
    const trimmed = ctx.ifExpr.trim();
    const blockMatch = trimmed.match(BLOCK_SCALAR_IF_RE);
    if (blockMatch) {
      const nonEmptyLines = blockMatch[1]
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (nonEmptyLines.length === 1) {
        return {
          suppress: true,
          tag: 'block-scalar-newline',
          reason:
            'Single-expression block scalar if: contains only a trailing newline.',
        };
      }
    } else if (/^[^\r\n]+\r?\n$/.test(ctx.ifExpr)) {
      return {
        suppress: true,
        tag: 'block-scalar-newline',
        reason:
          'Single-expression block scalar if: contains only a trailing newline.',
      };
    }
  }

  if (
    ctx.jobNeeds?.includes('activation') &&
    ctx.jobIf &&
    /needs\.activation\.outputs\./.test(ctx.jobIf)
  ) {
    return {
      suppress: true,
      tag: 'activation-gate',
      reason:
        'Job is gated behind needs.activation.outputs.* from an activation job.',
    };
  }

  if (ctx.run && VERIFIED_CURL_RE.test(ctx.run)) {
    if (LOCALHOST_CURL_RE.test(ctx.run) && !MUTATING_CURL_RE.test(ctx.run)) {
      return {
        suppress: true,
        tag: 'verified-download-or-localhost',
        reason: 'Read-only curl poll targets localhost / 127.0.0.1.',
      };
    }
    if (SHA256_CHECK_RE.test(ctx.run) && !MUTATING_CURL_RE.test(ctx.run)) {
      return {
        suppress: true,
        tag: 'verified-download-or-localhost',
        reason: 'Download is verified with sha256sum -c.',
      };
    }
  }

  return { suppress: false };
}

function getDateOnly(nowIso?: string): string {
  const base = nowIso ? nowIso : new Date().toISOString();
  return base.slice(0, 10);
}

export function applySuppressions<
  T extends { ruleId: string; line: number; fingerprint?: string },
>(
  findings: T[],
  ignores: InlineIgnore[],
  baselineFingerprints: string[] = [],
  options?: { nowIso?: string; noIgnores?: boolean },
): {
  active: T[];
  suppressed: Array<{ finding: T; reason: string; source: 'inline' | 'baseline' }>;
  expiredIgnores: InlineIgnore[];
  unusedIgnores: InlineIgnore[];
  unusedBaselineEntries: string[];
} {
  if (options?.noIgnores) {
    return {
      active: [...findings],
      suppressed: [],
      expiredIgnores: [],
      unusedIgnores: [],
      unusedBaselineEntries: [],
    };
  }

  const today = getDateOnly(options?.nowIso);
  const expiredIgnores: InlineIgnore[] = [];
  const validIgnores: InlineIgnore[] = [];
  const usedIgnoreIndices = new Set<number>();

  for (const ignore of ignores) {
    if (ignore.expires && ignore.expires < today) {
      expiredIgnores.push(ignore);
    } else {
      validIgnores.push(ignore);
    }
  }

  const baselineSet = new Set(baselineFingerprints);
  const usedBaseline = new Set<string>();
  const active: T[] = [];
  const suppressed: Array<{
    finding: T;
    reason: string;
    source: 'inline' | 'baseline';
  }> = [];

  for (const finding of findings) {
    const fRuleUpper = finding.ruleId.toUpperCase();
    const matchIndex = validIgnores.findIndex(
      (ignore) =>
        ignore.ruleId.toUpperCase() === fRuleUpper &&
        (ignore.line === finding.line || ignore.line === finding.line - 1),
    );

    if (matchIndex !== -1) {
      const matched = validIgnores[matchIndex];
      usedIgnoreIndices.add(matchIndex);
      suppressed.push({
        finding,
        source: 'inline',
        reason:
          matched.reason ??
          `Suppressed by ${matched.source}:ignore[${matched.rawRuleId}] on line ${matched.line}.`,
      });
      continue;
    }

    if (finding.fingerprint && baselineSet.has(finding.fingerprint)) {
      usedBaseline.add(finding.fingerprint);
      suppressed.push({
        finding,
        source: 'baseline',
        reason: `Suppressed by baseline fingerprint ${finding.fingerprint}.`,
      });
      continue;
    }

    active.push(finding);
  }

  const unusedIgnores = validIgnores.filter(
    (_, idx) => !usedIgnoreIndices.has(idx),
  );
  const unusedBaselineEntries = baselineFingerprints.filter(
    (fp) => !usedBaseline.has(fp),
  );

  return {
    active,
    suppressed,
    expiredIgnores,
    unusedIgnores,
    unusedBaselineEntries,
  };
}
