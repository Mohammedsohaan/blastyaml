import {
  validatePolicyPack,
  type AnalysisSummary,
  type Finding,
  type HardeningPatch,
  type PolicyPack,
  type PolicyValidationResult,
} from '@/workers/client';

function escapeMarkdownCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

export function buildPrReviewMarkdown(
  findings: Finding[],
  patch: HardeningPatch | null,
  summary?: AnalysisSummary | null,
): string {
  const lines: string[] = [];
  lines.push('### BlastYAML Security Review');
  lines.push('');

  if (findings.length === 0) {
    lines.push('0 findings detected. Workflow meets BlastYAML baseline security checks.');
    return lines.join('\n');
  }

  if (summary) {
    lines.push(
      `**Blast Radius:** \`${summary.blastRadius.toUpperCase()}\` (${summary.riskScore}/100) · **Findings:** ${summary.totalFindings} (CRIT ${summary.bySeverity.critical}, HIGH ${summary.bySeverity.high}, MED ${summary.bySeverity.medium}, LOW ${summary.bySeverity.low})`,
    );
    lines.push('');
  }

  lines.push('| Rule | Severity | Location | Finding |');
  lines.push('| :--- | :--- | :--- | :--- |');

  for (const f of findings) {
    const locParts: string[] = [];
    if (f.jobId) locParts.push(`job:\`${f.jobId}\``);
    if (f.stepIndex !== undefined) locParts.push(`step:${f.stepIndex + 1}`);
    locParts.push(`L${f.range.start.line}`);
    const location = locParts.join(' ');
    lines.push(
      `| \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${escapeMarkdownCell(location)} | ${escapeMarkdownCell(f.title)} |`,
    );
  }

  if (patch && patch.unifiedDiff.trim().length > 0) {
    lines.push('');
    lines.push('#### Suggested Deterministic Hardening Diff');
    lines.push('```diff');
    lines.push(patch.unifiedDiff.trim());
    lines.push('```');
  }

  lines.push('');
  lines.push('_Generated offline by [BlastYAML](https://blastyaml.sohaan-dev.workers.dev)_');
  return lines.join('\n');
}

export function serializePolicyPack(policy: PolicyPack): string {
  return JSON.stringify(policy, null, 2);
}

export function parsePolicyPackJson(jsonText: string): PolicyValidationResult {
  try {
    const parsed: unknown = JSON.parse(jsonText);
    return validatePolicyPack(parsed);
  } catch (err) {
    return {
      valid: false,
      errors: [
        `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
      ],
    };
  }
}
