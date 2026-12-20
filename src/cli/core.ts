import type {
  AnalysisResult,
  Finding,
  PolicyPack,
  SarifLog,
  Severity,
} from '../engine/types';

export type CliOutputFormat = 'text' | 'sarif' | 'markdown' | 'json';
export type CliFailThreshold = Severity | 'none';

export interface ParsedCliArgs {
  command: 'scan' | 'help' | 'version' | 'mcp';
  targets: string[];
  format: CliOutputFormat;
  failOn: CliFailThreshold;
  policyPath?: string;
  outputPath?: string;
  diff?: boolean;
  noIgnores?: boolean;
  error?: string;
}

export interface FileScanResult {
  filePath: string;
  result: AnalysisResult;
}

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const VALID_FORMATS = new Set<CliOutputFormat>([
  'text',
  'sarif',
  'markdown',
  'json',
]);

const VALID_THRESHOLDS = new Set<CliFailThreshold>([
  'critical',
  'high',
  'medium',
  'low',
  'none',
]);

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  if (argv.length === 0) {
    return {
      command: 'help',
      targets: [],
      format: 'text',
      failOn: 'high',
    };
  }

  const first = argv[0];
  if (first === '--help' || first === '-h' || first === 'help') {
    return { command: 'help', targets: [], format: 'text', failOn: 'high' };
  }
  if (first === '--version' || first === '-v' || first === 'version') {
    return { command: 'version', targets: [], format: 'text', failOn: 'high' };
  }
  if (first === 'mcp') {
    return { command: 'mcp', targets: [], format: 'json', failOn: 'none' };
  }

  let startIndex = 0;
  if (first === 'scan') {
    startIndex = 1;
  }

  const targets: string[] = [];
  let format: CliOutputFormat = 'text';
  let failOn: CliFailThreshold = 'high';
  let policyPath: string | undefined;
  let outputPath: string | undefined;
  let diff = false;
  let noIgnores = false;

  for (let i = startIndex; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--diff') {
      diff = true;
      continue;
    }
    if (arg === '--no-ignores') {
      noIgnores = true;
      continue;
    }
    if (arg === '-') {
      targets.push('-');
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      return { command: 'help', targets: [], format, failOn };
    }
    if (arg === '--version' || arg === '-v') {
      return { command: 'version', targets: [], format, failOn };
    }
    if (arg === '--format' || arg === '-f') {
      const val = argv[++i];
      if (!val || !VALID_FORMATS.has(val as CliOutputFormat)) {
        return {
          command: 'scan',
          targets,
          format,
          failOn,
          error: `Invalid --format value "${val ?? ''}". Expected: text, sarif, markdown, json.`,
        };
      }
      format = val as CliOutputFormat;
      continue;
    }
    if (arg === '--fail-on') {
      const val = argv[++i];
      if (!val || !VALID_THRESHOLDS.has(val as CliFailThreshold)) {
        return {
          command: 'scan',
          targets,
          format,
          failOn,
          error: `Invalid --fail-on value "${val ?? ''}". Expected: critical, high, medium, low, none.`,
        };
      }
      failOn = val as CliFailThreshold;
      continue;
    }
    if (arg === '--policy' || arg === '-p') {
      const val = argv[++i];
      if (!val) {
        return {
          command: 'scan',
          targets,
          format,
          failOn,
          error: 'Missing file path after --policy.',
        };
      }
      policyPath = val;
      continue;
    }
    if (arg === '--output' || arg === '-o') {
      const val = argv[++i];
      if (!val) {
        return {
          command: 'scan',
          targets,
          format,
          failOn,
          error: 'Missing file path after --output.',
        };
      }
      outputPath = val;
      continue;
    }
    if (arg.startsWith('-')) {
      return {
        command: 'scan',
        targets,
        format,
        failOn,
        error: `Unknown flag "${arg}". Run "blastyaml --help" for usage.`,
      };
    }
    targets.push(arg);
  }

  return {
    command: 'scan',
    targets: targets.length > 0 ? targets : ['.github/workflows'],
    format,
    failOn,
    policyPath,
    outputPath,
    diff,
    noIgnores,
  };
}

export function shouldFailOnFindings(
  findings: Finding[],
  threshold: CliFailThreshold,
): boolean {
  if (threshold === 'none') return false;
  const minRank = SEVERITY_RANK[threshold];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= minRank);
}

export function computeExitCode(
  scans: FileScanResult[],
  threshold: CliFailThreshold,
): number {
  const hasParseErrors = scans.some((s) => s.result.workflow.parseErrors.length > 0);
  if (hasParseErrors) return 2;
  const allFindings = scans.flatMap((s) => s.result.findings);
  return shouldFailOnFindings(allFindings, threshold) ? 1 : 0;
}

function escapeMarkdownCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

export function formatTextReport(scans: FileScanResult[]): string {
  const lines: string[] = [];
  let totalFindings = 0;

  for (const scan of scans) {
    const { result, filePath } = scan;
    const errors = result.workflow.parseErrors;
    if (errors.length > 0) {
      lines.push(`[ERROR] ${filePath}: ${errors.length} YAML parse error(s)`);
      for (const err of errors) {
        lines.push(`  - ${err.message}`);
      }
      continue;
    }

    if (result.findings.length === 0) {
      lines.push(`[PASS]  ${filePath} (0 findings)`);
      continue;
    }

    totalFindings += result.findings.length;
    lines.push(
      `[FAIL]  ${filePath} (${result.findings.length} finding(s), blast: ${result.summary.blastRadius.toUpperCase()}, score: ${result.summary.riskScore}/100)`,
    );
    for (const f of result.findings) {
      const loc = `L${f.range.start.line}:${f.range.start.col}`;
      lines.push(
        `  - ${f.ruleId} [${f.severity.toUpperCase()}] ${loc} ${f.title}`,
      );
    }
  }

  lines.push('');
  lines.push(
    `Scanned ${scans.length} file(s), ${totalFindings} total finding(s).`,
  );
  return lines.join('\n');
}

export function formatMarkdownReport(scans: FileScanResult[]): string {
  const lines: string[] = [];
  lines.push('### BlastYAML Security Review');
  lines.push('');

  const allFindings = scans.flatMap((s) =>
    s.result.findings.map((f) => ({ filePath: s.filePath, finding: f })),
  );

  if (allFindings.length === 0) {
    lines.push(
      `0 findings detected across ${scans.length} workflow file(s). Meets BlastYAML baseline security checks.`,
    );
    return lines.join('\n');
  }

  lines.push('| File | Rule | Severity | Location | Finding |');
  lines.push('| :--- | :--- | :--- | :--- | :--- |');

  for (const { filePath, finding: f } of allFindings) {
    const locParts: string[] = [];
    if (f.jobId) locParts.push(`job:\`${f.jobId}\``);
    if (f.stepIndex !== undefined) locParts.push(`step:${f.stepIndex + 1}`);
    locParts.push(`L${f.range.start.line}`);
    lines.push(
      `| \`${escapeMarkdownCell(filePath)}\` | \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${escapeMarkdownCell(locParts.join(' '))} | ${escapeMarkdownCell(f.title)} |`,
    );
  }

  const diffs = scans
    .map((s) => s.result.patch.unifiedDiff.trim())
    .filter(Boolean);
  if (diffs.length > 0) {
    lines.push('');
    lines.push('#### Suggested Deterministic Hardening Diff');
    lines.push('```diff');
    lines.push(diffs.join('\n\n'));
    lines.push('```');
  }

  lines.push('');
  lines.push(
    '_Generated offline by [BlastYAML](https://blastyaml.sohaan-dev.workers.dev)_',
  );
  return lines.join('\n');
}

export function mergeSarifLogs(scans: FileScanResult[]): SarifLog {
  if (scans.length === 1) {
    return scans[0].result.sarif;
  }
  const baseRun = scans[0]?.result.sarif.runs[0];
  return {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: baseRun?.tool ?? {
          driver: {
            name: 'BlastYAML',
            version: '2.0.0',
            informationUri: 'https://github.com/blastyaml/blastyaml',
            rules: [],
          },
        },
        results: scans.flatMap((s) => s.result.sarif.runs[0]?.results ?? []),
      },
    ],
  };
}

export function formatScanOutput(
  scans: FileScanResult[],
  format: CliOutputFormat,
): string {
  switch (format) {
    case 'sarif':
      return JSON.stringify(mergeSarifLogs(scans), null, 2);
    case 'markdown':
      return formatMarkdownReport(scans);
    case 'json':
      return JSON.stringify(
        {
          filesScanned: scans.length,
          totalFindings: scans.reduce(
            (sum, s) => sum + s.result.findings.length,
            0,
          ),
          results: scans.map((s) => ({
            file: s.filePath,
            summary: s.result.summary,
            parseErrors: s.result.workflow.parseErrors,
            findings: s.result.findings,
          })),
        },
        null,
        2,
      );
    case 'text':
    default:
      return formatTextReport(scans);
  }
}

export function getCliHelpText(): string {
  return [
    'BlastYAML CLI — Offline GitHub Actions Security Analyzer',
    '',
    'Usage:',
    '  blastyaml scan [paths...|-] [options]',
    '  blastyaml mcp',
    '',
    'Options:',
    '  -f, --format <text|sarif|markdown|json>   Output format (default: text)',
    '  --fail-on <critical|high|medium|low|none> Exit non-zero threshold (default: high)',
    '  --diff                                    Dry-run unified diff preview (no disk writes)',
    '  --no-ignores                              Auditor override bypassing inline suppressions',
    '  -p, --policy <path>                       Path to custom PolicyPack JSON file',
    '  -o, --output <path>                       Write output report to file',
    '  -v, --version                             Print version',
    '  -h, --help                                Show this help message',
  ].join('\n');
}

export type { PolicyPack };
