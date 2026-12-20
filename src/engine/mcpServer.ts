import { analyzeWorkflow } from './analyzer';
import { isCompiledOrGenerated, isMap, isScalar, parseWorkflowCst } from './cstPatcher';
import { scanRepositoryFiles, type RepoFileEntry } from './repoScanner';
import {
  RULE_CATALOG_V3,
  runAllRulesV3,
  type RulePersona,
} from './rules/registryV3';

export interface McpToolDefinition {
  name: 'audit_workflow' | 'audit_repo' | 'explain_rule' | 'preview_patch';
  description: string;
  inputSchema: {
    type: 'object';
    properties: Record<string, unknown>;
    required?: string[];
  };
}

export const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'audit_workflow',
    description:
      'Analyze a single GitHub Actions workflow YAML string against BlastYAML v3.0 rules (BY-001..BY-065).',
    inputSchema: {
      type: 'object',
      properties: {
        yaml: { type: 'string', description: 'Raw workflow YAML source.' },
        filePath: { type: 'string', description: 'Optional relative file path.' },
        persona: {
          type: 'string',
          enum: ['standard', 'strict', 'auditor'],
          description: 'Rule visibility persona.',
        },
      },
      required: ['yaml'],
    },
  },
  {
    name: 'audit_repo',
    description:
      'Run whole-repo security grading, cross-workflow chain detection, and supply-chain X-ray on supplied file entries.',
    inputSchema: {
      type: 'object',
      properties: {
        files: {
          type: 'array',
          description: 'Array of { path, content, kind? } repository files.',
        },
        persona: {
          type: 'string',
          enum: ['standard', 'strict', 'auditor'],
        },
      },
      required: ['files'],
    },
  },
  {
    name: 'explain_rule',
    description:
      'Return metadata, ELI5 summary, remediation tier, and 3-line attack proof for a BlastYAML rule ID.',
    inputSchema: {
      type: 'object',
      properties: {
        ruleId: { type: 'string', description: 'Rule ID (e.g. BY-001..BY-065).' },
      },
      required: ['ruleId'],
    },
  },
  {
    name: 'preview_patch',
    description:
      'Compute surgical hardening patch metadata and tier summary without mutating any file.',
    inputSchema: {
      type: 'object',
      properties: {
        yaml: { type: 'string', description: 'Raw workflow YAML source.' },
        filePath: { type: 'string', description: 'Optional relative file path.' },
      },
      required: ['yaml'],
    },
  },
] as const;

export function inferStdinFileType(
  content: string,
): 'workflow' | 'action' | 'dependabot' | 'unknown' {
  if (!content || !content.trim()) {
    return 'unknown';
  }
  const { doc } = parseWorkflowCst(content);
  const root = doc.contents;
  if (!isMap(root)) {
    return 'unknown';
  }
  const keys = new Set(
    root.items
      .map((item) => (isScalar(item.key) ? String(item.key.value) : ''))
      .filter(Boolean),
  );

  if (keys.has('version') && keys.has('updates')) {
    return 'dependabot';
  }
  if (keys.has('runs') && (keys.has('name') || keys.has('description') || keys.has('inputs'))) {
    return 'action';
  }
  if (keys.has('on') && keys.has('jobs')) {
    return 'workflow';
  }
  return 'unknown';
}

function normalizePathSegments(rawPath: string): string | null {
  const replaced = rawPath.replace(/\\/g, '/').trim();
  if (!replaced || replaced.includes('\0')) return null;

  const isWinAbs = /^[A-Za-z]:\//.test(replaced);
  const isPosixAbs = replaced.startsWith('/');
  const prefix = isWinAbs
    ? `${replaced.slice(0, 2).toLowerCase()}/`
    : isPosixAbs
      ? '/'
      : '';
  const body = isWinAbs
    ? replaced.slice(3)
    : isPosixAbs
      ? replaced.slice(1)
      : replaced;

  const rawParts = body.split('/');
  const resolved: string[] = [];

  for (const part of rawParts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (resolved.length === 0) {
        // Escapes root or relative base
        return null;
      }
      resolved.pop();
      continue;
    }
    resolved.push(part);
  }

  return `${prefix}${resolved.join('/')}`;
}

export function isPathAllowed(
  targetPath: string,
  allowedRoots: string[],
): boolean {
  if (!targetPath || !targetPath.trim() || allowedRoots.length === 0) {
    return false;
  }
  // Reject explicit parent-traversal tokens before resolution
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(targetPath)) {
    return false;
  }
  const normalizedTarget = normalizePathSegments(targetPath);
  if (!normalizedTarget) return false;
  const targetLower = normalizedTarget.toLowerCase();

  for (const root of allowedRoots) {
    const normalizedRoot = normalizePathSegments(root);
    if (!normalizedRoot) continue;
    const rootLower = normalizedRoot.toLowerCase().replace(/\/+$/, '');
    if (
      targetLower === rootLower ||
      targetLower.startsWith(`${rootLower}/`)
    ) {
      return true;
    }
  }
  return false;
}

export interface McpToolCallResult {
  ok: boolean;
  data?: unknown;
  error?: string;
}

export function handleMcpToolCall(
  name: string,
  args: Record<string, unknown>,
  options?: { allowedRoots?: string[] },
): McpToolCallResult {
  if (name === 'audit_workflow') {
    const yaml = typeof args.yaml === 'string' ? args.yaml : '';
    if (!yaml.trim()) {
      return { ok: false, error: 'Missing required string argument "yaml".' };
    }
    const filePath =
      typeof args.filePath === 'string' ? args.filePath : undefined;
    if (filePath && options?.allowedRoots && options.allowedRoots.length > 0) {
      if (!isPathAllowed(filePath, options.allowedRoots)) {
        return {
          ok: false,
          error: `Path "${filePath}" is outside allowedRoots.`,
        };
      }
    }
    const personaRaw = args.persona;
    const persona: RulePersona =
      personaRaw === 'strict' || personaRaw === 'auditor'
        ? personaRaw
        : 'standard';

    const { doc, errors } = parseWorkflowCst(yaml);
    const findings = runAllRulesV3(yaml, doc, { filePath, persona });
    return {
      ok: true,
      data: {
        fileType: inferStdinFileType(yaml),
        parseErrors: errors.map((e) => e.message),
        totalFindings: findings.length,
        findings,
      },
    };
  }

  if (name === 'audit_repo') {
    if (!Array.isArray(args.files)) {
      return { ok: false, error: 'Missing required array argument "files".' };
    }
    const files: RepoFileEntry[] = [];
    for (const raw of args.files) {
      if (!raw || typeof raw !== 'object') {
        return { ok: false, error: 'Each file entry must be an object.' };
      }
      const rec = raw as Record<string, unknown>;
      if (typeof rec.path !== 'string' || typeof rec.content !== 'string') {
        return {
          ok: false,
          error: 'Each file entry must contain string "path" and "content".',
        };
      }
      if (options?.allowedRoots && options.allowedRoots.length > 0) {
        if (!isPathAllowed(rec.path, options.allowedRoots)) {
          return {
            ok: false,
            error: `Path "${rec.path}" is outside allowedRoots.`,
          };
        }
      }
      files.push({
        path: rec.path,
        content: rec.content,
        ...(typeof rec.kind === 'string'
          ? { kind: rec.kind as RepoFileEntry['kind'] }
          : {}),
      });
    }

    const personaRaw = args.persona;
    const persona: RulePersona =
      personaRaw === 'strict' || personaRaw === 'auditor'
        ? personaRaw
        : 'standard';

    const result = scanRepositoryFiles(files, { persona });
    return { ok: true, data: result };
  }

  if (name === 'explain_rule') {
    const ruleId =
      typeof args.ruleId === 'string' ? args.ruleId.trim().toUpperCase() : '';
    const meta = RULE_CATALOG_V3[ruleId];
    if (!meta) {
      return { ok: false, error: `Unknown ruleId "${ruleId}".` };
    }
    return {
      ok: true,
      data: {
        id: meta.id,
        title: meta.title,
        severity: meta.severity,
        tier: meta.tier,
        eli5: meta.eli5,
        attackProof: meta.attackProof,
      },
    };
  }

  if (name === 'preview_patch') {
    const yaml = typeof args.yaml === 'string' ? args.yaml : '';
    if (!yaml.trim()) {
      return { ok: false, error: 'Missing required string argument "yaml".' };
    }
    const filePath =
      typeof args.filePath === 'string'
        ? args.filePath
        : '.github/workflows/workflow.yml';
    const readOnly = isCompiledOrGenerated(yaml, filePath);
    const analysis = analyzeWorkflow(yaml, { filename: filePath });

    const tierCounts = { SAFE: 0, REVIEW: 0, MANUAL: 0 };
    for (const f of analysis.findings) {
      const tier = RULE_CATALOG_V3[f.ruleId]?.tier ?? 'REVIEW';
      tierCounts[tier]++;
    }

    return {
      ok: true,
      data: {
        filePath,
        readOnly,
        appliedFindingIds: readOnly ? [] : analysis.patch.appliedFindingIds,
        skippedFindingIds: readOnly
          ? analysis.findings.map((f) => f.id)
          : analysis.patch.skippedFindingIds,
        tierSummary: tierCounts,
        unifiedDiff: readOnly ? '' : analysis.patch.unifiedDiff,
      },
    };
  }

  return { ok: false, error: `Unknown MCP tool "${name}".` };
}
