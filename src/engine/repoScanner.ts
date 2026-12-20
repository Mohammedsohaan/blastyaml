import { analyzeWorkflow } from './analyzer';
import {
  isCompiledOrGenerated,
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
} from './cstPatcher';
import { isSelfRepoDollarSyntax } from './platform2026';
import {
  runAllRulesV3,
  type RunAllRulesV3Options,
  type UnifiedFinding,
} from './rules/registryV3';

export type RepoFileKind =
  | 'workflow'
  | 'dependabot'
  | 'lockfile'
  | 'agentic-md'
  | 'ide-config'
  | 'other';

export interface RepoFileEntry {
  path: string;
  content: string;
  kind?: RepoFileKind;
}

export type RepoSecurityGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface RepoGradeResult {
  grade: RepoSecurityGrade;
  score: number;
}

export interface CrossWorkflowChain {
  id: string;
  kind: 'artifact-poisoning' | 'cache-poisoning' | 'reusable-secret-inheritance';
  sourceFile: string;
  targetFile: string;
  detail: string;
  severity: 'critical' | 'high';
}

export interface ActionXrayEntry {
  filePath: string;
  ref: string;
  pinned: boolean;
  mutable: boolean;
}

export interface DockerXrayEntry {
  filePath: string;
  ref: string;
  pinned: boolean;
}

export interface ActionSupplyChainXray {
  directActions: ActionXrayEntry[];
  localAndComposite: Array<{ filePath: string; ref: string }>;
  dockerFromRefs: DockerXrayEntry[];
  unpinnedRefs: Array<{
    filePath: string;
    ref: string;
    kind: 'action' | 'docker';
  }>;
}

export interface FileScanSummary {
  path: string;
  kind: RepoFileKind;
  findings: UnifiedFinding[];
  parseErrors: string[];
  readOnly: boolean;
}

export interface RepoScanResult {
  files: FileScanSummary[];
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  grade: RepoSecurityGrade;
  score: number;
  chains: CrossWorkflowChain[];
  xray: ActionSupplyChainXray;
  hardenedFiles: Record<string, string>;
}

export interface PublicRepoFetchStep {
  path: string;
  url: string;
  kind: 'api-list' | 'raw-file';
}

const SHA40_RE = /^[0-9a-f]{40}$/i;
const MUTABLE_REF_RE = /^(?:main|master|head|latest|dev|develop|trunk|v?\d+(?:\.\d+)*)$/i;

function classifyRepoFile(filePath: string): RepoFileKind {
  const norm = filePath.replace(/\\/g, '/').toLowerCase();
  if (/\.lock\.ya?ml$|actions\.lock$/i.test(norm)) return 'lockfile';
  if (/\.github\/dependabot\.ya?ml$/i.test(norm)) return 'dependabot';
  if (/\.github\/workflows\/.+\.ya?ml$/i.test(norm)) return 'workflow';
  if (
    /(?:\.claude\/settings\.json|\.vscode\/tasks\.json|\.cursorrules|\.mcp\.json|\.gemini\/)/i.test(
      norm,
    )
  ) {
    return 'ide-config';
  }
  if (/(?:agents|claude|skill)\.md$/i.test(norm)) return 'agentic-md';
  return 'other';
}

export function computeRepoSecurityGrade(
  findingsCount: number,
  criticalCount: number,
  highCount: number,
): RepoGradeResult {
  const safeTotal = Math.max(0, findingsCount);
  const safeCritical = Math.max(0, criticalCount);
  const safeHigh = Math.max(0, highCount);
  const otherCount = Math.max(0, safeTotal - safeCritical - safeHigh);

  if (safeTotal === 0) {
    return { grade: 'A+', score: 100 };
  }

  const penalty = safeCritical * 25 + safeHigh * 12 + otherCount * 4;
  const score = Math.max(0, Math.min(100, 100 - penalty));

  let grade: RepoSecurityGrade;
  if (score >= 90 && safeCritical === 0) {
    grade = 'A';
  } else if (score >= 75 && safeCritical === 0) {
    grade = 'B';
  } else if (score >= 60) {
    grade = 'C';
  } else if (score >= 40) {
    grade = 'D';
  } else {
    grade = 'F';
  }

  return { grade, score };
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

function extractTriggerNames(root: unknown): string[] {
  const onNode = getPairValue(root, 'on');
  if (isScalar(onNode) && onNode.value) return [String(onNode.value)];
  if (isSeq(onNode)) {
    return onNode.items
      .map((i) => getString(i))
      .filter((v): v is string => v !== undefined);
  }
  if (isMap(onNode)) {
    return onNode.items
      .map((i) => (isScalar(i.key) ? String(i.key.value) : ''))
      .filter(Boolean);
  }
  return [];
}

export function detectCrossWorkflowChains(
  files: RepoFileEntry[],
): CrossWorkflowChain[] {
  const chains: CrossWorkflowChain[] = [];
  const meta: Array<{
    path: string;
    name: string;
    triggers: Set<string>;
    uploadsArtifact: boolean;
    downloadsArtifact: boolean;
    writesCache: boolean;
    readsCache: boolean;
    isReusable: boolean;
    callsReusableWithInherit: string[];
  }> = [];

  for (const file of files) {
    const kind = file.kind ?? classifyRepoFile(file.path);
    if (kind !== 'workflow') continue;

    const { doc } = parseWorkflowCst(file.content);
    const root = doc.contents;
    if (!isMap(root)) continue;

    const name = getString(getPairValue(root, 'name')) ?? file.path;
    const triggers = new Set(
      extractTriggerNames(root).map((t) => t.toLowerCase()),
    );
    const lowerContent = file.content.toLowerCase();
    const uploadsArtifact = lowerContent.includes('actions/upload-artifact');
    const downloadsArtifact =
      lowerContent.includes('actions/download-artifact') ||
      /\bgh\s+run\s+download\b/i.test(file.content);
    const writesCache =
      lowerContent.includes('actions/cache') ||
      /cache-mode\s*:\s*['"]?write/i.test(file.content);
    const readsCache = lowerContent.includes('actions/cache');

    const callsReusableWithInherit: string[] = [];
    const jobsNode = getPairValue(root, 'jobs');
    if (isMap(jobsNode)) {
      for (const j of jobsNode.items) {
        if (!isMap(j.value)) continue;
        const uses = getString(getPairValue(j.value, 'uses'));
        const sec = getString(getPairValue(j.value, 'secrets'));
        if (uses && sec?.toLowerCase() === 'inherit') {
          callsReusableWithInherit.push(uses);
        }
      }
    }

    meta.push({
      path: file.path,
      name,
      triggers,
      uploadsArtifact,
      downloadsArtifact,
      writesCache,
      readsCache,
      isReusable: triggers.has('workflow_call'),
      callsReusableWithInherit,
    });
  }

  for (const src of meta) {
    const isUntrustedPrProducer =
      src.triggers.has('pull_request') ||
      src.triggers.has('pull_request_target') ||
      src.triggers.has('issues');

    if (isUntrustedPrProducer && src.uploadsArtifact) {
      for (const dst of meta) {
        if (dst.path === src.path) continue;
        if (dst.triggers.has('workflow_run') && dst.downloadsArtifact) {
          chains.push({
            id: `chain:artifact:${src.path}->${dst.path}`,
            kind: 'artifact-poisoning',
            sourceFile: src.path,
            targetFile: dst.path,
            detail: `PR workflow "${src.name}" uploads artifacts consumed by privileged workflow_run "${dst.name}".`,
            severity: 'critical',
          });
        }
      }
    }

    if (isUntrustedPrProducer && src.writesCache) {
      for (const dst of meta) {
        if (dst.path === src.path) continue;
        const isTrustedConsumer =
          dst.triggers.has('workflow_run') ||
          dst.triggers.has('push') ||
          /release|deploy/i.test(dst.name) ||
          /release|deploy/i.test(dst.path);
        if (isTrustedConsumer && dst.readsCache) {
          chains.push({
            id: `chain:cache:${src.path}->${dst.path}`,
            kind: 'cache-poisoning',
            sourceFile: src.path,
            targetFile: dst.path,
            detail: `PR workflow "${src.name}" writes cache potentially restored by trusted workflow "${dst.name}".`,
            severity: 'high',
          });
        }
      }
    }

    for (const targetRef of src.callsReusableWithInherit) {
      const target = meta.find(
        (m) =>
          m.isReusable &&
          (targetRef.includes(m.path) || m.path.endsWith(targetRef.replace(/^\.\//, ''))),
      );
      chains.push({
        id: `chain:reusable:${src.path}->${target?.path ?? targetRef}`,
        kind: 'reusable-secret-inheritance',
        sourceFile: src.path,
        targetFile: target?.path ?? targetRef,
        detail: `Caller "${src.name}" passes secrets: inherit to "${targetRef}".`,
        severity: 'critical',
      });
    }
  }

  return chains;
}

export function buildActionSupplyChainXray(
  files: RepoFileEntry[],
): ActionSupplyChainXray {
  const directActions: ActionXrayEntry[] = [];
  const localAndComposite: Array<{ filePath: string; ref: string }> = [];
  const dockerFromRefs: DockerXrayEntry[] = [];
  const unpinnedRefs: Array<{
    filePath: string;
    ref: string;
    kind: 'action' | 'docker';
  }> = [];

  for (const file of files) {
    // uses: entries
    const usesMatches = file.content.matchAll(
      /^\s*(?:-\s*)?uses\s*:\s*['"]?([^\s'"#]+)/gm,
    );
    for (const m of usesMatches) {
      const ref = m[1].trim();
      if (!ref) continue;
      if (ref.startsWith('docker://')) {
        const pinned = /@sha256:[0-9a-f]{64}/i.test(ref);
        dockerFromRefs.push({ filePath: file.path, ref, pinned });
        if (!pinned) {
          unpinnedRefs.push({ filePath: file.path, ref, kind: 'docker' });
        }
        continue;
      }
      if (
        ref.startsWith('./') ||
        ref.startsWith('../') ||
        isSelfRepoDollarSyntax(ref)
      ) {
        localAndComposite.push({ filePath: file.path, ref });
        continue;
      }
      const atIdx = ref.lastIndexOf('@');
      const tag = atIdx === -1 ? '' : ref.slice(atIdx + 1);
      const pinned = SHA40_RE.test(tag);
      const mutable = !pinned && (tag === '' || MUTABLE_REF_RE.test(tag));
      directActions.push({ filePath: file.path, ref, pinned, mutable });
      if (!pinned) {
        unpinnedRefs.push({ filePath: file.path, ref, kind: 'action' });
      }
    }

    // Dockerfile FROM entries
    const fromMatches = file.content.matchAll(/^\s*FROM\s+([^\s]+)/gim);
    for (const m of fromMatches) {
      const img = m[1].trim();
      if (img.toLowerCase() === 'scratch') continue;
      const pinned = /@sha256:[0-9a-f]{64}/i.test(img);
      dockerFromRefs.push({ filePath: file.path, ref: img, pinned });
      if (!pinned) {
        unpinnedRefs.push({ filePath: file.path, ref: img, kind: 'docker' });
      }
    }
  }

  return {
    directActions,
    localAndComposite,
    dockerFromRefs,
    unpinnedRefs,
  };
}

export function scanRepositoryFiles(
  files: RepoFileEntry[],
  options?: Omit<RunAllRulesV3Options, 'filePath'>,
): RepoScanResult {
  const hasCodeowners =
    options?.hasCodeowners ??
    files.some((f) => /codeowners$/i.test(f.path.replace(/\\/g, '/')));

  const ideConfigFiles: Record<string, string> = {
    ...(options?.ideConfigFiles ?? {}),
  };
  for (const f of files) {
    const kind = f.kind ?? classifyRepoFile(f.path);
    if (kind === 'ide-config') {
      ideConfigFiles[f.path] = f.content;
    }
  }

  const fileSummaries: FileScanSummary[] = [];
  const hardenedFiles: Record<string, string> = {};
  let totalFindings = 0;
  let criticalCount = 0;
  let highCount = 0;

  for (const f of files) {
    const kind = f.kind ?? classifyRepoFile(f.path);
    const readOnly = isCompiledOrGenerated(f.content, f.path);

    if (kind === 'workflow' || kind === 'dependabot') {
      const { doc, errors } = parseWorkflowCst(f.content);
      const findings = runAllRulesV3(f.content, doc, {
        ...options,
        filePath: f.path,
        hasCodeowners,
        ideConfigFiles,
      });

      totalFindings += findings.length;
      for (const item of findings) {
        if (item.severity === 'critical') criticalCount++;
        else if (item.severity === 'high') highCount++;
      }

      fileSummaries.push({
        path: f.path,
        kind,
        findings,
        parseErrors: errors.map((e) => e.message),
        readOnly,
      });

      if (kind === 'workflow' && !readOnly && errors.length === 0) {
        hardenedFiles[f.path] = analyzeWorkflow(f.content, {
          filename: f.path,
        }).patch.patchedYaml;
      } else {
        hardenedFiles[f.path] = f.content;
      }
    } else {
      fileSummaries.push({
        path: f.path,
        kind,
        findings: [],
        parseErrors: [],
        readOnly,
      });
      hardenedFiles[f.path] = f.content;
    }
  }

  const { grade, score } = computeRepoSecurityGrade(
    totalFindings,
    criticalCount,
    highCount,
  );
  const chains = detectCrossWorkflowChains(files);
  const xray = buildActionSupplyChainXray(files);

  return {
    files: fileSummaries,
    totalFindings,
    criticalCount,
    highCount,
    grade,
    score,
    chains,
    xray,
    hardenedFiles,
  };
}

export function buildPublicRepoFetchPlan(
  owner: string,
  repo: string,
  branch = 'main',
): PublicRepoFetchStep[] {
  const cleanOwner = owner.trim();
  const cleanRepo = repo.trim();
  const cleanBranch = branch.trim() || 'main';
  if (
    !cleanOwner ||
    !cleanRepo ||
    /[\\/\s?#]|\.\./.test(cleanOwner) ||
    /[\\/\s?#]|\.\./.test(cleanRepo) ||
    /[\s?#]|\.\./.test(cleanBranch)
  ) {
    throw new Error('Invalid owner, repo, or branch name for fetch plan.');
  }

  const rawBase = `https://raw.githubusercontent.com/${cleanOwner}/${cleanRepo}/${cleanBranch}`;

  return [
    {
      path: '.github/workflows',
      url: `https://api.github.com/repos/${cleanOwner}/${cleanRepo}/contents/.github/workflows?ref=${encodeURIComponent(cleanBranch)}`,
      kind: 'api-list',
    },
    {
      path: '.github/dependabot.yml',
      url: `${rawBase}/.github/dependabot.yml`,
      kind: 'raw-file',
    },
    {
      path: '.github/workflows/actions.lock',
      url: `${rawBase}/.github/workflows/actions.lock`,
      kind: 'raw-file',
    },
    {
      path: '.claude/settings.json',
      url: `${rawBase}/.claude/settings.json`,
      kind: 'raw-file',
    },
    {
      path: '.vscode/tasks.json',
      url: `${rawBase}/.vscode/tasks.json`,
      kind: 'raw-file',
    },
    {
      path: '.cursorrules',
      url: `${rawBase}/.cursorrules`,
      kind: 'raw-file',
    },
    {
      path: '.mcp.json',
      url: `${rawBase}/.mcp.json`,
      kind: 'raw-file',
    },
  ];
}
