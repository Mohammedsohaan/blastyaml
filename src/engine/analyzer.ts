import { parseDocument } from 'yaml';
import { parseWorkflow } from './parser';
import { applyPolicyToFindings } from './policy';
import { evaluateRules, RULE_DEFINITIONS } from './rules';
import type {
  AnalysisResult,
  AnalysisSummary,
  AnalyzeOptions,
  AttackPath,
  AttackPathNode,
  DagEdge,
  DagNode,
  Finding,
  HardeningPatch,
  ParsedWorkflow,
  PatchEdit,
  SarifCodeFlow,
  SarifLog,
  SarifResult,
  Severity,
} from './types';

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 30,
  high: 18,
  medium: 9,
  low: 4,
};

const EXTERNALLY_TRIGGERED_EVENTS = new Set([
  'issue_comment',
  'pull_request_target',
  'pull_request',
  'pull_request_review',
  'pull_request_review_comment',
  'issues',
  'discussion',
  'discussion_comment',
  'workflow_run',
]);

function maxSeverity(
  a: Severity | undefined,
  b: Severity | undefined,
): Severity | undefined {
  if (!a) return b;
  if (!b) return a;
  return SEVERITY_ORDER[a] <= SEVERITY_ORDER[b] ? a : b;
}

function buildDagAndAttackPaths(
  workflow: ParsedWorkflow,
  findings: Finding[],
): {
  nodes: DagNode[];
  edges: DagEdge[];
  attackPaths: AttackPath[];
} {
  const nodes: DagNode[] = [];
  const edges: DagEdge[] = [];
  const nodeMap = new Map<string, DagNode>();
  const edgeMap = new Map<string, DagEdge>();

  const addNode = (node: DagNode): DagNode => {
    const existing = nodeMap.get(node.id);
    if (existing) {
      existing.tainted = existing.tainted || node.tainted;
      existing.riskScore = Math.max(existing.riskScore, node.riskScore);
      existing.severity = maxSeverity(existing.severity, node.severity);
      return existing;
    }
    nodeMap.set(node.id, node);
    nodes.push(node);
    return node;
  };

  const addEdge = (edge: DagEdge): DagEdge => {
    const existing = edgeMap.get(edge.id);
    if (existing) {
      existing.tainted = existing.tainted || edge.tainted;
      return existing;
    }
    edgeMap.set(edge.id, edge);
    edges.push(edge);
    return edge;
  };

  // 1. Trigger nodes
  const triggerIds: string[] = [];
  for (const trigger of workflow.triggers) {
    const id = `trigger:${trigger.event}`;
    triggerIds.push(id);
    const isExternal = EXTERNALLY_TRIGGERED_EVENTS.has(trigger.event);
    addNode({
      id,
      type: 'trigger',
      label: trigger.event,
      subtitle: trigger.types ? trigger.types.join(', ') : 'workflow trigger',
      riskScore: isExternal ? 40 : 10,
      tainted: false,
      range: trigger.range,
    });
  }

  // 2. Job & step nodes
  const jobIds = new Set(workflow.jobs.map((j) => j.id));
  for (const job of workflow.jobs) {
    const jobNodeId = `job:${job.id}`;
    const runnerText = Array.isArray(job.runsOn)
      ? job.runsOn.join(', ')
      : job.runsOn ?? (job.uses ? 'reusable workflow' : 'ubuntu-latest');
    const matrixTag =
      job.matrixFanoutCount && job.matrixFanoutCount > 1
        ? ` · matrix ×${job.matrixFanoutCount}`
        : '';
    const reusableTag = job.uses ? ` · ${job.uses.split('@')[0]}` : '';
    addNode({
      id: jobNodeId,
      type: 'job',
      label: job.name ?? job.id,
      subtitle: `${runnerText}${matrixTag}${reusableTag}`,
      jobId: job.id,
      riskScore:
        job.secretsReferenced.length > 0 || job.secretsMode === 'inherit'
          ? 25
          : 10,
      tainted: false,
      range: job.range,
    });

    if (job.needs.length === 0) {
      for (const trigId of triggerIds) {
        addEdge({
          id: `edge:${trigId}->${jobNodeId}`,
          source: trigId,
          target: jobNodeId,
          type: 'triggers',
          tainted: false,
        });
      }
    } else {
      for (const dep of job.needs) {
        if (jobIds.has(dep)) {
          addEdge({
            id: `edge:job:${dep}->${jobNodeId}`,
            source: `job:${dep}`,
            target: jobNodeId,
            type: 'depends_on',
            tainted: false,
          });
        }
      }
    }

    for (const step of job.steps) {
      const stepNodeId = `job:${job.id}:step:${step.index}`;
      addNode({
        id: stepNodeId,
        type: 'step',
        label:
          step.name ??
          step.uses?.split('@')[0] ??
          `Step ${step.index + 1}`,
        subtitle: step.uses ?? (step.run ? 'run script' : 'step'),
        jobId: job.id,
        stepIndex: step.index,
        riskScore: 0,
        tainted: false,
        range: step.range,
      });
      addEdge({
        id: `edge:${jobNodeId}->${stepNodeId}`,
        source: jobNodeId,
        target: stepNodeId,
        type: 'contains',
        tainted: false,
      });
    }
  }

  // 3. Map findings to sinks & attack paths
  const attackPaths: AttackPath[] = [];
  const primaryTrigger =
    workflow.triggers.find((t) => t.event === 'pull_request_target') ??
    workflow.triggers.find((t) => t.event === 'issue_comment') ??
    workflow.triggers.find((t) => EXTERNALLY_TRIGGERED_EVENTS.has(t.event)) ??
    workflow.triggers[0];

  for (const finding of findings) {
    const job = finding.jobId
      ? workflow.jobs.find((j) => j.id === finding.jobId)
      : workflow.jobs[0];
    const step =
      job && finding.stepIndex !== undefined
        ? job.steps.find((s) => s.index === finding.stepIndex)
        : undefined;

    const jobNodeId = job ? `job:${job.id}` : undefined;
    const stepNodeId =
      job && step ? `job:${job.id}:step:${step.index}` : undefined;

    let sinkKind = 'token';
    let sinkLabel = 'GITHUB_TOKEN Abuse';
    let sinkDetail = finding.evidence;

    if (finding.ruleId === 'BY-002') {
      sinkKind = 'shell';
      sinkLabel = 'Shell Command Execution';
      sinkDetail = `Bash injection via ${finding.evidence}`;
    } else if (finding.ruleId === 'BY-001' || finding.ruleId === 'BY-008') {
      sinkKind =
        job && job.secretsReferenced.length > 0 ? 'secrets' : 'privilege';
      sinkLabel =
        job && job.secretsReferenced.length > 0
          ? `Secrets (${job.secretsReferenced.join(', ')})`
          : 'Privileged Base Context';
      sinkDetail = 'Untrusted PR code executes with base repo secrets/token';
    } else if (finding.ruleId === 'BY-003' || finding.ruleId === 'BY-007') {
      sinkKind =
        job && job.secretsReferenced.length > 0 ? 'secrets' : 'supply-chain';
      sinkLabel =
        job && job.secretsReferenced.length > 0
          ? `Secrets (${job.secretsReferenced.join(', ')})`
          : job?.uses
            ? 'Unpinned Reusable Workflow'
            : 'Mutable Action Execution';
      sinkDetail = `Unpinned ref ${finding.evidence}`;
    } else if (finding.ruleId === 'BY-006') {
      sinkKind = 'ai-agent';
      sinkLabel = 'AI Agent Tool / Shell Hijack';
      sinkDetail = `Prompt injection from ${finding.evidence}`;
    } else if (finding.ruleId === 'BY-005') {
      sinkKind = 'git-token';
      sinkLabel = 'Persisted .git/config Token';
      sinkDetail = 'GITHUB_TOKEN remains readable on disk';
    } else if (finding.ruleId === 'BY-010') {
      sinkKind = 'secrets-inherit';
      sinkLabel = 'All Repository Secrets Exposed';
      sinkDetail = finding.evidence;
    } else if (finding.ruleId === 'BY-011') {
      sinkKind = 'secret-run';
      sinkLabel = 'Secret Exposed in Shell Run';
      sinkDetail = finding.evidence;
    } else if (finding.ruleId === 'BY-012') {
      sinkKind = 'artifact-poisoning';
      sinkLabel = 'Poisoned Artifact / Head Consumption';
      sinkDetail = finding.evidence;
    } else if (finding.ruleId === 'BY-013') {
      sinkKind = 'self-hosted';
      sinkLabel = 'Self-Hosted Runner RCE';
      sinkDetail = finding.evidence;
    } else if (finding.ruleId === 'BY-014') {
      sinkKind = 'github-env';
      sinkLabel = 'GITHUB_ENV / GITHUB_PATH Hijack';
      sinkDetail = finding.evidence;
    } else if (finding.ruleId === 'BY-015') {
      sinkKind = 'harden-runner';
      sinkLabel = 'Unmonitored Egress';
      sinkDetail = finding.evidence;
    } else if (finding.ruleId === 'BY-016') {
      sinkKind = 'static-cloud';
      sinkLabel = 'Long-Lived Cloud Keys';
      sinkDetail = finding.evidence;
    }

    const sinkNodeId = `sink:${job?.id ?? 'workflow'}:${sinkKind}`;
    addNode({
      id: sinkNodeId,
      type: 'sink',
      label: sinkLabel,
      subtitle: sinkDetail,
      jobId: job?.id,
      riskScore: Math.round(finding.cvssLikeScore * 10),
      tainted: true,
      severity: finding.severity,
      range: finding.range,
    });

    const pathNodes: AttackPathNode[] = [];
    const pathEdgeIds: string[] = [];

    if (primaryTrigger) {
      const trigId = `trigger:${primaryTrigger.event}`;
      const trigNode = nodeMap.get(trigId);
      if (trigNode) {
        trigNode.tainted = true;
        trigNode.severity = maxSeverity(trigNode.severity, finding.severity);
      }
      pathNodes.push({
        nodeId: trigId,
        role: 'source',
        label: primaryTrigger.event,
        detail: `Workflow triggered by ${primaryTrigger.event}`,
        range: primaryTrigger.range,
      });

      if (jobNodeId) {
        const trigEdgeId = `edge:${trigId}->${jobNodeId}`;
        const trigEdge = edgeMap.get(trigEdgeId);
        if (trigEdge) {
          trigEdge.tainted = true;
          pathEdgeIds.push(trigEdge.id);
        } else {
          const fallbackEdge = addEdge({
            id: `edge:taint:${trigId}->${jobNodeId}`,
            source: trigId,
            target: jobNodeId,
            type: 'taint_flow',
            tainted: true,
          });
          pathEdgeIds.push(fallbackEdge.id);
        }
      }
    }

    if (jobNodeId && job) {
      const jNode = nodeMap.get(jobNodeId);
      if (jNode) {
        jNode.tainted = true;
        jNode.riskScore = Math.max(
          jNode.riskScore,
          Math.round(finding.cvssLikeScore * 10),
        );
        jNode.severity = maxSeverity(jNode.severity, finding.severity);
      }
      pathNodes.push({
        nodeId: jobNodeId,
        role: 'propagation',
        label: job.name ?? job.id,
        detail:
          job.secretsReferenced.length > 0
            ? `Job has access to secrets: ${job.secretsReferenced.join(', ')}`
            : `Job "${job.id}" executes step`,
        range: job.range,
      });
    }

    if (stepNodeId && step) {
      const sNode = nodeMap.get(stepNodeId);
      if (sNode) {
        sNode.tainted = true;
        sNode.riskScore = Math.max(
          sNode.riskScore,
          Math.round(finding.cvssLikeScore * 10),
        );
        sNode.severity = maxSeverity(sNode.severity, finding.severity);
      }
      if (jobNodeId) {
        const containId = `edge:${jobNodeId}->${stepNodeId}`;
        const cEdge = edgeMap.get(containId);
        if (cEdge) {
          cEdge.tainted = true;
          pathEdgeIds.push(cEdge.id);
        }
      }
      pathNodes.push({
        nodeId: stepNodeId,
        role: 'amplifier',
        label: step.name ?? step.uses ?? `Step ${step.index + 1}`,
        detail: finding.evidence,
        range: finding.range,
      });

      const sinkEdge = addEdge({
        id: `edge:taint:${stepNodeId}->${sinkNodeId}`,
        source: stepNodeId,
        target: sinkNodeId,
        type: 'taint_flow',
        label: finding.ruleId,
        tainted: true,
      });
      pathEdgeIds.push(sinkEdge.id);
    } else if (jobNodeId) {
      const sinkEdge = addEdge({
        id: `edge:taint:${jobNodeId}->${sinkNodeId}`,
        source: jobNodeId,
        target: sinkNodeId,
        type: 'taint_flow',
        label: finding.ruleId,
        tainted: true,
      });
      pathEdgeIds.push(sinkEdge.id);
    } else if (primaryTrigger) {
      const trigId = `trigger:${primaryTrigger.event}`;
      const sinkEdge = addEdge({
        id: `edge:taint:${trigId}->${sinkNodeId}`,
        source: trigId,
        target: sinkNodeId,
        type: 'taint_flow',
        label: finding.ruleId,
        tainted: true,
      });
      pathEdgeIds.push(sinkEdge.id);
    }

    pathNodes.push({
      nodeId: sinkNodeId,
      role: 'sink',
      label: sinkLabel,
      detail: sinkDetail,
      range: finding.range,
    });

    attackPaths.push({
      id: `attack:${finding.id}`,
      findingId: finding.id,
      title: finding.title,
      severity: finding.severity,
      nodes: pathNodes,
      edgeIds: pathEdgeIds,
    });
  }

  // 4. Propagate taint downstream across needs: job dependency edges
  let changed = true;
  while (changed) {
    changed = false;
    for (const edge of edges) {
      if (edge.type !== 'depends_on') continue;
      const srcNode = nodeMap.get(edge.source);
      const dstNode = nodeMap.get(edge.target);
      if (srcNode?.tainted && dstNode) {
        if (!edge.tainted) {
          edge.tainted = true;
          changed = true;
        }
        if (!dstNode.tainted) {
          dstNode.tainted = true;
          dstNode.severity = maxSeverity(dstNode.severity, srcNode.severity);
          dstNode.riskScore = Math.max(dstNode.riskScore, srcNode.riskScore);
          changed = true;
        }
      }
    }
  }

  return { nodes, edges, attackPaths };
}

function editsConflict(a: PatchEdit, b: PatchEdit): boolean {
  const aIsInsert = a.startOffset === a.endOffset;
  const bIsInsert = b.startOffset === b.endOffset;

  // Two zero-width insertions at the same or different offsets do not conflict
  if (aIsInsert && bIsInsert) {
    return false;
  }
  if (aIsInsert) {
    return a.startOffset > b.startOffset && a.startOffset < b.endOffset;
  }
  if (bIsInsert) {
    return b.startOffset > a.startOffset && b.startOffset < a.endOffset;
  }
  return a.startOffset < b.endOffset && b.startOffset < a.endOffset;
}

function createUnifiedDiff(
  originalText: string,
  patchedText: string,
  filename: string,
): string {
  if (originalText === patchedText) return '';

  const aLines = originalText.split(/\r?\n/);
  const bLines = patchedText.split(/\r?\n/);
  const n = aLines.length;
  const m = bLines.length;

  // Standard DP LCS table for clean hunk generation
  const dp: Uint32Array[] = Array.from(
    { length: n + 1 },
    () => new Uint32Array(m + 1),
  );
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (aLines[i] === bLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  type DiffOp = { type: ' ' | '-' | '+'; line: string; oldLine: number; newLine: number };
  const ops: DiffOp[] = [];
  let i = 0;
  let j = 0;
  let oldLine = 1;
  let newLine = 1;

  while (i < n && j < m) {
    if (aLines[i] === bLines[j]) {
      ops.push({ type: ' ', line: aLines[i], oldLine, newLine });
      i++;
      j++;
      oldLine++;
      newLine++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: '-', line: aLines[i], oldLine, newLine });
      i++;
      oldLine++;
    } else {
      ops.push({ type: '+', line: bLines[j], oldLine, newLine });
      j++;
      newLine++;
    }
  }
  while (i < n) {
    ops.push({ type: '-', line: aLines[i], oldLine, newLine });
    i++;
    oldLine++;
  }
  while (j < m) {
    ops.push({ type: '+', line: bLines[j], oldLine, newLine });
    j++;
    newLine++;
  }

  const contextLines = 3;
  const hunks: string[] = [];
  let idx = 0;

  while (idx < ops.length) {
    if (ops[idx].type === ' ') {
      idx++;
      continue;
    }
    const startIdx = Math.max(0, idx - contextLines);
    let endIdx = idx;
    while (endIdx < ops.length) {
      if (ops[endIdx].type !== ' ') {
        endIdx++;
        continue;
      }
      // Look ahead for another change within 2 * contextLines
      let nextChange = endIdx;
      while (
        nextChange < ops.length &&
        nextChange - endIdx <= contextLines * 2 &&
        ops[nextChange].type === ' '
      ) {
        nextChange++;
      }
      if (nextChange < ops.length && ops[nextChange].type !== ' ') {
        endIdx = nextChange;
      } else {
        endIdx = Math.min(ops.length, endIdx + contextLines);
        break;
      }
    }

    const slice = ops.slice(startIdx, endIdx);
    const oldStart = slice[0].oldLine;
    const newStart = slice[0].newLine;
    const oldCount = slice.filter((o) => o.type !== '+').length;
    const newCount = slice.filter((o) => o.type !== '-').length;

    const header = `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`;
    const body = slice.map((o) => `${o.type}${o.line}`);
    hunks.push([header, ...body].join('\n'));
    idx = endIdx;
  }

  if (hunks.length === 0) return '';
  return [`--- a/${filename}`, `+++ b/${filename}`, ...hunks].join('\n');
}

function applyEdits(
  rawYaml: string,
  edits: Array<PatchEdit & { order: number }>,
): string {
  // Apply edits in reverse offset order; for identical insertion offsets, preserve reverse insertion order so earlier edits appear first
  const sorted = [...edits].sort((a, b) => {
    if (b.startOffset !== a.startOffset) {
      return b.startOffset - a.startOffset;
    }
    return b.order - a.order;
  });

  let out = rawYaml;
  for (const edit of sorted) {
    out =
      out.slice(0, edit.startOffset) +
      edit.replacementText +
      out.slice(edit.endOffset);
  }
  return out;
}

function buildHardeningPatch(
  rawYaml: string,
  findings: Finding[],
  filename: string,
): HardeningPatch {
  const acceptedEdits: Array<PatchEdit & { order: number }> = [];
  const appliedFindingIds: string[] = [];
  const skippedFindingIds: string[] = [];

  let orderCounter = 0;
  for (const finding of findings) {
    if (!finding.patchEdits || finding.patchEdits.length === 0) {
      skippedFindingIds.push(finding.id);
      continue;
    }

    const hasConflict = finding.patchEdits.some((candidate) =>
      acceptedEdits.some((accepted) => editsConflict(candidate, accepted)),
    );
    if (hasConflict) {
      skippedFindingIds.push(finding.id);
      continue;
    }

    for (const edit of finding.patchEdits) {
      acceptedEdits.push({ ...edit, order: orderCounter++ });
    }
    appliedFindingIds.push(finding.id);
  }

  let patchedYaml = applyEdits(rawYaml, acceptedEdits);
  let checkDoc = parseDocument(patchedYaml, { strict: false });

  // Safety guard: if combined patch has a YAML error, greedily keep only valid finding patches
  if (checkDoc.errors.length > 0 && appliedFindingIds.length > 0) {
    const safeEdits: Array<PatchEdit & { order: number }> = [];
    const safeAppliedIds: string[] = [];
    const safeSkippedIds: string[] = [];
    let safeOrder = 0;

    for (const finding of findings) {
      if (!finding.patchEdits || finding.patchEdits.length === 0) {
        safeSkippedIds.push(finding.id);
        continue;
      }
      const hasConflict = finding.patchEdits.some((candidate) =>
        safeEdits.some((accepted) => editsConflict(candidate, accepted)),
      );
      if (hasConflict) {
        safeSkippedIds.push(finding.id);
        continue;
      }
      const candidateBatch = [
        ...safeEdits,
        ...finding.patchEdits.map((edit, idx) => ({
          ...edit,
          order: safeOrder + idx,
        })),
      ];
      const trialYaml = applyEdits(rawYaml, candidateBatch);
      const trialDoc = parseDocument(trialYaml, { strict: false });
      if (trialDoc.errors.length === 0) {
        safeEdits.push(
          ...finding.patchEdits.map((edit) => ({
            ...edit,
            order: safeOrder++,
          })),
        );
        safeAppliedIds.push(finding.id);
      } else {
        safeSkippedIds.push(finding.id);
      }
    }

    patchedYaml = applyEdits(rawYaml, safeEdits);
    checkDoc = parseDocument(patchedYaml, { strict: false });
    if (checkDoc.errors.length > 0) {
      return {
        originalYaml: rawYaml,
        patchedYaml: rawYaml,
        unifiedDiff: '',
        appliedFindingIds: [],
        skippedFindingIds: findings.map((f) => f.id),
      };
    }

    return {
      originalYaml: rawYaml,
      patchedYaml,
      unifiedDiff: createUnifiedDiff(rawYaml, patchedYaml, filename),
      appliedFindingIds: safeAppliedIds,
      skippedFindingIds: safeSkippedIds,
    };
  }

  return {
    originalYaml: rawYaml,
    patchedYaml,
    unifiedDiff: createUnifiedDiff(rawYaml, patchedYaml, filename),
    appliedFindingIds,
    skippedFindingIds,
  };
}

function severityToSarifLevel(
  severity: Severity,
): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function buildSarifLog(
  findings: Finding[],
  attackPaths: AttackPath[],
  filename: string,
): SarifLog {
  const pathByFinding = new Map<string, AttackPath>();
  for (const ap of attackPaths) {
    pathByFinding.set(ap.findingId, ap);
  }

  const results: SarifResult[] = findings.map((f) => {
    const ap = pathByFinding.get(f.id);
    const codeFlows: SarifCodeFlow[] | undefined =
      ap && ap.nodes.length > 0
        ? [
            {
              message: { text: ap.title },
              threadFlows: [
                {
                  locations: ap.nodes.map((node) => ({
                    kinds: [node.role],
                    location: {
                      message: { text: `${node.label}: ${node.detail}` },
                      physicalLocation: {
                        artifactLocation: { uri: filename },
                        region: {
                          startLine: node.range?.start.line ?? f.range.start.line,
                          startColumn: node.range?.start.col ?? f.range.start.col,
                          endLine: node.range?.end.line ?? f.range.end.line,
                          endColumn: node.range?.end.col ?? f.range.end.col,
                        },
                      },
                    },
                  })),
                },
              ],
            },
          ]
        : undefined;

    return {
      ruleId: f.ruleId,
      level: severityToSarifLevel(f.severity),
      message: { text: `${f.title} — ${f.description}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: filename },
            region: {
              startLine: f.range.start.line,
              startColumn: f.range.start.col,
              endLine: f.range.end.line,
              endColumn:
                f.range.end.line === f.range.start.line
                  ? Math.max(f.range.start.col, f.range.end.col)
                  : f.range.end.col,
            },
          },
        },
      ],
      ...(codeFlows ? { codeFlows } : {}),
    };
  });

  return {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'BlastYAML',
            version: '0.1.0',
            informationUri: 'https://github.com/blastyaml/blastyaml',
            rules: Object.values(RULE_DEFINITIONS),
          },
        },
        results,
      },
    ],
  };
}

function buildSummary(findings: Finding[]): AnalysisSummary {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  let rawScore = 0;
  for (const f of findings) {
    bySeverity[f.severity]++;
    rawScore += SEVERITY_WEIGHT[f.severity];
  }

  const riskScore = Math.min(100, rawScore);
  let blastRadius: AnalysisSummary['blastRadius'] = 'none';
  if (bySeverity.critical > 0 || riskScore >= 70) {
    blastRadius = 'critical';
  } else if (bySeverity.high > 0 || riskScore >= 40) {
    blastRadius = 'high';
  } else if (bySeverity.medium > 0 || riskScore >= 15) {
    blastRadius = 'moderate';
  } else if (findings.length > 0) {
    blastRadius = 'low';
  }

  return {
    totalFindings: findings.length,
    bySeverity,
    riskScore,
    blastRadius,
    passed: findings.length === 0,
  };
}

export function analyzeWorkflow(
  rawYaml: string,
  options: AnalyzeOptions = {},
): AnalysisResult {
  const filename = options.filename ?? '.github/workflows/workflow.yml';
  const workflow = parseWorkflow(rawYaml);

  const findings = applyPolicyToFindings(
    evaluateRules(workflow),
    options.policy,
  ).sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.range.start.line - b.range.start.line;
  });

  const { nodes, edges, attackPaths } = buildDagAndAttackPaths(
    workflow,
    findings,
  );
  const patch = buildHardeningPatch(rawYaml, findings, filename);
  const sarif = buildSarifLog(findings, attackPaths, filename);
  const summary = buildSummary(findings);

  return {
    workflow,
    dag: { nodes, edges },
    findings,
    attackPaths,
    patch,
    sarif,
    summary,
  };
}
