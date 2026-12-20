import { parseWorkflowCst } from './cstPatcher';
import { runAllRulesV3 } from './rules/registryV3';
import { analyzeWorkflow } from './analyzer';

export interface GateBreakerResult {
  expanded: string;
  shellInjectionRisk: boolean;
  detectedMarkers: string[];
  alwaysTrueWarning: boolean;
}

const SHELL_MARKERS: Array<{ label: string; token: string }> = [
  { label: 'semicolon (;)', token: ';' },
  { label: 'pipe (|)', token: '|' },
  { label: 'command substitution ($()', token: '$(' },
  { label: 'backtick (`)', token: '`' },
  { label: 'double quote (")', token: '"' },
  { label: "single quote (')", token: "'" },
  { label: 'newline', token: '\n' },
];

export function evaluateGateBreaker(
  expression: string,
  payload: string,
): GateBreakerResult {
  const expanded = expression.replace(/\$\{\{[\s\S]*?\}\}/g, payload);
  const detectedMarkers = SHELL_MARKERS.filter((m) =>
    payload.includes(m.token),
  ).map((m) => m.label);

  const alwaysTrueWarning =
    /\$\{\{[^}]+\}\}\s*(?:&&|\|\|)\s*\$\{\{[^}]+\}\}/.test(expression) ||
    /^\s*(?:true|['"][^'"]+['"])\s*$/i.test(expression.trim());

  return {
    expanded,
    shellInjectionRisk: detectedMarkers.length > 0,
    detectedMarkers,
    alwaysTrueWarning,
  };
}

export interface ActionsRulesetResult {
  ruleset: Record<string, unknown>;
  ghApiCommand: string;
  enabledControls: string[];
}

export function generateActionsRulesetPolicy(params: {
  repoFindings: string[];
  mode?: 'evaluate' | 'active';
}): ActionsRulesetResult {
  const mode = params.mode ?? 'evaluate';
  const findingsSet = new Set(params.repoFindings);
  const enabledControls = [
    'require-sha-pinning',
    'actions-lockfile-enforcement',
    'allowed-events-guard',
    'actor-authorization-guard',
  ];

  const rules: Array<Record<string, unknown>> = [
    {
      type: 'workflows',
      parameters: {
        require_sha_pinning: true,
        enforce_actions_lockfile: true,
        block_pull_request_target_fork_checkout:
          findingsSet.has('BY-001') ||
          findingsSet.has('BY-008') ||
          findingsSet.has('BY-017') ||
          true,
        require_author_association_on_issue_comment:
          findingsSet.has('BY-036') || true,
      },
    },
    {
      type: 'pull_request',
      parameters: {
        required_approving_review_count: 1,
        require_code_owner_review: true,
      },
    },
  ];

  const ruleset: Record<string, unknown> = {
    name: 'BlastYAML v3.0 Actions Security Policy',
    target: 'branch',
    enforcement: mode,
    conditions: {
      ref_name: {
        include: ['~DEFAULT_BRANCH'],
        exclude: [],
      },
    },
    rules,
  };

  const ghApiCommand =
    `gh api --method POST repos/{owner}/{repo}/rulesets --input blastyaml-ruleset.json`;

  return {
    ruleset,
    ghApiCommand,
    enabledControls,
  };
}

export interface PrSecurityDelta {
  netNewRuleIds: string[];
  resolvedRuleIds: string[];
  addedEdgeLabels: string[];
  removedEdgeLabels: string[];
}

function edgeLabel(edge: { source: string; target: string; type: string }): string {
  return `${edge.source}->${edge.target}:${edge.type}`;
}

export function computePrSecurityDelta(
  baseYaml: string,
  headYaml: string,
): PrSecurityDelta {
  const baseFindings = runAllRulesV3(baseYaml, parseWorkflowCst(baseYaml).doc);
  const headFindings = runAllRulesV3(headYaml, parseWorkflowCst(headYaml).doc);

  const baseRuleSet = new Set(baseFindings.map((f) => f.ruleId));
  const headRuleSet = new Set(headFindings.map((f) => f.ruleId));

  const netNewRuleIds = Array.from(headRuleSet).filter(
    (id) => !baseRuleSet.has(id),
  );
  const resolvedRuleIds = Array.from(baseRuleSet).filter(
    (id) => !headRuleSet.has(id),
  );

  const baseEdges = new Set(analyzeWorkflow(baseYaml).dag.edges.map(edgeLabel));
  const headEdges = new Set(analyzeWorkflow(headYaml).dag.edges.map(edgeLabel));

  const addedEdgeLabels = Array.from(headEdges).filter((e) => !baseEdges.has(e));
  const removedEdgeLabels = Array.from(baseEdges).filter((e) => !headEdges.has(e));

  return {
    netNewRuleIds,
    resolvedRuleIds,
    addedEdgeLabels,
    removedEdgeLabels,
  };
}

export interface ParallelGanttStepInput {
  id: string;
  name: string;
  startMs: number;
  durationMs: number;
  hasSecrets?: boolean;
  untrusted?: boolean;
}

export interface ParallelGanttLane {
  id: string;
  name: string;
  startMs: number;
  endMs: number;
  status: 'normal' | 'overlap-risk';
  overlapsWith: string[];
}

export interface ParallelGanttResult {
  totalDurationMs: number;
  lanes: ParallelGanttLane[];
  hasOverlapRisk: boolean;
}

export function buildParallelStepsGantt(
  steps: ParallelGanttStepInput[],
): ParallelGanttResult {
  const normalized = steps.map((s) => ({
    ...s,
    startMs: Math.max(0, s.startMs),
    endMs: Math.max(0, s.startMs) + Math.max(0, s.durationMs),
  }));

  const lanes: ParallelGanttLane[] = [];
  let totalDurationMs = 0;
  let hasOverlapRisk = false;

  for (let i = 0; i < normalized.length; i++) {
    const a = normalized[i];
    totalDurationMs = Math.max(totalDurationMs, a.endMs);
    const overlapsWith: string[] = [];

    for (let j = 0; j < normalized.length; j++) {
      if (i === j) continue;
      const b = normalized[j];
      const overlapsInTime = a.startMs < b.endMs && b.startMs < a.endMs;
      const dangerousPair =
        (Boolean(a.hasSecrets) && Boolean(b.untrusted)) ||
        (Boolean(a.untrusted) && Boolean(b.hasSecrets));
      if (overlapsInTime && dangerousPair) {
        overlapsWith.push(b.id);
      }
    }

    const risk = overlapsWith.length > 0;
    if (risk) hasOverlapRisk = true;
    lanes.push({
      id: a.id,
      name: a.name,
      startMs: a.startMs,
      endMs: a.endMs,
      status: risk ? 'overlap-risk' : 'normal',
      overlapsWith,
    });
  }

  return {
    totalDurationMs,
    lanes,
    hasOverlapRisk,
  };
}
