export interface AttackReplayFrame {
  stepIndex: number;
  stepId: string;
  label: string;
  detail: string;
  severity: string;
  activeStepIds: string[];
  visualState: 'pulse-red' | 'blocked-green' | 'skipped';
  blocked: boolean;
}

export interface AttackReplayState {
  hardened: boolean;
  totalFrames: number;
  blockedAtIndex: number | null;
  frames: AttackReplayFrame[];
}

export function buildAttackReplayFrames(
  steps: Array<{ id: string; label: string; detail: string; severity: string }>,
  hardened: boolean,
): AttackReplayState {
  const frames: AttackReplayFrame[] = [];
  const activeStepIds: string[] = [];
  const blockedAtIndex = hardened && steps.length > 0 ? 0 : null;

  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    if (!hardened) {
      activeStepIds.push(step.id);
      frames.push({
        stepIndex: i,
        stepId: step.id,
        label: step.label,
        detail: step.detail,
        severity: step.severity,
        activeStepIds: [...activeStepIds],
        visualState: 'pulse-red',
        blocked: false,
      });
    } else if (i === 0) {
      activeStepIds.push(step.id);
      frames.push({
        stepIndex: i,
        stepId: step.id,
        label: step.label,
        detail: step.detail,
        severity: step.severity,
        activeStepIds: [...activeStepIds],
        visualState: 'blocked-green',
        blocked: true,
      });
    } else {
      frames.push({
        stepIndex: i,
        stepId: step.id,
        label: step.label,
        detail: step.detail,
        severity: step.severity,
        activeStepIds: [...activeStepIds],
        visualState: 'skipped',
        blocked: true,
      });
    }
  }

  return {
    hardened,
    totalFrames: frames.length,
    blockedAtIndex,
    frames,
  };
}

export function traceTaintFlow(
  source: string,
  nodes: Array<{ id: string; label: string; line?: number }>,
  edges: Array<{ from: string; to: string }>,
  inputKey: string,
): {
  seedNodeIds: string[];
  reachableNodeIds: string[];
  edgeIndices: number[];
} {
  const needle = inputKey.trim().toLowerCase();
  const sourceLower = source.toLowerCase();
  const seedSet = new Set<string>();

  for (const node of nodes) {
    const labelLower = node.label.toLowerCase();
    const idLower = node.id.toLowerCase();
    if (
      needle &&
      (labelLower.includes(needle) || idLower.includes(needle))
    ) {
      seedSet.add(node.id);
    }
  }

  if (seedSet.size === 0 && needle && sourceLower.includes(needle) && nodes.length > 0) {
    seedSet.add(nodes[0].id);
  }

  const visited = new Set<string>(seedSet);
  const edgeIndexSet = new Set<number>();
  const queue = Array.from(seedSet);

  while (queue.length > 0) {
    const current = queue.shift()!;
    for (let i = 0; i < edges.length; i++) {
      const edge = edges[i];
      if (edge.from === current) {
        edgeIndexSet.add(i);
        if (!visited.has(edge.to)) {
          visited.add(edge.to);
          queue.push(edge.to);
        }
      }
    }
  }

  return {
    seedNodeIds: Array.from(seedSet),
    reachableNodeIds: Array.from(visited),
    edgeIndices: Array.from(edgeIndexSet).sort((a, b) => a - b),
  };
}

export function computeBlastRadiusFocus(
  selectedNodeId: string,
  edges: Array<{ from: string; to: string }>,
): {
  upstreamNodeIds: string[];
  downstreamNodeIds: string[];
  activeNodeIds: string[];
  dimmedNodeIds: string[];
} {
  const allNodes = new Set<string>([selectedNodeId]);
  for (const e of edges) {
    allNodes.add(e.from);
    allNodes.add(e.to);
  }

  const upstream = new Set<string>();
  const upQueue = [selectedNodeId];
  while (upQueue.length > 0) {
    const curr = upQueue.shift()!;
    for (const e of edges) {
      if (e.to === curr && !upstream.has(e.from) && e.from !== selectedNodeId) {
        upstream.add(e.from);
        upQueue.push(e.from);
      }
    }
  }

  const downstream = new Set<string>();
  const downQueue = [selectedNodeId];
  while (downQueue.length > 0) {
    const curr = downQueue.shift()!;
    for (const e of edges) {
      if (e.from === curr && !downstream.has(e.to) && e.to !== selectedNodeId) {
        downstream.add(e.to);
        downQueue.push(e.to);
      }
    }
  }

  const active = new Set<string>([
    selectedNodeId,
    ...upstream,
    ...downstream,
  ]);
  const dimmed: string[] = [];
  for (const id of allNodes) {
    if (!active.has(id)) dimmed.push(id);
  }

  return {
    upstreamNodeIds: Array.from(upstream),
    downstreamNodeIds: Array.from(downstream),
    activeNodeIds: Array.from(active),
    dimmedNodeIds: dimmed,
  };
}

export type WhatIfScenarioId =
  | 'stranger-pr'
  | 'stranger-comment'
  | 'compromised-action'
  | 'stolen-pat';

export type WhatIfTarget = 'secrets' | 'branches' | 'deploys' | 'caches';

export interface WhatIfScenario {
  id: WhatIfScenarioId;
  label: string;
  description: string;
  matchingRuleIds: readonly string[];
  targets: readonly WhatIfTarget[];
}

export const WHAT_IF_SCENARIOS: readonly WhatIfScenario[] = [
  {
    id: 'stranger-pr',
    label: 'Stranger PR',
    description: 'Untrusted external contributor opens a fork pull request.',
    matchingRuleIds: [
      'BY-001',
      'BY-008',
      'BY-013',
      'BY-017',
      'BY-021',
      'BY-025',
      'BY-026',
      'BY-035',
      'BY-052',
      'BY-053',
    ],
    targets: ['secrets', 'caches', 'branches'],
  },
  {
    id: 'stranger-comment',
    label: 'Stranger Comment',
    description: 'External user posts a crafted issue or PR comment.',
    matchingRuleIds: ['BY-002', 'BY-006', 'BY-014', 'BY-018', 'BY-029', 'BY-036', 'BY-037'],
    targets: ['secrets', 'branches', 'deploys'],
  },
  {
    id: 'compromised-action',
    label: 'Compromised Action',
    description: 'Upstream mutable action tag or SHA is hijacked.',
    matchingRuleIds: ['BY-003', 'BY-007', 'BY-023', 'BY-024', 'BY-030', 'BY-032', 'BY-057', 'BY-058'],
    targets: ['secrets', 'caches', 'deploys'],
  },
  {
    id: 'stolen-pat',
    label: 'Stolen PAT',
    description: 'Maintainer token or static cloud/publish secret leaks.',
    matchingRuleIds: ['BY-004', 'BY-005', 'BY-010', 'BY-016', 'BY-033', 'BY-040', 'BY-041', 'BY-044', 'BY-046', 'BY-061'],
    targets: ['secrets', 'branches', 'deploys'],
  },
] as const;

export function evaluateWhatIfReachability(
  activeScenarios: string[],
  ruleIds: string[],
): {
  reachableTargets: WhatIfTarget[];
  matchedRuleIds: string[];
} {
  const activeSet = new Set(activeScenarios);
  const presentRules = new Set(ruleIds);
  const targetSet = new Set<WhatIfTarget>();
  const matchedSet = new Set<string>();

  for (const scenario of WHAT_IF_SCENARIOS) {
    if (!activeSet.has(scenario.id)) continue;
    const hits = scenario.matchingRuleIds.filter((r) => presentRules.has(r));
    if (hits.length > 0) {
      for (const r of hits) matchedSet.add(r);
      for (const t of scenario.targets) targetSet.add(t);
    }
  }

  return {
    reachableTargets: Array.from(targetSet),
    matchedRuleIds: Array.from(matchedSet),
  };
}
