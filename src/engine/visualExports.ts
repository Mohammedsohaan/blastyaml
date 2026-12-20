import {
  isMap,
  isScalar,
  isSeq,
  parseWorkflowCst,
} from './cstPatcher';
import {
  evaluateCacheMode,
  MODERN_PERMISSION_SCOPES,
} from './platform2026';
import {
  RULE_CATALOG_V3,
  type UnifiedSeverity,
} from './rules/registryV3';

export interface SplitDagComparison {
  resolvedRuleIds: string[];
  remainingRuleIds: string[];
  introducedRuleIds: string[];
  riskDeltaPercent: number;
  scoreBefore: number;
  scoreAfter: number;
}

export type HeatmapRiskLevel = 'none' | 'read' | 'write' | 'critical';

export interface SecretPermissionMatrixRow {
  filePath: string;
  jobId: string;
  cells: Record<string, HeatmapRiskLevel>;
}

export interface SecretPermissionMatrix {
  columns: string[];
  secrets: string[];
  scopes: string[];
  rows: SecretPermissionMatrixRow[];
}

export interface ShareCardSvgParams {
  title: string;
  scoreBefore: number;
  scoreAfter: number;
  findingsResolved: number;
  presetName?: string;
}

const SEVERITY_WEIGHT: Record<UnifiedSeverity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 1,
};

function computeRiskScore(ruleIds: string[]): number {
  let raw = 0;
  for (const id of ruleIds) {
    const meta = RULE_CATALOG_V3[id];
    const sev: UnifiedSeverity = meta?.severity ?? 'medium';
    raw += SEVERITY_WEIGHT[sev];
  }
  return Math.min(100, raw);
}

export function buildSplitDagComparison(
  beforeRuleIds: string[],
  afterRuleIds: string[],
): SplitDagComparison {
  const beforeUnique = Array.from(new Set(beforeRuleIds));
  const afterUnique = Array.from(new Set(afterRuleIds));
  const beforeSet = new Set(beforeUnique);
  const afterSet = new Set(afterUnique);

  const resolvedRuleIds = beforeUnique.filter((id) => !afterSet.has(id));
  const remainingRuleIds = beforeUnique.filter((id) => afterSet.has(id));
  const introducedRuleIds = afterUnique.filter((id) => !beforeSet.has(id));

  const scoreBefore = computeRiskScore(beforeUnique);
  const scoreAfter = computeRiskScore(afterUnique);
  const riskDeltaPercent =
    scoreBefore === 0
      ? scoreAfter === 0
        ? 0
        : 100
      : Math.round(((scoreAfter - scoreBefore) / scoreBefore) * 100);

  return {
    resolvedRuleIds,
    remainingRuleIds,
    introducedRuleIds,
    riskDeltaPercent,
    scoreBefore,
    scoreAfter,
  };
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

function getStringArray(node: unknown): string[] {
  if (isScalar(node) && node.value !== null && node.value !== undefined) {
    return [String(node.value)];
  }
  if (isSeq(node)) {
    return node.items
      .map((item) => getString(item))
      .filter((v): v is string => v !== undefined);
  }
  return [];
}

function extractTriggers(root: unknown): string[] {
  const onNode = getPairValue(root, 'on');
  if (isScalar(onNode) && onNode.value) return [String(onNode.value)];
  if (isSeq(onNode)) return getStringArray(onNode);
  if (isMap(onNode)) {
    return onNode.items
      .map((item) => (isScalar(item.key) ? String(item.key.value) : ''))
      .filter(Boolean);
  }
  return [];
}

function serializeNode(node: unknown): string {
  if (isScalar(node)) return String(node.value ?? '');
  if (isSeq(node)) return node.items.map(serializeNode).join(' ');
  if (isMap(node)) {
    return node.items
      .map((p) => `${serializeNode(p.key)}=${serializeNode(p.value)}`)
      .join(' ');
  }
  return '';
}

const SECRET_NAME_RE = /\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)\b/g;
const PRIVILEGED_TRIGGER_SET = new Set([
  'pull_request_target',
  'issue_comment',
  'workflow_run',
]);

function extractSecretsFromText(text: string): string[] {
  const out = new Set<string>();
  SECRET_NAME_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = SECRET_NAME_RE.exec(text)) !== null) {
    out.add(match[1]);
  }
  return Array.from(out);
}

function resolveScopeRisk(
  permsNode: unknown,
  scope: string,
  hasPrivilegedTrigger: boolean,
): HeatmapRiskLevel {
  if (isScalar(permsNode)) {
    const val = String(permsNode.value ?? '').trim().toLowerCase();
    if (val === 'write-all') {
      return hasPrivilegedTrigger || scope === 'contents' || scope === 'id-token'
        ? 'critical'
        : 'write';
    }
    if (val === 'read-all') {
      return 'read';
    }
    return 'none';
  }
  if (isMap(permsNode)) {
    const level = getString(getPairValue(permsNode, scope))
      ?.trim()
      .toLowerCase();
    if (level === 'write') {
      if (
        hasPrivilegedTrigger &&
        (scope === 'contents' || scope === 'id-token' || scope === 'actions')
      ) {
        return 'critical';
      }
      return 'write';
    }
    if (level === 'read') return 'read';
  }
  return 'none';
}

export function buildSecretPermissionMatrix(
  workflowFiles: Array<{ filePath: string; source: string; doc: unknown }>,
): SecretPermissionMatrix {
  const scopeList = [...MODERN_PERMISSION_SCOPES];
  const allSecrets = new Set<string>();
  const pendingRows: Array<{
    filePath: string;
    jobId: string;
    jobSecrets: Set<string>;
    inheritsAllSecrets: boolean;
    oidcRisk: HeatmapRiskLevel;
    cacheRisk: HeatmapRiskLevel;
    scopeRisks: Record<string, HeatmapRiskLevel>;
  }> = [];

  for (const wf of workflowFiles) {
    const parsedDoc =
      wf.doc && typeof wf.doc === 'object' && 'contents' in wf.doc
        ? (wf.doc as { contents: unknown })
        : parseWorkflowCst(wf.source).doc;
    const root = parsedDoc.contents;
    if (!isMap(root)) continue;

    const triggers = extractTriggers(root);
    const hasPrivilegedTrigger = triggers.some((t) =>
      PRIVILEGED_TRIGGER_SET.has(t.trim().toLowerCase()),
    );
    const wfPerms = getPairValue(root, 'permissions');
    const wfCacheMode = getString(getPairValue(root, 'cache-mode'));
    const wfEnvText = serializeNode(getPairValue(root, 'env'));

    const jobsNode = getPairValue(root, 'jobs');
    if (!isMap(jobsNode)) continue;

    for (const jobItem of jobsNode.items) {
      if (!isScalar(jobItem.key) || !isMap(jobItem.value)) continue;
      const jobId = String(jobItem.key.value);
      const jobMap = jobItem.value;
      const jobPerms = getPairValue(jobMap, 'permissions');
      const effectivePerms = jobPerms ?? wfPerms;
      const jobCacheMode = getString(getPairValue(jobMap, 'cache-mode'));
      const jobSecretsNode = getPairValue(jobMap, 'secrets');
      const inheritsAllSecrets =
        isScalar(jobSecretsNode) &&
        String(jobSecretsNode.value ?? '').trim().toLowerCase() === 'inherit';

      const jobText = `${wfEnvText} ${serializeNode(jobMap)}`;
      const jobSecrets = new Set<string>(extractSecretsFromText(jobText));
      for (const s of jobSecrets) allSecrets.add(s);
      if (inheritsAllSecrets) {
        allSecrets.add('* (inherit)');
      }

      const scopeRisks: Record<string, HeatmapRiskLevel> = {};
      for (const scope of scopeList) {
        scopeRisks[scope] = resolveScopeRisk(
          effectivePerms,
          scope,
          hasPrivilegedTrigger,
        );
      }

      const oidcRisk: HeatmapRiskLevel = scopeRisks['id-token'] ?? 'none';

      let cacheRisk: HeatmapRiskLevel = 'none';
      if (wfCacheMode || jobCacheMode || jobText.includes('actions/cache')) {
        const cacheEval = evaluateCacheMode(wfCacheMode, jobCacheMode, triggers);
        if (cacheEval.risk === 'critical') {
          cacheRisk = 'critical';
        } else if (
          cacheEval.effective === 'write' ||
          cacheEval.effective === 'write-only'
        ) {
          cacheRisk = 'write';
        } else if (cacheEval.effective === 'read') {
          cacheRisk = 'read';
        }
      }

      pendingRows.push({
        filePath: wf.filePath,
        jobId,
        jobSecrets,
        inheritsAllSecrets,
        oidcRisk,
        cacheRisk,
        scopeRisks,
      });
    }
  }

  const secretList = Array.from(allSecrets).sort();
  const columns = [
    ...secretList.map((s) => `secret:${s}`),
    'oidc:id-token',
    'cache-mode',
    ...scopeList,
  ];

  const rows: SecretPermissionMatrixRow[] = pendingRows.map((entry) => {
    const cells: Record<string, HeatmapRiskLevel> = {};
    for (const secret of secretList) {
      if (secret === '* (inherit)') {
        cells[`secret:${secret}`] = entry.inheritsAllSecrets
          ? 'critical'
          : 'none';
      } else {
        cells[`secret:${secret}`] = entry.jobSecrets.has(secret)
          ? entry.inheritsAllSecrets
            ? 'critical'
            : 'write'
          : 'none';
      }
    }
    cells['oidc:id-token'] = entry.oidcRisk;
    cells['cache-mode'] = entry.cacheRisk;
    for (const scope of scopeList) {
      cells[scope] = entry.scopeRisks[scope];
    }
    return {
      filePath: entry.filePath,
      jobId: entry.jobId,
      cells,
    };
  });

  return {
    columns,
    secrets: secretList,
    scopes: scopeList,
    rows,
  };
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function clampScore(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

export function renderShareCardSvg(params: ShareCardSvgParams): string {
  const title = escapeXml(params.title.trim() || 'BlastYAML Security Audit');
  const preset = params.presetName ? escapeXml(params.presetName.trim()) : '';
  const before = clampScore(params.scoreBefore);
  const after = clampScore(params.scoreAfter);
  const resolved = Math.max(0, Math.round(params.findingsResolved));
  const delta = after - before;
  const deltaText = delta <= 0 ? `${delta} pts` : `+${delta} pts`;
  const deltaColor = delta <= 0 ? '#10b981' : '#ef4444';

  const beforeBarW = Math.round((before / 100) * 420);
  const afterBarW = Math.round((after / 100) * 420);

  return [
    '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="BlastYAML security summary card">',
    '  <rect width="1200" height="630" fill="#09090b"/>',
    '  <rect x="40" y="40" width="1120" height="550" fill="#111113" stroke="#27272a" stroke-width="2"/>',
    '  <rect x="40" y="40" width="1120" height="6" fill="#ef4444"/>',
    '  <text x="88" y="112" fill="#ef4444" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="22" font-weight="700" letter-spacing="3">BLASTYAML // ZERO-BACKEND SECURITY AUDIT</text>',
    preset
      ? `  <text x="1112" y="112" text-anchor="end" fill="#a1a1aa" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="18">${preset}</text>`
      : '',
    `  <text x="88" y="196" fill="#f4f4f5" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="46" font-weight="700">${title}</text>`,
    '  <line x1="88" y1="238" x2="1112" y2="238" stroke="#27272a" stroke-width="1"/>',
    '  <rect x="88" y="276" width="320" height="190" fill="#09090b" stroke="#27272a" stroke-width="1.5"/>',
    '  <text x="114" y="316" fill="#a1a1aa" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="16" letter-spacing="2">BEFORE</text>',
    `  <text x="114" y="410" fill="#ef4444" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="84" font-weight="700">${before}</text>`,
    '  <text x="275" y="410" fill="#52525b" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="24">/100</text>',
    '  <rect x="440" y="276" width="320" height="190" fill="#09090b" stroke="#27272a" stroke-width="1.5"/>',
    '  <text x="466" y="316" fill="#a1a1aa" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="16" letter-spacing="2">AFTER</text>',
    `  <text x="466" y="410" fill="#10b981" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="84" font-weight="700">${after}</text>`,
    '  <text x="627" y="410" fill="#52525b" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="24">/100</text>',
    '  <rect x="792" y="276" width="320" height="190" fill="#09090b" stroke="#27272a" stroke-width="1.5"/>',
    '  <text x="818" y="316" fill="#a1a1aa" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="16" letter-spacing="2">RESOLVED</text>',
    `  <text x="818" y="410" fill="#f4f4f5" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="84" font-weight="700">${resolved}</text>`,
    `  <text x="818" y="446" fill="${deltaColor}" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="18">Delta: ${escapeXml(deltaText)}</text>`,
    '  <text x="88" y="520" fill="#71717a" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="14">RISK BAR</text>',
    '  <rect x="190" y="505" width="420" height="16" fill="#27272a"/>',
    `  <rect x="190" y="505" width="${beforeBarW}" height="16" fill="#ef4444"/>`,
    '  <rect x="190" y="531" width="420" height="16" fill="#27272a"/>',
    `  <rect x="190" y="531" width="${afterBarW}" height="16" fill="#10b981"/>`,
    '  <text x="1112" y="542" text-anchor="end" fill="#71717a" font-family="ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace" font-size="16">blastyaml.sohaan-dev.workers.dev</text>',
    '</svg>',
  ]
    .filter(Boolean)
    .join('\n');
}
