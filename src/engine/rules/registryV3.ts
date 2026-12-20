import { parseWorkflow } from '../parser';
import { evaluateRules, RULE_DEFINITIONS } from '../rules';
import { parseWorkflowCst, type PatchTier } from '../cstPatcher';
import { CORE_2026_RULES, runPackCore2026 } from './packCore2026';
import {
  AI_SUPPLY_CHAIN_RULES,
  runPackAiAndSupplyChain2026,
} from './packAiAndSupplyChain2026';
import {
  runPackSecretsAndPublishing,
  SECRETS_PUBLISHING_RULES,
} from './packSecretsAndPublishing';
import {
  INJECTION_MATRICES_RULES,
  runPackInjectionAndMatrices,
} from './packInjectionAndMatrices';
import {
  CHECKOUT_TRIGGERS_RULES,
  runPackCheckoutAndTriggers,
} from './packCheckoutAndTriggers';
import {
  runPackSupplyChainAndIocs,
  SUPPLY_CHAIN_IOCS_RULES,
} from './packSupplyChainAndIocs';

export type RulePersona = 'standard' | 'strict' | 'auditor';

export interface OrgActionPolicy {
  allowOwners?: string[];
  denyOwners?: string[];
}

export type UnifiedSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface UnifiedRuleMeta {
  id: string;
  title: string;
  severity: UnifiedSeverity;
  tier: PatchTier;
  eli5: string;
  attackProof: string;
  personaMin: RulePersona;
}

export interface UnifiedFinding {
  id: string;
  ruleId: string;
  title: string;
  severity: UnifiedSeverity;
  tier: PatchTier;
  line: number;
  evidence: string;
  eli5: string;
  attackProof: string;
  personaMin: RulePersona;
  jobId?: string;
  stepIndex?: number;
}

export interface RunAllRulesV3Options {
  filePath?: string;
  persona?: RulePersona;
  hasCodeowners?: boolean;
  ideConfigFiles?: Record<string, string>;
  orgPolicy?: OrgActionPolicy;
}

const PERSONA_RANK: Record<RulePersona, number> = {
  standard: 0,
  strict: 1,
  auditor: 2,
};

function severityFromSarif(
  level: 'error' | 'warning' | 'note',
): UnifiedSeverity {
  if (level === 'error') return 'high';
  if (level === 'warning') return 'medium';
  return 'low';
}

function buildRuleCatalog(): Record<string, UnifiedRuleMeta> {
  const catalog: Record<string, UnifiedRuleMeta> = {};

  for (const [id, def] of Object.entries(RULE_DEFINITIONS)) {
    const text = def.shortDescription.text;
    catalog[id] = {
      id,
      title: text,
      severity: severityFromSarif(def.defaultConfiguration.level),
      tier: id === 'BY-003' || id === 'BY-007' ? 'MANUAL' : 'REVIEW',
      eli5: text.endsWith('.') ? text : `${text}.`,
      attackProof: def.fullDescription.text,
      personaMin: 'standard',
    };
  }

  const packMaps = [
    CORE_2026_RULES,
    AI_SUPPLY_CHAIN_RULES,
    SECRETS_PUBLISHING_RULES,
    INJECTION_MATRICES_RULES,
    CHECKOUT_TRIGGERS_RULES,
    SUPPLY_CHAIN_IOCS_RULES,
  ];

  for (const pack of packMaps) {
    for (const [id, meta] of Object.entries(pack)) {
      catalog[id] = {
        id,
        title: meta.title,
        severity: meta.severity,
        tier: meta.tier,
        eli5: `${meta.title}.`,
        attackProof: meta.attackProof,
        personaMin: id === 'BY-065' ? 'auditor' : 'standard',
      };
    }
  }

  return catalog;
}

export const RULE_CATALOG_V3: Record<string, UnifiedRuleMeta> =
  buildRuleCatalog();

export const ALL_RULE_IDS_V3: readonly string[] = Object.keys(
  RULE_CATALOG_V3,
).sort((a, b) => Number(a.slice(3)) - Number(b.slice(3)));

function evaluateOrgPolicy(
  source: string,
  orgPolicy?: OrgActionPolicy,
): UnifiedFinding[] {
  if (!orgPolicy) return [];
  const allowSet =
    orgPolicy.allowOwners && orgPolicy.allowOwners.length > 0
      ? new Set(orgPolicy.allowOwners.map((o) => o.trim().toLowerCase()))
      : null;
  const denySet =
    orgPolicy.denyOwners && orgPolicy.denyOwners.length > 0
      ? new Set(orgPolicy.denyOwners.map((o) => o.trim().toLowerCase()))
      : null;

  if (!allowSet && !denySet) return [];

  const out: UnifiedFinding[] = [];
  const lines = source.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/\buses\s*:\s*['"]?([A-Za-z0-9_.-]+)\/[A-Za-z0-9_.-]+/);
    if (!m) continue;
    const owner = m[1].toLowerCase();
    const rawRef = lines[i].trim();

    if (denySet && denySet.has(owner)) {
      out.push({
        id: `BY-024:org-deny:${i + 1}:${owner}`,
        ruleId: 'BY-024',
        title: `Denied action owner "${owner}" per org policy`,
        severity: 'critical',
        tier: 'MANUAL',
        line: i + 1,
        evidence: rawRef,
        eli5: `Organization policy explicitly blocks actions owned by "${owner}".`,
        attackProof:
          '1. Workflow references an action owned by a denied org/user.\n2. Org security policy forbids running code from this publisher.\n3. Replace with an approved publisher and pin to a 40-char SHA.',
        personaMin: 'standard',
      });
    } else if (allowSet && !allowSet.has(owner)) {
      out.push({
        id: `BY-007:org-allow:${i + 1}:${owner}`,
        ruleId: 'BY-007',
        title: `Unapproved action owner "${owner}" not in org allowlist`,
        severity: 'high',
        tier: 'MANUAL',
        line: i + 1,
        evidence: rawRef,
        eli5: `Action owner "${owner}" is not listed in the org allowOwners policy.`,
        attackProof:
          '1. Workflow references a third-party action outside the org allowlist.\n2. Unapproved publishers bypass internal vetting.\n3. Move to an allowlisted publisher or add the owner to allowOwners.',
        personaMin: 'standard',
      });
    }
  }

  return out;
}

export function runAllRulesV3(
  source: string,
  doc?: unknown,
  options?: RunAllRulesV3Options,
): UnifiedFinding[] {
  const persona: RulePersona = options?.persona ?? 'standard';
  const personaRank = PERSONA_RANK[persona];
  const parsedDoc =
    doc && typeof doc === 'object' && 'contents' in doc
      ? doc
      : parseWorkflowCst(source).doc;

  const collected: UnifiedFinding[] = [];

  // 1. v2.0.0 rules (BY-001..BY-016)
  const wf = parseWorkflow(source);
  for (const f of evaluateRules(wf)) {
    const meta = RULE_CATALOG_V3[f.ruleId];
    collected.push({
      id: f.id,
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      tier: meta?.tier ?? 'REVIEW',
      line: f.range.start.line,
      evidence: f.evidence,
      eli5: meta?.eli5 ?? f.title,
      attackProof: meta?.attackProof ?? f.description,
      personaMin: meta?.personaMin ?? 'standard',
      ...(f.jobId !== undefined ? { jobId: f.jobId } : {}),
      ...(f.stepIndex !== undefined ? { stepIndex: f.stepIndex } : {}),
    });
  }

  // 2. v3.0 rule packs (BY-017..BY-065)
  const packFindings = [
    ...runPackCore2026(source, parsedDoc, {
      filePath: options?.filePath,
      hasCodeowners: options?.hasCodeowners,
    }),
    ...runPackAiAndSupplyChain2026(source, parsedDoc, {
      filePath: options?.filePath,
    }),
    ...runPackSecretsAndPublishing(source, parsedDoc, {
      filePath: options?.filePath,
    }),
    ...runPackInjectionAndMatrices(source, parsedDoc, {
      filePath: options?.filePath,
    }),
    ...runPackCheckoutAndTriggers(source, parsedDoc, {
      filePath: options?.filePath,
    }),
    ...runPackSupplyChainAndIocs(source, parsedDoc, {
      filePath: options?.filePath,
      persona,
      ideConfigFiles: options?.ideConfigFiles,
    }),
  ];

  for (const f of packFindings) {
    const meta = RULE_CATALOG_V3[f.ruleId];
    collected.push({
      id: `${f.ruleId}:${f.jobId ?? 'wf'}:${f.stepIndex ?? 'j'}:${f.line}`,
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      tier: f.tier,
      line: f.line,
      evidence: f.evidence,
      eli5: meta?.eli5 ?? `${f.title}.`,
      attackProof: f.attackProof,
      personaMin: f.ruleId === 'BY-065' ? 'auditor' : 'standard',
      ...(f.jobId !== undefined ? { jobId: f.jobId } : {}),
      ...(f.stepIndex !== undefined ? { stepIndex: f.stepIndex } : {}),
    });
  }

  // 3. Org allow/deny owner policy
  collected.push(...evaluateOrgPolicy(source, options?.orgPolicy));

  // 4. Persona filter + deduplicate by (ruleId, line, title)
  const seen = new Set<string>();
  const deduped: UnifiedFinding[] = [];
  for (const finding of collected) {
    if (PERSONA_RANK[finding.personaMin] > personaRank) continue;
    const key = `${finding.ruleId}|${finding.line}|${finding.title}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(finding);
  }

  return deduped;
}
