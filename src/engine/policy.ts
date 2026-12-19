import type {
  Finding,
  PolicyPack,
  PolicyValidationResult,
  RuleId,
  RulePolicyOverride,
  Severity,
} from './types';

export const POLICY_STORAGE_KEY = 'blastyaml.policy.v1';

const ALL_RULE_IDS: readonly RuleId[] = [
  'BY-001',
  'BY-002',
  'BY-003',
  'BY-004',
  'BY-005',
  'BY-006',
  'BY-007',
  'BY-008',
  'BY-009',
  'BY-010',
  'BY-011',
  'BY-012',
  'BY-013',
  'BY-014',
  'BY-015',
  'BY-016',
] as const;

const VALID_RULE_SET = new Set<string>(ALL_RULE_IDS);
const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low']);

const SEVERITY_BASE_CVSS: Record<Severity, number> = {
  critical: 9.4,
  high: 7.8,
  medium: 5.5,
  low: 3.1,
};

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export function createDefaultPolicyPack(): PolicyPack {
  const rules: Partial<Record<RuleId, RulePolicyOverride>> = {};
  for (const id of ALL_RULE_IDS) {
    rules[id] = { enabled: true };
  }
  return {
    id: 'default',
    name: 'BlastYAML Baseline Policy',
    version: 1,
    rules,
  };
}

export function validatePolicyPack(input: unknown): PolicyValidationResult {
  const errors: string[] = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, errors: ['Policy pack must be a JSON object.'] };
  }

  const raw = input as Record<string, unknown>;
  if (typeof raw.id !== 'string' || raw.id.trim().length === 0) {
    errors.push('Field "id" must be a non-empty string.');
  }
  if (typeof raw.name !== 'string' || raw.name.trim().length === 0) {
    errors.push('Field "name" must be a non-empty string.');
  }
  if (raw.version !== 1) {
    errors.push('Field "version" must equal 1.');
  }
  if (!raw.rules || typeof raw.rules !== 'object' || Array.isArray(raw.rules)) {
    errors.push('Field "rules" must be an object keyed by rule ID.');
  }

  const sanitizedRules: Partial<Record<RuleId, RulePolicyOverride>> = {};
  if (raw.rules && typeof raw.rules === 'object' && !Array.isArray(raw.rules)) {
    for (const [ruleKey, override] of Object.entries(
      raw.rules as Record<string, unknown>,
    )) {
      if (!VALID_RULE_SET.has(ruleKey)) {
        errors.push(`Unknown rule ID "${ruleKey}".`);
        continue;
      }
      if (!override || typeof override !== 'object' || Array.isArray(override)) {
        errors.push(`Override for "${ruleKey}" must be an object.`);
        continue;
      }
      const ov = override as Record<string, unknown>;
      const cleanOv: RulePolicyOverride = {};
      if (ov.enabled !== undefined) {
        if (typeof ov.enabled !== 'boolean') {
          errors.push(`Override "${ruleKey}.enabled" must be a boolean.`);
        } else {
          cleanOv.enabled = ov.enabled;
        }
      }
      if (ov.severity !== undefined) {
        if (
          typeof ov.severity !== 'string' ||
          !VALID_SEVERITIES.has(ov.severity as Severity)
        ) {
          errors.push(
            `Override "${ruleKey}.severity" must be one of: critical, high, medium, low.`,
          );
        } else {
          cleanOv.severity = ov.severity as Severity;
        }
      }
      sanitizedRules[ruleKey as RuleId] = cleanOv;
    }
  }

  if (raw.updatedAt !== undefined && typeof raw.updatedAt !== 'string') {
    errors.push('Field "updatedAt" must be an ISO string if provided.');
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: [],
    policy: {
      id: (raw.id as string).trim(),
      name: (raw.name as string).trim(),
      version: 1,
      rules: sanitizedRules,
      ...(typeof raw.updatedAt === 'string' ? { updatedAt: raw.updatedAt } : {}),
    },
  };
}

export function applyPolicyToFindings(
  findings: Finding[],
  policy?: PolicyPack,
): Finding[] {
  if (!policy) return findings;
  const result: Finding[] = [];
  for (const finding of findings) {
    const override = policy.rules[finding.ruleId];
    if (override?.enabled === false) {
      continue;
    }
    if (override?.severity && override.severity !== finding.severity) {
      result.push({
        ...finding,
        severity: override.severity,
        cvssLikeScore: SEVERITY_BASE_CVSS[override.severity],
      });
    } else {
      result.push(finding);
    }
  }
  return result;
}

function resolveStorage(customStorage?: StorageLike): StorageLike | undefined {
  if (customStorage) return customStorage;
  try {
    const g = globalThis as unknown as { localStorage?: StorageLike };
    if (g && typeof g.localStorage === 'object' && g.localStorage !== null) {
      return g.localStorage;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function loadPolicyPack(customStorage?: StorageLike): PolicyPack {
  const storage = resolveStorage(customStorage);
  if (!storage) {
    return createDefaultPolicyPack();
  }
  try {
    const raw = storage.getItem(POLICY_STORAGE_KEY);
    if (!raw) return createDefaultPolicyPack();
    const parsed: unknown = JSON.parse(raw);
    const validation = validatePolicyPack(parsed);
    return validation.valid && validation.policy
      ? validation.policy
      : createDefaultPolicyPack();
  } catch {
    return createDefaultPolicyPack();
  }
}

export function savePolicyPack(
  pack: PolicyPack,
  customStorage?: StorageLike,
): PolicyValidationResult {
  const validation = validatePolicyPack(pack);
  if (!validation.valid || !validation.policy) {
    return validation;
  }
  const storage = resolveStorage(customStorage);
  if (storage) {
    try {
      storage.setItem(POLICY_STORAGE_KEY, JSON.stringify(validation.policy));
    } catch {
      return {
        valid: false,
        errors: ['Failed to persist policy pack to localStorage.'],
      };
    }
  }
  return validation;
}

export function resetPolicyPack(customStorage?: StorageLike): PolicyPack {
  const storage = resolveStorage(customStorage);
  if (storage) {
    try {
      storage.removeItem(POLICY_STORAGE_KEY);
    } catch {
      // Ignore storage errors on reset
    }
  }
  return createDefaultPolicyPack();
}
