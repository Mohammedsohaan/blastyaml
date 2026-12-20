export type DefenseControlId =
  | 'yaml-hardening'
  | 'org-rulesets'
  | 'actions-lockfile'
  | 'oidc-trusted-publishing'
  | 'egress-firewall';

export type DefenseStatus = 'prevented' | 'contained' | 'exposed';

export interface DefenseControl {
  id: DefenseControlId;
  label: string;
  description: string;
}

export const DEFENSE_CONTROLS: readonly DefenseControl[] = [
  {
    id: 'yaml-hardening',
    label: 'YAML Hardening',
    description:
      'Fix triggers, env bindings, least-privilege permissions, and persist-credentials.',
  },
  {
    id: 'org-rulesets',
    label: 'Org Rulesets',
    description:
      'Require CODEOWNERS, restrict allowed actions, and block unreviewed workflow edits.',
  },
  {
    id: 'actions-lockfile',
    label: 'Actions Lockfile',
    description:
      'Enforce actions.lock SHA pinning and catch drifted or compromised action tags.',
  },
  {
    id: 'oidc-trusted-publishing',
    label: 'OIDC Trusted Publishing',
    description:
      'Replace static cloud/registry tokens with short-lived federated OIDC credentials.',
  },
  {
    id: 'egress-firewall',
    label: 'Egress Firewall',
    description:
      'Run step-security/harden-runner with egress-policy: block to stop secret exfiltration.',
  },
] as const;

const RULE_MITIGATION_MAP: Record<
  string,
  { preventedBy: DefenseControlId[]; containedBy: DefenseControlId[] }
> = {
  'BY-001': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall'] },
  'BY-002': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall'] },
  'BY-003': { preventedBy: ['actions-lockfile'], containedBy: ['org-rulesets'] },
  'BY-007': { preventedBy: ['actions-lockfile'], containedBy: ['org-rulesets'] },
  'BY-016': { preventedBy: ['oidc-trusted-publishing'], containedBy: ['egress-firewall'] },
  'BY-017': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall'] },
  'BY-022': { preventedBy: ['org-rulesets'], containedBy: ['yaml-hardening'] },
  'BY-023': { preventedBy: ['egress-firewall'], containedBy: ['org-rulesets'] },
  'BY-024': { preventedBy: ['actions-lockfile'], containedBy: ['org-rulesets', 'egress-firewall'] },
  'BY-025': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall'] },
  'BY-026': { preventedBy: ['oidc-trusted-publishing', 'yaml-hardening'], containedBy: ['org-rulesets'] },
  'BY-029': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall', 'org-rulesets'] },
  'BY-035': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall'] },
  'BY-037': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall'] },
  'BY-040': { preventedBy: ['yaml-hardening'], containedBy: ['org-rulesets'] },
  'BY-041': { preventedBy: ['yaml-hardening'], containedBy: ['egress-firewall'] },
  'BY-044': { preventedBy: ['oidc-trusted-publishing'], containedBy: ['egress-firewall'] },
  'BY-046': { preventedBy: ['yaml-hardening', 'oidc-trusted-publishing'], containedBy: ['egress-firewall'] },
  'BY-057': { preventedBy: ['actions-lockfile'], containedBy: ['org-rulesets'] },
  'BY-061': { preventedBy: ['egress-firewall'], containedBy: ['org-rulesets'] },
};

export function evaluateDefenseInDepth(
  ruleIds: string[],
  activeControls: string[],
): Record<string, DefenseStatus> {
  const activeSet = new Set(activeControls);
  const statuses: Record<string, DefenseStatus> = {};

  for (const ruleId of ruleIds) {
    const mapping = RULE_MITIGATION_MAP[ruleId] ?? {
      preventedBy: ['yaml-hardening'],
      containedBy: ['egress-firewall', 'org-rulesets'],
    };

    if (mapping.preventedBy.some((c) => activeSet.has(c))) {
      statuses[ruleId] = 'prevented';
    } else if (mapping.containedBy.some((c) => activeSet.has(c))) {
      statuses[ruleId] = 'contained';
    } else {
      statuses[ruleId] = 'exposed';
    }
  }

  return statuses;
}
