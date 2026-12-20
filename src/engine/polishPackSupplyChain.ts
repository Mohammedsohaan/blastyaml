import { parse as parseYaml } from 'yaml';
import {
  RULE_CATALOG_V3,
  type UnifiedRuleMeta,
} from './rules/registryV3';

export interface PinningTreeNode {
  id: string;
  label: string;
  kind: 'workflow' | 'action' | 'composite' | 'docker';
  pinned: boolean;
  children: PinningTreeNode[];
}

export interface TransitivePinningTreeResult {
  root: PinningTreeNode;
  firstMutableLink: string | null;
  totalNodes: number;
}

const SHA40_RE = /^[0-9a-f]{40}$/i;
const DOCKER_SHA256_RE = /@sha256:[0-9a-f]{64}/i;

function isPinnedRef(ref: string): {
  kind: 'action' | 'composite' | 'docker';
  pinned: boolean;
} {
  const trimmed = ref.trim();
  if (
    trimmed.toLowerCase().startsWith('docker://') ||
    trimmed.toUpperCase().startsWith('FROM ')
  ) {
    return { kind: 'docker', pinned: DOCKER_SHA256_RE.test(trimmed) };
  }
  if (
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('$/')
  ) {
    return { kind: 'composite', pinned: true };
  }
  const atIdx = trimmed.lastIndexOf('@');
  const tag = atIdx === -1 ? '' : trimmed.slice(atIdx + 1);
  return { kind: 'action', pinned: SHA40_RE.test(tag) };
}

export function buildTransitivePinningTree(
  workflowName: string,
  actionRefs: string[],
  nestedMap: Record<string, string[]> = {},
): TransitivePinningTreeResult {
  let firstMutableLink: string | null = null;
  let totalNodes = 1;

  const visit = (
    ref: string,
    depth: number,
    ancestors: Set<string>,
  ): PinningTreeNode => {
    totalNodes++;
    const info = isPinnedRef(ref);
    if (!info.pinned && firstMutableLink === null) {
      firstMutableLink = ref;
    }

    const children: PinningTreeNode[] = [];
    if (depth < 6 && !ancestors.has(ref)) {
      const nextAncestors = new Set(ancestors);
      nextAncestors.add(ref);
      for (const childRef of nestedMap[ref] ?? []) {
        children.push(visit(childRef, depth + 1, nextAncestors));
      }
    }

    return {
      id: `${depth}:${ref}`,
      label: ref,
      kind: info.kind,
      pinned: info.pinned,
      children,
    };
  };

  const root: PinningTreeNode = {
    id: `workflow:${workflowName}`,
    label: workflowName,
    kind: 'workflow',
    pinned: true,
    children: actionRefs.map((ref) => visit(ref, 1, new Set())),
  };

  return {
    root,
    firstMutableLink,
    totalNodes,
  };
}

export interface CiSbomEntry {
  uses: string;
  sha?: string;
  digest?: string;
  osvIds?: string[];
}

function toGithubActionsPurl(uses: string, sha?: string): string {
  const clean = uses.trim();
  const atIdx = clean.lastIndexOf('@');
  const slug = atIdx === -1 ? clean : clean.slice(0, atIdx);
  const version = sha ?? (atIdx === -1 ? 'unknown' : clean.slice(atIdx + 1));
  return `pkg:githubactions/${slug}@${encodeURIComponent(version)}`;
}

export function exportCiSbom(
  format: 'cyclonedx' | 'spdx',
  entries: CiSbomEntry[],
): string {
  if (format === 'cyclonedx') {
    const components = entries.map((entry) => {
      const purl = toGithubActionsPurl(entry.uses, entry.sha);
      return {
        type: 'application',
        name: entry.uses,
        version: entry.sha ?? entry.digest ?? 'unpinned',
        purl,
        ...(entry.sha
          ? { hashes: [{ alg: 'SHA-1', content: entry.sha }] }
          : entry.digest
            ? { hashes: [{ alg: 'SHA-256', content: entry.digest }] }
            : {}),
        ...(entry.osvIds && entry.osvIds.length > 0
          ? {
              properties: [
                {
                  name: 'blastyaml:osv-ids',
                  value: entry.osvIds.join(','),
                },
              ],
            }
          : {}),
      };
    });

    return JSON.stringify(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        version: 1,
        metadata: {
          tools: [{ vendor: 'BlastYAML', name: 'blastyaml', version: '3.0.0' }],
        },
        components,
      },
      null,
      2,
    );
  }

  // SPDX 2.3 JSON
  const packages = entries.map((entry, idx) => ({
    SPDXID: `SPDXRef-Action-${idx + 1}`,
    name: entry.uses,
    versionInfo: entry.sha ?? entry.digest ?? 'unpinned',
    downloadLocation: 'NOASSERTION',
    externalRefs: [
      {
        referenceCategory: 'PACKAGE-MANAGER',
        referenceType: 'purl',
        referenceLocator: toGithubActionsPurl(entry.uses, entry.sha),
      },
      ...(entry.osvIds ?? []).map((id) => ({
        referenceCategory: 'SECURITY',
        referenceType: 'advisory',
        referenceLocator: `https://osv.dev/vulnerability/${id}`,
      })),
    ],
  }));

  return JSON.stringify(
    {
      spdxVersion: 'SPDX-2.3',
      dataLicense: 'CC0-1.0',
      SPDXID: 'SPDXRef-DOCUMENT',
      name: 'blastyaml-ci-sbom',
      creationInfo: {
        creators: ['Tool: BlastYAML-3.0.0'],
      },
      packages,
    },
    null,
    2,
  );
}

export interface RulePlaygroundSpec {
  ruleId: string;
  route: string;
  catalogEntry: UnifiedRuleMeta | null;
  embedSnippet: string;
}

export function buildRulePlaygroundSpec(ruleId: string): RulePlaygroundSpec {
  const normalized = ruleId.trim().toUpperCase();
  const catalogEntry = RULE_CATALOG_V3[normalized] ?? null;
  const route = `/rules/${normalized}`;
  const embedSnippet = `<iframe src="https://blastyaml.sohaan-dev.workers.dev${route}?embed=1" width="100%" height="520" style="border:1px solid #27272a;" title="BlastYAML ${normalized} Playground"></iframe>`;

  return {
    ruleId: normalized,
    route,
    catalogEntry,
    embedSnippet,
  };
}

export interface ImportedPolicyResult {
  source: 'zizmor' | 'poutine';
  disabledRuleIds: string[];
  personaHint: 'standard' | 'strict' | 'auditor';
  rawParsedKeys: string[];
}

const EXTERNAL_RULE_MAP: Record<string, string> = {
  'unpinned-uses': 'BY-003',
  unpinned_uses_action: 'BY-003',
  'excessive-permissions': 'BY-004',
  default_permissions_on_risky_events: 'BY-004',
  'template-injection': 'BY-002',
  injection: 'BY-002',
  artipacked: 'BY-005',
  'cache-poisoning': 'BY-025',
  'dangerous-triggers': 'BY-001',
  'self-hosted-runner': 'BY-013',
  'impostor-commit': 'BY-030',
  'github-env': 'BY-014',
  'secrets-inherit': 'BY-040',
  untrusted_checkout_exec: 'BY-017',
};

export function importExternalPolicyConfig(
  kind: 'zizmor' | 'poutine',
  rawConfig: string,
): ImportedPolicyResult {
  const disabled = new Set<string>();
  const rawParsedKeys: string[] = [];
  let personaHint: 'standard' | 'strict' | 'auditor' = 'standard';

  let parsed: unknown = null;
  if (rawConfig.trim()) {
    try {
      parsed = JSON.parse(rawConfig);
    } catch {
      try {
        parsed = parseYaml(rawConfig);
      } catch {
        parsed = null;
      }
    }
  }

  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const rec = parsed as Record<string, unknown>;
    rawParsedKeys.push(...Object.keys(rec));

    if (kind === 'zizmor') {
      const rules = rec.rules;
      if (rules && typeof rules === 'object' && !Array.isArray(rules)) {
        for (const [k, v] of Object.entries(rules as Record<string, unknown>)) {
          const valObj =
            v && typeof v === 'object' ? (v as Record<string, unknown>) : null;
          if (valObj?.disable === true || v === false) {
            const mapped = EXTERNAL_RULE_MAP[k.toLowerCase()];
            if (mapped) disabled.add(mapped);
          }
        }
      }
      if (rec.persona === 'auditor' || rec.pedantic === true) {
        personaHint = 'auditor';
      } else if (rec.persona === 'strict') {
        personaHint = 'strict';
      }
    } else {
      const ignore = rec.ignoreRules ?? rec.skip ?? rec.rules;
      if (Array.isArray(ignore)) {
        for (const entry of ignore) {
          if (typeof entry === 'string') {
            const mapped = EXTERNAL_RULE_MAP[entry.toLowerCase()];
            if (mapped) disabled.add(mapped);
          }
        }
      }
    }
  } else {
    // Line-based fallback for simple text lists
    for (const line of rawConfig.split(/\r?\n/)) {
      const clean = line.replace(/#.*$/, '').trim().toLowerCase();
      const mapped = EXTERNAL_RULE_MAP[clean];
      if (mapped) disabled.add(mapped);
    }
  }

  return {
    source: kind,
    disabledRuleIds: Array.from(disabled),
    personaHint,
    rawParsedKeys,
  };
}
