import { describe, expect, it } from 'vitest';
import {
  buildRulePlaygroundSpec,
  buildTransitivePinningTree,
  exportCiSbom,
  importExternalPolicyConfig,
} from '../polishPackSupplyChain';

describe('polishPackSupplyChain (Wave 6 Step 6.2)', () => {
  it('buildTransitivePinningTree builds tree and identifies first mutable/unpinned link', () => {
    const pinnedSha = '11bd71901bbe5b1630ceea73d27597364c9af683';
    const tree = buildTransitivePinningTree(
      'ci.yml',
      [`actions/checkout@${pinnedSha}`, './composite-deploy'],
      {
        './composite-deploy': ['docker://alpine:3.19'],
      },
    );

    expect(tree.root.kind).toBe('workflow');
    expect(tree.root.children).toHaveLength(2);
    expect(tree.firstMutableLink).toBe('docker://alpine:3.19');
    expect(tree.totalNodes).toBe(4);
  });

  it('exportCiSbom emits valid CycloneDX and SPDX JSON with githubactions PURLs', () => {
    const entries = [
      {
        uses: 'actions/checkout@v4',
        sha: '11bd71901bbe5b1630ceea73d27597364c9af683',
        osvIds: ['GHSA-demo-1234'],
      },
    ];

    const cdx = JSON.parse(exportCiSbom('cyclonedx', entries)) as {
      bomFormat: string;
      components: Array<{ purl: string; properties?: Array<{ value: string }> }>;
    };
    expect(cdx.bomFormat).toBe('CycloneDX');
    expect(cdx.components[0].purl).toContain('pkg:githubactions/actions/checkout@');
    expect(cdx.components[0].properties?.[0].value).toBe('GHSA-demo-1234');

    const spdx = JSON.parse(exportCiSbom('spdx', entries)) as {
      spdxVersion: string;
      packages: Array<{ externalRefs: Array<{ referenceLocator: string }> }>;
    };
    expect(spdx.spdxVersion).toBe('SPDX-2.3');
    expect(spdx.packages[0].externalRefs[0].referenceLocator).toContain(
      'pkg:githubactions/actions/checkout@',
    );
  });

  it('buildRulePlaygroundSpec returns route, catalog entry, and iframe embed snippet', () => {
    const spec = buildRulePlaygroundSpec('by-017');
    expect(spec.ruleId).toBe('BY-017');
    expect(spec.route).toBe('/rules/BY-017');
    expect(spec.catalogEntry?.severity).toBe('critical');
    expect(spec.embedSnippet).toContain('/rules/BY-017');
  });

  it('importExternalPolicyConfig parses zizmor and poutine configs into normalized overrides', () => {
    const zizmor = importExternalPolicyConfig(
      'zizmor',
      `persona: auditor\nrules:\n  artipacked:\n    disable: true\n  unpinned-uses:\n    disable: true\n`,
    );
    expect(zizmor.personaHint).toBe('auditor');
    expect(zizmor.disabledRuleIds).toEqual(
      expect.arrayContaining(['BY-005', 'BY-003']),
    );

    const poutine = importExternalPolicyConfig(
      'poutine',
      JSON.stringify({ skip: ['injection', 'untrusted_checkout_exec'] }),
    );
    expect(poutine.source).toBe('poutine');
    expect(poutine.disabledRuleIds).toEqual(
      expect.arrayContaining(['BY-002', 'BY-017']),
    );
  });
});
