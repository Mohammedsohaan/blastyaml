import { describe, expect, it } from 'vitest';
import { parseWorkflowCst } from '../cstPatcher';
import {
  ALL_RULE_IDS_V3,
  RULE_CATALOG_V3,
  runAllRulesV3,
} from '../rules/registryV3';

describe('registryV3 (unified BY-001..BY-065 registry, personas & org policy)', () => {
  it('indexes all 65 rule IDs from BY-001 through BY-065', () => {
    expect(ALL_RULE_IDS_V3).toHaveLength(65);
    for (let i = 1; i <= 65; i++) {
      const id = `BY-${String(i).padStart(3, '0')}`;
      expect(RULE_CATALOG_V3[id], `Missing ${id}`).toBeDefined();
      expect(RULE_CATALOG_V3[id].eli5.length).toBeGreaterThan(0);
      expect(RULE_CATALOG_V3[id].attackProof.length).toBeGreaterThan(0);
    }
  });

  it('filters auditor-only BY-065 findings by persona (standard/strict vs auditor)', () => {
    const yaml = [
      'name: Persona Test',
      'on: push',
      'permissions:',
      '  contents: read',
      'concurrency:',
      '  group: ci',
      'jobs:',
      '  check:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: random-creator/some-action@1111111111111111111111111111111111111111',
      '      - shell: bash',
      '        run: echo ok | cat',
    ].join('\n');

    const { doc } = parseWorkflowCst(yaml);
    const standard = runAllRulesV3(yaml, doc, { persona: 'standard' });
    const strict = runAllRulesV3(yaml, doc, { persona: 'strict' });
    const auditor = runAllRulesV3(yaml, doc, { persona: 'auditor' });

    expect(standard.some((f) => f.ruleId === 'BY-065')).toBe(false);
    expect(strict.some((f) => f.ruleId === 'BY-065')).toBe(false);
    expect(auditor.some((f) => f.ruleId === 'BY-065')).toBe(true);
  });

  it('enforces orgPolicy denyOwners and allowOwners', () => {
    const yaml = [
      'name: Org Policy Test',
      'on: push',
      'permissions:',
      '  contents: read',
      'concurrency:',
      '  group: ci',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: bad-org/risky@1111111111111111111111111111111111111111',
      '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      '        with:',
      '          persist-credentials: false',
    ].join('\n');

    const { doc } = parseWorkflowCst(yaml);
    const denied = runAllRulesV3(yaml, doc, {
      orgPolicy: { denyOwners: ['bad-org'] },
    });
    expect(denied.some((f) => f.title.includes('Denied action owner "bad-org"'))).toBe(true);

    const allowOnlyActions = runAllRulesV3(yaml, doc, {
      orgPolicy: { allowOwners: ['actions'] },
    });
    expect(allowOnlyActions.some((f) => f.title.includes('Unapproved action owner "bad-org"'))).toBe(true);
    expect(allowOnlyActions.some((f) => f.title.includes('Unapproved action owner "actions"'))).toBe(false);
  });
});
