import { describe, expect, it } from 'vitest';
import { BREACH_PRESETS_2026 } from '../../data/breachPresets2026';
import { parseWorkflowCst } from '../cstPatcher';
import {
  DEFENSE_CONTROLS,
  evaluateDefenseInDepth,
} from '../defenseInDepth';
import { runAllRulesV3 } from '../rules/registryV3';

describe('breachPresets2026 & defenseInDepth', () => {
  it('all 5 breach presets parse cleanly and trigger expected findings in runAllRulesV3', () => {
    expect(BREACH_PRESETS_2026).toHaveLength(5);

    for (const preset of BREACH_PRESETS_2026) {
      const { doc, errors } = parseWorkflowCst(preset.yaml);
      expect(errors, `YAML errors in ${preset.id}`).toHaveLength(0);
      expect(preset.attackSteps.length).toBeGreaterThanOrEqual(3);

      const findings = runAllRulesV3(preset.yaml, doc, { persona: 'auditor' });
      const ruleIds = new Set(findings.map((f) => f.ruleId));
      expect(findings.length, `No findings in ${preset.id}`).toBeGreaterThan(0);

      for (const expected of preset.expectedRuleIds) {
        expect(ruleIds.has(expected), `Expected ${expected} in ${preset.id}`).toBe(true);
      }
    }
  });

  it('evaluateDefenseInDepth shifts statuses from exposed -> contained -> prevented', () => {
    expect(DEFENSE_CONTROLS).toHaveLength(5);

    const rules = ['BY-025', 'BY-044', 'BY-061'];

    const none = evaluateDefenseInDepth(rules, []);
    expect(none).toEqual({
      'BY-025': 'exposed',
      'BY-044': 'exposed',
      'BY-061': 'exposed',
    });

    const contained = evaluateDefenseInDepth(rules, ['org-rulesets']);
    expect(contained['BY-061']).toBe('contained');
    expect(contained['BY-025']).toBe('exposed');

    const prevented = evaluateDefenseInDepth(rules, [
      'yaml-hardening',
      'oidc-trusted-publishing',
      'egress-firewall',
    ]);
    expect(prevented).toEqual({
      'BY-025': 'prevented',
      'BY-044': 'prevented',
      'BY-061': 'prevented',
    });
  });
});
