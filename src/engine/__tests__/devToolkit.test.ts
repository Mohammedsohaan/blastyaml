import { describe, expect, it } from 'vitest';
import {
  generateAgentSkillTemplate,
  generateExecutiveAuditHtml,
  generateGhPrCommand,
  generateHardenedDependabotYml,
  generatePreCommitHook,
  generateReadmeBadge,
} from '../devToolkit';
import { parseWorkflowCst } from '../cstPatcher';

describe('devToolkit (Wave 5 Step 5.1 generators)', () => {
  it('generates SKILL.md agent template and POSIX pre-commit hook', () => {
    const skill = generateAgentSkillTemplate();
    expect(skill).toMatch(/skill/i);
    expect(skill).toContain('blastyaml scan');
    expect(skill).toContain('YAML.stringify');

    const hook = generatePreCommitHook();
    expect(hook.startsWith('#!/usr/bin/env sh')).toBe(true);
    expect(hook).toContain('.github/(workflows|actions|dependabot\\.yml)');
    expect(hook).toContain('blastyaml scan');
  });

  it('generates gh pr create command and markdown PR body', () => {
    const { command, prBody } = generateGhPrCommand({
      branchName: 'chore/harden-ci',
      title: "Harden repo's workflows",
      findingsCount: 5,
      resolvedRuleIds: ['BY-001', 'BY-025', 'BY-001'],
    });

    expect(command).toContain('gh pr create');
    expect(command).toContain('--head');
    expect(command).toContain('--body');
    expect(prBody).toContain('BY-001');
    expect(prBody).toContain('BY-025');
  });

  it('generates valid hardened dependabot.yml with deny and cooldown >= 7', () => {
    const yml = generateHardenedDependabotYml(['github-actions', 'npm'], 3);
    const { errors } = parseWorkflowCst(yml);
    expect(errors).toHaveLength(0);
    expect(yml).toContain('insecure-external-code-execution: deny');
    expect(yml).toContain('default-days: 7');
  });

  it('generates README badges for hardened and findings states', () => {
    expect(generateReadmeBadge({ grade: 'A+', findingsCount: 0 })).toContain(
      'HARDENED · 0',
    );
    expect(generateReadmeBadge({ grade: 'D', findingsCount: 4 })).toContain(
      'BlastYAML: D · 4',
    );
  });

  it('generates self-contained dark-mode executive HTML report with OWASP/SLSA mapping', () => {
    const html = generateExecutiveAuditHtml({
      repoName: 'acme/<demo>',
      grade: 'C',
      score: 64,
      findings: [
        {
          ruleId: 'BY-017',
          severity: 'critical',
          title: 'Unsafe pull_request_target checkout',
          filePath: '.github/workflows/pr.yml',
        },
        {
          ruleId: 'BY-044',
          severity: 'high',
          title: 'Static npm publish token',
        },
      ],
    });

    expect(html).toContain('<!doctype html>');
    expect(html).toContain('acme/&lt;demo&gt;');
    expect(html).toContain('CICD-SEC-4');
    expect(html).toContain('CICD-SEC-6');
    expect(html).toContain('SLSA');
    expect(html).toContain('</html>');
  });
});
