import { describe, expect, it } from 'vitest';
import { parseWorkflowCst } from '../cstPatcher';
import { runPackSecretsAndPublishing } from '../rules/packSecretsAndPublishing';

describe('packSecretsAndPublishing (rules BY-040..BY-046)', () => {
  it('triggers every rule BY-040 through BY-046 at least once', () => {
    const yaml = [
      'name: Secrets Pack Test',
      'on: push',
      'jobs:',
      '  call-reusable:',
      '    uses: acme/shared/.github/workflows/ci.yml@main',
      '    secrets: inherit',
      '  leaky:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '        with:',
      '          ssh-key: ${{ secrets.DEPLOY_SSH_KEY }}',
      '      - uses: actions/create-github-app-token@v2',
      '        with:',
      '          owner: acme',
      '          skip-token-revoke: true',
      '      - env:',
      '          ALL_SECRETS: ${{ toJSON(secrets) }}',
      '          RAW_JSON: ${{ secrets.APP_JSON }}',
      '          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}',
      '        run: |',
      '          jq -r .apiKey <<< "$RAW_JSON"',
      '          npm publish',
      '          git clone https://x-access-token:${GITHUB_TOKEN}@github.com/acme/private.git',
      '      - uses: actions/upload-artifact@v4',
      '        with:',
      '          name: debug',
      '          path: .env*',
      '          include-hidden-files: true',
    ].join('\n');

    const findings = runPackSecretsAndPublishing(yaml, parseWorkflowCst(yaml).doc);
    const ruleIds = new Set(findings.map((f) => f.ruleId));

    for (let n = 40; n <= 46; n++) {
      expect(ruleIds.has(`BY-0${n}` as never), `Expected BY-0${n}`).toBe(true);
    }
  });

  it('suppresses BY-042 when ::add-mask:: is present in the same step', () => {
    const yaml = [
      'name: Masked Secret',
      'on: push',
      'jobs:',
      '  decode:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - env:',
      '          RAW_JSON: ${{ secrets.APP_JSON }}',
      '        run: |',
      '          VAL=$(jq -r .apiKey <<< "$RAW_JSON")',
      '          echo "::add-mask::$VAL"',
    ].join('\n');

    const findings = runPackSecretsAndPublishing(yaml, parseWorkflowCst(yaml).doc);
    expect(findings.filter((f) => f.ruleId === 'BY-042')).toHaveLength(0);
  });

  it('suppresses BY-043 when repositories and permission-contents are explicitly scoped', () => {
    const yaml = [
      'name: Scoped App Token',
      'on: push',
      'jobs:',
      '  token:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/create-github-app-token@v2',
      '        with:',
      '          owner: acme',
      '          repositories: app-repo',
      '          permission-contents: read',
    ].join('\n');

    const findings = runPackSecretsAndPublishing(yaml, parseWorkflowCst(yaml).doc);
    expect(findings.filter((f) => f.ruleId === 'BY-043')).toHaveLength(0);
  });
});
