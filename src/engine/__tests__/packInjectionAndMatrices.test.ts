import { describe, expect, it } from 'vitest';
import { parseWorkflowCst } from '../cstPatcher';
import { runPackInjectionAndMatrices } from '../rules/packInjectionAndMatrices';

describe('packInjectionAndMatrices (rules BY-047..BY-051)', () => {
  it('triggers every rule BY-047 through BY-051 at least once', () => {
    const yaml = [
      'name: Secondary Sinks Test',
      'on: pull_request',
      'jobs:',
      '  fanout:',
      '    runs-on: ubuntu-latest',
      '    strategy:',
      '      matrix:',
      '        target: ${{ fromJSON(needs.setup.outputs.targets) }}',
      '    container:',
      '      image: alpine:3.19',
      '      credentials:',
      '        username: ci',
      '        password: plaintext-password-123',
      '    steps:',
      '      - uses: actions/github-script@v7',
      '        with:',
      '          script: |',
      '            console.log("${{ github.event.pull_request.title }}")',
      '            core.summary.addRaw("![img](https://evil.example/track.png)")',
      '      - run: |',
      '          {',
      '            echo "msg<<EOF"',
      '            echo "hello"',
      '            echo "EOF"',
      '          } >> "$GITHUB_OUTPUT"',
      '          echo "![x](https://evil.example/p.png) ${{ github.event.pull_request.title }}" >> $GITHUB_STEP_SUMMARY',
      '          curl -s http://169.254.169.254/latest/meta-data/',
      '          ssh-keyscan github.com >> ~/.ssh/known_hosts',
    ].join('\n');

    const findings = runPackInjectionAndMatrices(yaml, parseWorkflowCst(yaml).doc);
    const ruleIds = new Set(findings.map((f) => f.ruleId));

    for (let n = 47; n <= 51; n++) {
      expect(ruleIds.has(`BY-0${n}` as never), `Expected BY-0${n}`).toBe(true);
    }
  });

  it('does not trigger BY-047 when using randomized heredoc delimiters', () => {
    const yaml = [
      'name: Safe Output Delimiter',
      'on: push',
      'jobs:',
      '  out:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - run: |',
      '          EOF=$(dd if=/dev/urandom bs=15 count=1 status=none | base64)',
      '          echo "result<<$EOF" >> "$GITHUB_OUTPUT"',
      '          echo "safe value" >> "$GITHUB_OUTPUT"',
      '          echo "$EOF" >> "$GITHUB_OUTPUT"',
    ].join('\n');

    const findings = runPackInjectionAndMatrices(yaml, parseWorkflowCst(yaml).doc);
    expect(findings.filter((f) => f.ruleId === 'BY-047')).toHaveLength(0);
  });
});
