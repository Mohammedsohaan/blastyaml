import { describe, expect, it } from 'vitest';
import { parseWorkflowCst } from '../cstPatcher';
import { runPackCheckoutAndTriggers } from '../rules/packCheckoutAndTriggers';

describe('packCheckoutAndTriggers (rules BY-052..BY-056)', () => {
  it('triggers every rule BY-052 through BY-056 at least once', () => {
    const yaml = [
      'name: Checkout & Triggers Test',
      'on:',
      '  pull_request_target:',
      '    types: [opened]',
      '  repository_dispatch:',
      '    types: [run-bot]',
      'jobs:',
      '  gate:',
      '    if: ${{ github.event_name }} && ${{ true }}',
      '    runs-on: ubuntu-latest',
      '    environment: ${{ inputs.env || \'\' }}',
      '    steps:',
      '      - uses: actions/checkout@v7',
      '        with:',
      '          ref: ${{ github.head_ref }}',
      '          allow-unsafe-pr-checkout: true',
      '      - uses: anthropics/claude-code-action@v1',
      '        with:',
      '          allowed_non_write_users: "*"',
      '          allowed_tools: "Bash,Write"',
      '      - run: echo "${{ github.event.client_payload.msg }}"',
    ].join('\n');

    const findings = runPackCheckoutAndTriggers(yaml, parseWorkflowCst(yaml).doc);
    const ruleIds = new Set(findings.map((f) => f.ruleId));

    for (let n = 52; n <= 56; n++) {
      expect(ruleIds.has(`BY-0${n}` as never), `Expected BY-0${n}`).toBe(true);
    }
  });

  it('does not trigger BY-052 when pull_request_target checks out immutable head.sha', () => {
    const yaml = [
      'name: Pinned Head SHA',
      'on:',
      '  pull_request_target:',
      '    types: [opened]',
      'jobs:',
      '  check:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      '        with:',
      '          ref: ${{ github.event.pull_request.head.sha }}',
    ].join('\n');

    const findings = runPackCheckoutAndTriggers(yaml, parseWorkflowCst(yaml).doc);
    expect(findings.filter((f) => f.ruleId === 'BY-052')).toHaveLength(0);
  });
});
