import { describe, expect, it } from 'vitest';
import {
  V2_FIXTURE_LIBRARY,
  V2_FIXTURES_BY_ID,
} from '../../presets/fixtures';
import { analyzeWorkflow } from '../analyzer';
import {
  createDefaultPolicyPack,
  loadPolicyPack,
  POLICY_STORAGE_KEY,
  resetPolicyPack,
  savePolicyPack,
  validatePolicyPack,
  type StorageLike,
} from '../policy';

function createMemoryStorage(): StorageLike {
  const map = new Map<string, string>();
  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => {
      map.set(key, value);
    },
    removeItem: (key: string) => {
      map.delete(key);
    },
  };
}

describe('BlastYAML v2 Engine (Wave 1: BY-007..BY-016)', () => {
  describe('BY-007: Unpinned third-party actions & reusable workflows', () => {
    it('flags unpinned reusable workflow and floating third-party action tags', () => {
      const yaml = `name: Unpinned Third-Party
on: push
permissions:
  contents: read
jobs:
  reusable:
    uses: acme/shared/.github/workflows/ci.yml@main
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/login-action@v3
`;
      const res = analyzeWorkflow(yaml);
      const by007 = res.findings.filter((f) => f.ruleId === 'BY-007');
      expect(by007).toHaveLength(2);
    });

    it('passes when third-party actions and reusable workflows are SHA-pinned', () => {
      const yaml = `name: Pinned Third-Party
on: push
permissions:
  contents: read
jobs:
  reusable:
    uses: acme/shared/.github/workflows/ci.yml@1111111111111111111111111111111111111111
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: step-security/harden-runner@ec9f2d5744a09debf3a187a3f4f6740d80912357
        with:
          egress-policy: audit
      - uses: docker/login-action@9780b0c442fbb1117ed29e0ef21e4b962746d5ea
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-007')).toHaveLength(0);
    });
  });

  describe('BY-008: pull_request_target pwn-request via CLI/repository', () => {
    it('flags gh pr checkout under pull_request_target and patches trigger', () => {
      const yaml = `name: PRT CLI Checkout
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr checkout \${{ github.event.pull_request.number }}
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.some((f) => f.ruleId === 'BY-008')).toBe(true);
      const recheck = analyzeWorkflow(res.patch.patchedYaml);
      expect(recheck.findings.filter((f) => f.ruleId === 'BY-008')).toHaveLength(0);
    });

    it('passes when using pull_request trigger instead of pull_request_target', () => {
      const yaml = `name: Safe PR Checkout
on:
  pull_request:
    types: [opened]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Safe pull_request build"
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-008')).toHaveLength(0);
    });
  });

  describe('BY-009: Missing or over-permissive permissions on privileged workflows', () => {
    it('flags omitted permissions on workflow_call and multi-write job scopes', () => {
      const yaml = `name: Privileged Reusable
on: workflow_call
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      packages: write
    steps:
      - run: echo "deploying"
`;
      const res = analyzeWorkflow(yaml);
      const by009 = res.findings.filter((f) => f.ruleId === 'BY-009');
      expect(by009.length).toBeGreaterThanOrEqual(2);
    });

    it('passes when explicit least-privilege permissions are declared', () => {
      const yaml = `name: Least Privilege Reusable
on: workflow_call
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo "ok"
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-009')).toHaveLength(0);
    });
  });

  describe('BY-010: toJson(secrets) and secrets: inherit', () => {
    it('flags both secrets: inherit and toJson(secrets)', () => {
      const yaml = `name: Secrets Blast Radius
on: push
permissions:
  contents: read
jobs:
  caller:
    uses: acme/shared/.github/workflows/ci.yml@1111111111111111111111111111111111111111
    secrets: inherit
  dump:
    runs-on: ubuntu-latest
    steps:
      - env:
          ALL_SECRETS: \${{ toJson(secrets) }}
        run: echo "done"
`;
      const res = analyzeWorkflow(yaml);
      const by010 = res.findings.filter((f) => f.ruleId === 'BY-010');
      expect(by010).toHaveLength(2);
    });

    it('passes when secrets are passed explicitly', () => {
      const yaml = `name: Explicit Secrets
on: push
permissions:
  contents: read
jobs:
  caller:
    uses: acme/shared/.github/workflows/ci.yml@1111111111111111111111111111111111111111
    secrets:
      DEPLOY_TOKEN: \${{ secrets.DEPLOY_TOKEN }}
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-010')).toHaveLength(0);
    });
  });

  describe('BY-011: Direct ${{ secrets.* }} interpolation in run:', () => {
    it('flags direct secret interpolation in run: and auto-fixes via env:', () => {
      const yaml = `name: Secret In Run
on: push
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - name: Auth
        run: echo "\${{ secrets.NPM_TOKEN }}"
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.some((f) => f.ruleId === 'BY-011')).toBe(true);
      expect(res.patch.patchedYaml).toContain('NPM_TOKEN: ${{ secrets.NPM_TOKEN }}');
      expect(res.patch.patchedYaml).toContain('"$NPM_TOKEN"');

      const recheck = analyzeWorkflow(res.patch.patchedYaml);
      expect(recheck.findings.filter((f) => f.ruleId === 'BY-011')).toHaveLength(0);
    });

    it('passes when secret is already bound via env:', () => {
      const yaml = `name: Safe Secret Env
on: push
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - env:
          NPM_TOKEN: \${{ secrets.NPM_TOKEN }}
        run: echo "$NPM_TOKEN"
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-011')).toHaveLength(0);
    });
  });

  describe('BY-012: Unsafe workflow_run origin / artifact poisoning', () => {
    it('flags workflow_run downloading artifacts without origin/conclusion guard', () => {
      const yaml = `name: Unsafe Workflow Run
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
jobs:
  consume:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.some((f) => f.ruleId === 'BY-012')).toBe(true);
    });

    it('passes when workflow_run verifies conclusion and non-PR event', () => {
      const yaml = `name: Guarded Workflow Run
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
jobs:
  consume:
    if: \${{ github.event.workflow_run.conclusion == 'success' && github.event.workflow_run.event != 'pull_request' }}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-012')).toHaveLength(0);
    });
  });

  describe('BY-013: Self-hosted runner on external triggers', () => {
    it('flags runs-on: self-hosted on pull_request', () => {
      const yaml = `name: Self Hosted PR
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - run: npm test
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.some((f) => f.ruleId === 'BY-013')).toBe(true);
    });

    it('passes when using ubuntu-latest on pull_request', () => {
      const yaml = `name: Hosted PR
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: npm test
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-013')).toHaveLength(0);
    });
  });

  describe('BY-014: Untrusted writes to $GITHUB_ENV / $GITHUB_PATH', () => {
    it('flags untrusted PR title written to $GITHUB_ENV', () => {
      const yaml = `name: Env Write Injection
on: pull_request
permissions:
  contents: read
jobs:
  prep:
    runs-on: ubuntu-latest
    steps:
      - env:
          PR_TITLE: \${{ github.event.pull_request.title }}
        run: echo "TITLE=$PR_TITLE" >> $GITHUB_ENV
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.some((f) => f.ruleId === 'BY-014')).toBe(true);
    });

    it('passes when static values are written to $GITHUB_ENV', () => {
      const yaml = `name: Safe Env Write
on: pull_request
permissions:
  contents: read
jobs:
  prep:
    runs-on: ubuntu-latest
    steps:
      - run: echo "NODE_ENV=test" >> $GITHUB_ENV
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-014')).toHaveLength(0);
    });
  });

  describe('BY-015: Advisory hint for step-security/harden-runner', () => {
    it('emits advisory when outbound/third-party job lacks harden-runner and patches it', () => {
      const yaml = `name: Missing Harden Runner
on: push
permissions:
  contents: read
jobs:
  notify:
    runs-on: ubuntu-latest
    steps:
      - run: curl -sS https://example.com/health
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.some((f) => f.ruleId === 'BY-015')).toBe(true);
      expect(res.patch.patchedYaml).toContain('step-security/harden-runner');

      const recheck = analyzeWorkflow(res.patch.patchedYaml);
      expect(recheck.findings.filter((f) => f.ruleId === 'BY-015')).toHaveLength(0);
    });
  });

  describe('BY-016: Static cloud keys instead of OIDC', () => {
    it('flags AWS_ACCESS_KEY_ID without id-token: write', () => {
      const yaml = `name: Static AWS Keys
on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - env:
          AWS_ACCESS_KEY_ID: \${{ secrets.AWS_ACCESS_KEY_ID }}
        run: echo "deploy"
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.some((f) => f.ruleId === 'BY-016')).toBe(true);
    });

    it('passes when OIDC id-token: write is configured without static keys', () => {
      const yaml = `name: OIDC Deploy
on: push
permissions:
  contents: read
  id-token: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo "deploy with OIDC"
`;
      const res = analyzeWorkflow(yaml);
      expect(res.findings.filter((f) => f.ruleId === 'BY-016')).toHaveLength(0);
    });
  });

  describe('Cross-job propagation, matrix fan-out & policy packs', () => {
    it('propagates taint across needs: edges and annotates matrix fan-out', () => {
      const yaml = `name: Matrix & Cross-Job
on: issue_comment
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node: [20, 22]
        os: [ubuntu-latest, macos-latest]
    steps:
      - run: echo "\${{ github.event.comment.body }}"
  downstream:
    needs: triage
    runs-on: ubuntu-latest
    steps:
      - run: echo "downstream"
`;
      const res = analyzeWorkflow(yaml);
      const triageNode = res.dag.nodes.find((n) => n.id === 'job:triage');
      const downstreamNode = res.dag.nodes.find((n) => n.id === 'job:downstream');
      const depEdge = res.dag.edges.find(
        (e) => e.source === 'job:triage' && e.target === 'job:downstream',
      );
      expect(triageNode?.subtitle).toContain('matrix ×4');
      expect(depEdge?.tainted).toBe(true);
      expect(downstreamNode?.tainted).toBe(true);
    });

    it('validates, persists, and applies custom PolicyPack overrides', () => {
      const storage = createMemoryStorage();
      const custom = createDefaultPolicyPack();
      custom.id = 'strict-sec';
      custom.name = 'Strict Security';
      custom.rules['BY-015'] = { enabled: false };
      custom.rules['BY-016'] = { enabled: true, severity: 'critical' };

      const saved = savePolicyPack(custom, storage);
      expect(saved.valid).toBe(true);
      expect(storage.getItem(POLICY_STORAGE_KEY)).toBeTruthy();

      const loaded = loadPolicyPack(storage);
      expect(loaded.id).toBe('strict-sec');

      const yaml = V2_FIXTURES_BY_ID['legacy-cloud-deploy'].yaml;
      const res = analyzeWorkflow(yaml, { policy: loaded });
      expect(res.findings.some((f) => f.ruleId === 'BY-015')).toBe(false);
      const by016 = res.findings.find((f) => f.ruleId === 'BY-016');
      expect(by016?.severity).toBe('critical');

      const invalid = validatePolicyPack({ id: '', version: 2, rules: [] });
      expect(invalid.valid).toBe(false);
      expect(invalid.errors.length).toBeGreaterThan(0);

      const reset = resetPolicyPack(storage);
      expect(reset.id).toBe('default');
    });
  });

  describe('5-Scenario V2 Fixture Library', () => {
    it('exposes exactly 5 v2 fixtures and detects expected rules', () => {
      expect(V2_FIXTURE_LIBRARY).toHaveLength(5);

      for (const fixture of V2_FIXTURE_LIBRARY) {
        const res = analyzeWorkflow(fixture.yaml);
        expect(res.workflow.parseErrors).toHaveLength(0);
        const ruleIds = new Set(res.findings.map((f) => f.ruleId));

        if (fixture.expectedRules.length === 0) {
          expect(res.findings).toHaveLength(0);
          expect(res.summary.passed).toBe(true);
        } else {
          for (const expected of fixture.expectedRules) {
            expect(ruleIds.has(expected as never)).toBe(true);
          }
        }
      }
    });
  });
});
