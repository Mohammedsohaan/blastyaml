import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { cruise, type IConfiguration } from 'dependency-cruiser';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const ROOT_DIR = path.resolve(__dirname, '../../..');

function collectTsFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectTsFiles(full));
    } else if (/\.(?:ts|tsx|mts|cts)$/.test(entry.name)) {
      files.push(full);
    }
  }
  return files;
}

describe('Architecture & Dependency Boundaries (M2)', () => {
  it('passes dependency-cruiser rules with zero violations across src/', async () => {
    const config = require(
      path.join(ROOT_DIR, '.dependency-cruiser.cjs'),
    ) as IConfiguration;

    const ruleNames = (config.forbidden ?? []).map((r) => r.name);
    expect(ruleNames).toEqual(
      expect.arrayContaining([
        'no-circular',
        'engine-pure-no-ui-or-workers',
        'engine-prod-no-node-builtins',
        'workers-no-ui',
        'ui-no-direct-engine',
      ]),
    );

    const result = await cruise(
      ['src'],
      {
        validate: true,
        ruleSet: {
          forbidden: config.forbidden,
        },
        doNotFollow: config.options?.doNotFollow,
        tsPreCompilationDeps: true,
      },
      config.options?.enhancedResolveOptions,
      {
        tsConfig: {
          compilerOptions: {
            baseUrl: ROOT_DIR,
            paths: {
              '@/*': ['./src/*'],
            },
          },
        },
      },
    );

    expect(typeof result.output).not.toBe('string');
    if (typeof result.output !== 'string') {
      expect(result.output.summary.violations).toEqual([]);
      expect(result.output.summary.error).toBe(0);
    }
  });

  it('keeps production src/engine/ modules free of UI, workers, Node built-ins, and browser globals', () => {
    const engineFiles = collectTsFiles(path.join(ROOT_DIR, 'src/engine')).filter(
      (f) => !f.includes(`${path.sep}__tests__${path.sep}`),
    );
    expect(engineFiles.length).toBeGreaterThanOrEqual(4);

    for (const file of engineFiles) {
      const content = fs.readFileSync(file, 'utf8');
      expect(content).not.toMatch(/from\s+['"](?:react|react-dom|next|gsap|@gsap)/);
      expect(content).not.toMatch(/from\s+['"]node:/);
      expect(content).not.toMatch(/from\s+['"][^'"]*workers/);
      expect(content).not.toMatch(/\b(?:window|document)\./);
    }
  });

  it('keeps src/workers/ free of UI imports (src/app/ and src/components/)', () => {
    const workerFiles = collectTsFiles(path.join(ROOT_DIR, 'src/workers'));
    expect(workerFiles.length).toBeGreaterThanOrEqual(3);

    for (const file of workerFiles) {
      const content = fs.readFileSync(file, 'utf8');
      expect(content).not.toMatch(/from\s+['"](?:react|react-dom|next|gsap|@gsap)/);
      expect(content).not.toMatch(/from\s+['"][^'"]*(?:components|\/app\/)/);
    }
  });

  it('keeps src/app/ and src/components/ free of direct src/engine/ imports', () => {
    const uiFiles = [
      ...collectTsFiles(path.join(ROOT_DIR, 'src/app')),
      ...collectTsFiles(path.join(ROOT_DIR, 'src/components')),
    ];
    for (const file of uiFiles) {
      const content = fs.readFileSync(file, 'utf8');
      expect(content).not.toMatch(/from\s+['"][^'"]*engine(?:\/|['"])/);
    }
  });

  it('configures next.config.ts for static export without Cache Components conflict', () => {
    const nextConfigText = fs.readFileSync(
      path.join(ROOT_DIR, 'next.config.ts'),
      'utf8',
    );
    expect(nextConfigText).toMatch(/output:\s*["']export["']/);
    expect(nextConfigText).toMatch(/unoptimized:\s*true/);
    expect(nextConfigText).not.toMatch(/cacheComponents\s*:\s*true/);
    expect(nextConfigText).not.toMatch(/partialPrefetching\s*:\s*true/);
  });
});
