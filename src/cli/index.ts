import fs from 'node:fs';
import path from 'node:path';
import { analyzeWorkflow } from '../engine/analyzer';
import { validatePolicyPack } from '../engine/policy';
import type { PolicyPack } from '../engine/types';
import {
  computeExitCode,
  formatScanOutput,
  getCliHelpText,
  parseCliArgs,
  type FileScanResult,
} from './core';

const MAX_YAML_FILE_BYTES = 5 * 1024 * 1024;
const CLI_VERSION = '2.0.0';

function collectWorkflowFiles(targetPath: string, out: string[]): void {
  const resolved = path.resolve(targetPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    return;
  }
  if (stat.isFile()) {
    if (stat.size > MAX_YAML_FILE_BYTES) {
      throw new Error(`File exceeds 5 MB limit: ${targetPath}`);
    }
    out.push(resolved);
    return;
  }
  if (stat.isDirectory()) {
    const entries = fs.readdirSync(resolved).sort();
    for (const entry of entries) {
      const child = path.join(resolved, entry);
      const childStat = fs.lstatSync(child);
      if (childStat.isSymbolicLink()) continue;
      if (childStat.isDirectory()) {
        collectWorkflowFiles(child, out);
      } else if (
        childStat.isFile() &&
        (entry.endsWith('.yml') || entry.endsWith('.yaml'))
      ) {
        if (childStat.size > MAX_YAML_FILE_BYTES) {
          throw new Error(`File exceeds 5 MB limit: ${child}`);
        }
        out.push(child);
      }
    }
  }
}

export function runCli(argv: string[]): number {
  const parsed = parseCliArgs(argv);

  if (parsed.command === 'help') {
    process.stdout.write(`${getCliHelpText()}\n`);
    return 0;
  }
  if (parsed.command === 'version') {
    process.stdout.write(`${CLI_VERSION}\n`);
    return 0;
  }
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\n`);
    return 2;
  }

  let policy: PolicyPack | undefined;
  if (parsed.policyPath) {
    try {
      const policyRaw = fs.readFileSync(path.resolve(parsed.policyPath), 'utf8');
      const validation = validatePolicyPack(JSON.parse(policyRaw));
      if (!validation.valid || !validation.policy) {
        process.stderr.write(
          `Error: Invalid policy pack (${parsed.policyPath}): ${validation.errors.join(' ')}\n`,
        );
        return 2;
      }
      policy = validation.policy;
    } catch (err) {
      process.stderr.write(
        `Error: Failed to load policy pack "${parsed.policyPath}": ${err instanceof Error ? err.message : String(err)}\n`,
      );
      return 2;
    }
  }

  const files: string[] = [];
  for (const target of parsed.targets) {
    try {
      collectWorkflowFiles(target, files);
    } catch (err) {
      process.stderr.write(
        `Error: Cannot scan "${target}": ${err instanceof Error ? err.message : String(err)}\n`,
      );
      return 2;
    }
  }

  const uniqueFiles = Array.from(new Set(files));
  if (uniqueFiles.length === 0) {
    process.stderr.write(
      `Error: No YAML workflow files found in: ${parsed.targets.join(', ')}\n`,
    );
    return 2;
  }

  const scans: FileScanResult[] = uniqueFiles.map((absPath) => {
    const relPath = path.relative(process.cwd(), absPath).replace(/\\/g, '/');
    const displayPath = relPath && !relPath.startsWith('..') ? relPath : absPath;
    const rawYaml = fs.readFileSync(absPath, 'utf8');
    const result = analyzeWorkflow(rawYaml, {
      filename: displayPath,
      policy,
    });
    return {
      filePath: displayPath,
      result,
    };
  });

  const output = formatScanOutput(scans, parsed.format);

  if (parsed.outputPath) {
    const absOut = path.resolve(parsed.outputPath);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    fs.writeFileSync(absOut, `${output}\n`, 'utf8');
  } else {
    process.stdout.write(`${output}\n`);
  }

  return computeExitCode(scans, parsed.failOn);
}

if (typeof require !== 'undefined' && require.main === module) {
  process.exitCode = runCli(process.argv.slice(2));
}
