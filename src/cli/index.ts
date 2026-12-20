import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { analyzeWorkflow } from '../engine/analyzer';
import {
  MCP_TOOLS,
  handleMcpToolCall,
  inferStdinFileType,
} from '../engine/mcpServer';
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

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export function handleMcpJsonRpcRequest(
  req: JsonRpcRequest,
  allowedRoots: string[] = [process.cwd()],
): JsonRpcResponse {
  const id = req.id ?? null;
  if (req.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'blastyaml-mcp', version: CLI_VERSION },
      },
    };
  }
  if (req.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }
  if (req.method === 'tools/call') {
    const name = typeof req.params?.name === 'string' ? req.params.name : '';
    const args =
      req.params?.arguments && typeof req.params.arguments === 'object'
        ? (req.params.arguments as Record<string, unknown>)
        : {};
    const res = handleMcpToolCall(name, args, { allowedRoots });
    if (!res.ok) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: res.error ?? 'MCP tool call failed.' },
      };
    }
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(res.data) }],
      },
    };
  }
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Unknown method "${req.method ?? ''}".` },
  };
}

function runMcpStdioServer(): number {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const resp = handleMcpJsonRpcRequest(req, [process.cwd()]);
      process.stdout.write(`${JSON.stringify(resp)}\n`);
    } catch {
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON.' },
      };
      process.stdout.write(`${JSON.stringify(errResp)}\n`);
    }
  });
  return 0;
}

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

export function runCli(argv: string[], stdinOverride?: string): number {
  const parsed = parseCliArgs(argv);

  if (parsed.command === 'help') {
    process.stdout.write(`${getCliHelpText()}\n`);
    return 0;
  }
  if (parsed.command === 'version') {
    process.stdout.write(`${CLI_VERSION}\n`);
    return 0;
  }
  if (parsed.command === 'mcp') {
    return runMcpStdioServer();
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

  const scans: FileScanResult[] = [];
  const fileTargets = parsed.targets.filter((t) => t !== '-');
  const readStdin = parsed.targets.includes('-');

  if (readStdin) {
    const rawStdin = stdinOverride ?? fs.readFileSync(0, 'utf8');
    const inferred = inferStdinFileType(rawStdin);
    const label = `<stdin:${inferred}>`;
    const result = analyzeWorkflow(rawStdin, {
      filename: label,
      policy,
    });
    scans.push({ filePath: label, result });
  }

  if (fileTargets.length > 0) {
    const files: string[] = [];
    for (const target of fileTargets) {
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
    if (uniqueFiles.length === 0 && !readStdin) {
      process.stderr.write(
        `Error: No YAML workflow files found in: ${fileTargets.join(', ')}\n`,
      );
      return 2;
    }

    for (const absPath of uniqueFiles) {
      const relPath = path.relative(process.cwd(), absPath).replace(/\\/g, '/');
      const displayPath = relPath && !relPath.startsWith('..') ? relPath : absPath;
      const rawYaml = fs.readFileSync(absPath, 'utf8');
      const result = analyzeWorkflow(rawYaml, {
        filename: displayPath,
        policy,
      });
      scans.push({ filePath: displayPath, result });
    }
  }

  if (parsed.noIgnores) {
    process.stderr.write(
      '[auditor] --no-ignores enabled: inline suppressions bypassed.\n',
    );
  }

  const output = parsed.diff
    ? scans
        .map((s) => {
          const diff = s.result.patch.unifiedDiff.trim();
          return diff
            ? `--- ${s.filePath}\n${diff}`
            : `# ${s.filePath}: no automatic diff available`;
        })
        .join('\n\n')
    : formatScanOutput(scans, parsed.format);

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
