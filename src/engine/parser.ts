import {
  isMap,
  isPair,
  isScalar,
  isSeq,
  LineCounter,
  parseDocument,
  type Node,
  type Pair,
  type YAMLMap,
} from 'yaml';
import type {
  ExpressionRef,
  ParseErrorInfo,
  ParsedJob,
  ParsedStep,
  ParsedWorkflow,
  ScalarWithRange,
  SourcePosition,
  SourceRange,
  WorkflowPermissionLevel,
  WorkflowPermissions,
  WorkflowTrigger,
} from './types';

const EXPRESSION_REGEX = /\$\{\{([\s\S]*?)\}\}/g;
const SECRET_REF_REGEX = /\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)\b/g;

interface UntrustedPattern {
  regex: RegExp;
  label: string;
  reason: string;
}

const UNTRUSTED_CONTEXT_PATTERNS: UntrustedPattern[] = [
  {
    regex: /\bgithub\.event\.comment\.body\b/,
    label: 'github.event.comment.body',
    reason: 'Any user who can comment on an issue or PR controls comment.body.',
  },
  {
    regex: /\bgithub\.event\.issue\.title\b/,
    label: 'github.event.issue.title',
    reason: 'Any user who can open an issue controls issue.title.',
  },
  {
    regex: /\bgithub\.event\.issue\.body\b/,
    label: 'github.event.issue.body',
    reason: 'Any user who can open an issue controls issue.body.',
  },
  {
    regex: /\bgithub\.event\.pull_request\.title\b/,
    label: 'github.event.pull_request.title',
    reason: 'External fork PR authors control pull_request.title.',
  },
  {
    regex: /\bgithub\.event\.pull_request\.body\b/,
    label: 'github.event.pull_request.body',
    reason: 'External fork PR authors control pull_request.body.',
  },
  {
    regex: /\bgithub\.event\.pull_request\.head\.ref\b/,
    label: 'github.event.pull_request.head.ref',
    reason: 'External fork PR authors control source branch names (head.ref).',
  },
  {
    regex: /\bgithub\.event\.pull_request\.head\.label\b/,
    label: 'github.event.pull_request.head.label',
    reason: 'External fork PR authors control pull_request.head.label.',
  },
  {
    regex: /\bgithub\.event\.pull_request\.head\.repo\.default_branch\b/,
    label: 'github.event.pull_request.head.repo.default_branch',
    reason: 'Fork repository owners control head.repo.default_branch.',
  },
  {
    regex: /\bgithub\.head_ref\b/,
    label: 'github.head_ref',
    reason: 'External fork PR authors control the source branch name (github.head_ref).',
  },
  {
    regex: /\bgithub\.event\.review\.body\b/,
    label: 'github.event.review.body',
    reason: 'Any PR reviewer controls review.body.',
  },
  {
    regex: /\bgithub\.event\.review_comment\.body\b/,
    label: 'github.event.review_comment.body',
    reason: 'Any PR reviewer controls review_comment.body.',
  },
  {
    regex: /\bgithub\.event\.discussion\.title\b/,
    label: 'github.event.discussion.title',
    reason: 'Any user who can start a discussion controls discussion.title.',
  },
  {
    regex: /\bgithub\.event\.discussion\.body\b/,
    label: 'github.event.discussion.body',
    reason: 'Any user who can start a discussion controls discussion.body.',
  },
  {
    regex:
      /\bgithub\.event\.commits(?:\[\d+\]|\.\*|\.[A-Za-z0-9_]+)?\.(?:message|author\.(?:name|email))\b/,
    label: 'github.event.commits.*.message',
    reason: 'Commit messages and git author metadata are attacker-controllable.',
  },
  {
    regex: /\bgithub\.event\.head_commit\.(?:message|author\.(?:name|email))\b/,
    label: 'github.event.head_commit.message',
    reason: 'Commit messages and git author metadata are attacker-controllable.',
  },
  {
    regex: /\bgithub\.event\.pages(?:\[\d+\]|\.\*)?\.page_name\b/,
    label: 'github.event.pages.*.page_name',
    reason: 'Wiki page names can contain shell metacharacters.',
  },
  {
    regex:
      /\bgithub\.event\.workflow_run\.(?:head_branch|head_commit\.message|pull_requests(?:\[\d+\]|\.\*)?\.head\.ref)\b/,
    label: 'github.event.workflow_run.head_branch',
    reason: 'Triggered workflow_run metadata originates from untrusted PR branches/commits.',
  },
];

export function offsetToPos(
  offset: number,
  lineCounter: LineCounter,
  rawYaml: string,
): SourcePosition {
  const clamped = Math.max(0, Math.min(offset, rawYaml.length));
  const pos = lineCounter.linePos(clamped);
  if (pos.line <= 0) {
    return {
      line: 1,
      col: clamped + 1,
      offset: clamped,
    };
  }
  return {
    line: pos.line,
    col: Math.max(1, pos.col),
    offset: clamped,
  };
}

export function rangeFromOffsets(
  startOffset: number,
  endOffset: number,
  lineCounter: LineCounter,
  rawYaml: string,
): SourceRange {
  const safeStart = Math.max(0, Math.min(startOffset, rawYaml.length));
  const safeEnd = Math.max(safeStart, Math.min(endOffset, rawYaml.length));
  return {
    start: offsetToPos(safeStart, lineCounter, rawYaml),
    end: offsetToPos(safeEnd, lineCounter, rawYaml),
  };
}

function getNodeRange(
  node: Node | Pair | null | undefined,
  lineCounter: LineCounter,
  rawYaml: string,
  fallback?: SourceRange,
): SourceRange {
  if (node && 'range' in node && Array.isArray(node.range)) {
    const [start, valueEnd] = node.range;
    return rangeFromOffsets(start, Math.max(start, valueEnd), lineCounter, rawYaml);
  }
  if (node && isPair(node)) {
    const keyNode = node.key as Node | null;
    const valNode = node.value as Node | null;
    const start =
      keyNode && Array.isArray(keyNode.range) ? keyNode.range[0] : 0;
    const end =
      valNode && Array.isArray(valNode.range)
        ? valNode.range[1]
        : keyNode && Array.isArray(keyNode.range)
          ? keyNode.range[1]
          : start;
    return rangeFromOffsets(start, Math.max(start, end), lineCounter, rawYaml);
  }
  return (
    fallback ?? {
      start: { line: 1, col: 1, offset: 0 },
      end: { line: 1, col: 1, offset: 0 },
    }
  );
}

function getPairRange(
  pair: Pair,
  lineCounter: LineCounter,
  rawYaml: string,
): SourceRange {
  const keyNode = pair.key as Node | null;
  const valNode = pair.value as Node | null;
  const start =
    keyNode && Array.isArray(keyNode.range)
      ? keyNode.range[0]
      : valNode && Array.isArray(valNode.range)
        ? valNode.range[0]
        : 0;
  const end =
    valNode && Array.isArray(valNode.range)
      ? valNode.range[1]
      : keyNode && Array.isArray(keyNode.range)
        ? keyNode.range[1]
        : start;
  return rangeFromOffsets(start, Math.max(start, end), lineCounter, rawYaml);
}

function findPair(map: YAMLMap, keyName: string): Pair | undefined {
  for (const item of map.items) {
    if (isPair(item) && isScalar(item.key)) {
      if (String(item.key.value) === keyName) {
        return item;
      }
    }
  }
  return undefined;
}

function getStringScalar(node: unknown): string | undefined {
  if (isScalar(node) && node.value !== null && node.value !== undefined) {
    return String(node.value);
  }
  return undefined;
}

function getStringArray(node: unknown): string[] | undefined {
  if (isScalar(node) && node.value !== null && node.value !== undefined) {
    return [String(node.value)];
  }
  if (isSeq(node)) {
    const out: string[] = [];
    for (const item of node.items) {
      const s = getStringScalar(item);
      if (s !== undefined) out.push(s);
    }
    return out;
  }
  return undefined;
}

export function classifyUntrustedExpression(expression: string): {
  isUntrusted: boolean;
  path: string;
  reason?: string;
} {
  for (const pattern of UNTRUSTED_CONTEXT_PATTERNS) {
    const match = expression.match(pattern.regex);
    if (match) {
      return {
        isUntrusted: true,
        path: match[0],
        reason: pattern.reason,
      };
    }
  }
  return {
    isUntrusted: false,
    path: expression.trim(),
  };
}

export function extractExpressionsFromValue(
  text: string,
  containerRange: SourceRange,
  locationKind: ExpressionRef['locationKind'],
  lineCounter: LineCounter,
  rawYaml: string,
  meta?: { withKey?: string; envKey?: string },
): ExpressionRef[] {
  const results: ExpressionRef[] = [];
  const rawSlice = rawYaml.slice(
    containerRange.start.offset,
    containerRange.end.offset,
  );
  let searchCursor = 0;

  EXPRESSION_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = EXPRESSION_REGEX.exec(text)) !== null) {
    const fullRaw = match[0];
    const inner = match[1].trim();
    const classification = classifyUntrustedExpression(inner);

    let exprRange = containerRange;
    const foundAt = rawSlice.indexOf(fullRaw, searchCursor);
    if (foundAt !== -1) {
      const absStart = containerRange.start.offset + foundAt;
      const absEnd = absStart + fullRaw.length;
      exprRange = rangeFromOffsets(absStart, absEnd, lineCounter, rawYaml);
      searchCursor = foundAt + fullRaw.length;
    }

    results.push({
      raw: fullRaw,
      expression: inner,
      path: classification.path,
      isUntrusted: classification.isUntrusted,
      trustReason: classification.reason,
      locationKind,
      withKey: meta?.withKey,
      envKey: meta?.envKey,
      range: exprRange,
    });
  }

  return results;
}

function extractSecretNames(text: string): string[] {
  const names = new Set<string>();
  SECRET_REF_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = SECRET_REF_REGEX.exec(text)) !== null) {
    names.add(match[1]);
  }
  return Array.from(names);
}

function parsePermissions(
  pair: Pair | undefined,
  lineCounter: LineCounter,
  rawYaml: string,
): WorkflowPermissions {
  if (!pair) {
    return { mode: 'unset', scopes: {} };
  }
  const range = getPairRange(pair, lineCounter, rawYaml);
  const val = pair.value;

  if (isScalar(val)) {
    const str = String(val.value ?? '').trim();
    if (str === 'write-all') {
      return { mode: 'write-all', scopes: {}, range };
    }
    if (str === 'read-all') {
      return { mode: 'read-all', scopes: {}, range };
    }
  }

  if (isMap(val)) {
    const scopes: Record<string, WorkflowPermissionLevel> = {};
    for (const item of val.items) {
      if (isPair(item) && isScalar(item.key) && isScalar(item.value)) {
        const scopeName = String(item.key.value);
        const levelStr = String(item.value.value);
        if (
          levelStr === 'read' ||
          levelStr === 'write' ||
          levelStr === 'none'
        ) {
          scopes[scopeName] = levelStr;
        }
      }
    }
    return { mode: 'map', scopes, range };
  }

  return { mode: 'unset', scopes: {}, range };
}

function parseEnvMap(
  mapNode: unknown,
  lineCounter: LineCounter,
  rawYaml: string,
): Record<string, ScalarWithRange<string>> {
  const env: Record<string, ScalarWithRange<string>> = {};
  if (!isMap(mapNode)) return env;
  for (const item of mapNode.items) {
    if (isPair(item) && isScalar(item.key) && isScalar(item.value)) {
      const k = String(item.key.value);
      const v = item.value.value !== null && item.value.value !== undefined
        ? String(item.value.value)
        : '';
      env[k] = {
        value: v,
        range: getPairRange(item, lineCounter, rawYaml),
      };
    }
  }
  return env;
}

function parseTriggers(
  onPair: Pair | undefined,
  lineCounter: LineCounter,
  rawYaml: string,
): WorkflowTrigger[] {
  if (!onPair) return [];
  const val = onPair.value;
  const fallbackRange = getPairRange(onPair, lineCounter, rawYaml);

  if (isScalar(val) && val.value !== null && val.value !== undefined) {
    return [
      {
        event: String(val.value),
        range: getNodeRange(val as Node, lineCounter, rawYaml, fallbackRange),
      },
    ];
  }

  if (isSeq(val)) {
    const triggers: WorkflowTrigger[] = [];
    for (const item of val.items) {
      const event = getStringScalar(item);
      if (event) {
        triggers.push({
          event,
          range: getNodeRange(item as Node, lineCounter, rawYaml, fallbackRange),
        });
      }
    }
    return triggers;
  }

  if (isMap(val)) {
    const triggers: WorkflowTrigger[] = [];
    for (const item of val.items) {
      if (isPair(item) && isScalar(item.key)) {
        const event = String(item.key.value);
        const triggerRange = getPairRange(item, lineCounter, rawYaml);
        const cfg = item.value;
        let types: string[] | undefined;
        let branches: string[] | undefined;
        let branchesIgnore: string[] | undefined;
        let paths: string[] | undefined;

        if (isMap(cfg)) {
          types = getStringArray(findPair(cfg, 'types')?.value);
          branches = getStringArray(findPair(cfg, 'branches')?.value);
          branchesIgnore = getStringArray(
            findPair(cfg, 'branches-ignore')?.value,
          );
          paths = getStringArray(findPair(cfg, 'paths')?.value);
        }

        triggers.push({
          event,
          types,
          branches,
          branchesIgnore,
          paths,
          range: triggerRange,
        });
      }
    }
    return triggers;
  }

  return [];
}

function parseSteps(
  stepsNode: unknown,
  lineCounter: LineCounter,
  rawYaml: string,
): ParsedStep[] {
  if (!isSeq(stepsNode)) return [];
  const steps: ParsedStep[] = [];

  for (let idx = 0; idx < stepsNode.items.length; idx++) {
    const item = stepsNode.items[idx];
    if (!isMap(item)) continue;

    const stepRange = getNodeRange(item, lineCounter, rawYaml);
    const idPair = findPair(item, 'id');
    const namePair = findPair(item, 'name');
    const usesPair = findPair(item, 'uses');
    const withPair = findPair(item, 'with');
    const runPair = findPair(item, 'run');
    const envPair = findPair(item, 'env');
    const ifPair = findPair(item, 'if');

    const withParams: Record<string, ScalarWithRange<string | boolean | number>> =
      {};
    const expressions: ExpressionRef[] = [];
    const secretsSet = new Set<string>();

    if (withPair && isMap(withPair.value)) {
      for (const wItem of withPair.value.items) {
        if (isPair(wItem) && isScalar(wItem.key) && isScalar(wItem.value)) {
          const wKey = String(wItem.key.value);
          const rawVal = wItem.value.value;
          const typedVal =
            typeof rawVal === 'boolean' || typeof rawVal === 'number'
              ? rawVal
              : rawVal !== null && rawVal !== undefined
                ? String(rawVal)
                : '';
          const valRange = getNodeRange(
            wItem.value as Node,
            lineCounter,
            rawYaml,
            getPairRange(wItem, lineCounter, rawYaml),
          );
          withParams[wKey] = {
            value: typedVal,
            range: getPairRange(wItem, lineCounter, rawYaml),
          };
          if (typeof typedVal === 'string') {
            expressions.push(
              ...extractExpressionsFromValue(
                typedVal,
                valRange,
                'with',
                lineCounter,
                rawYaml,
                { withKey: wKey },
              ),
            );
            for (const s of extractSecretNames(typedVal)) secretsSet.add(s);
          }
        }
      }
    }

    const env = parseEnvMap(envPair?.value, lineCounter, rawYaml);
    if (envPair && isMap(envPair.value)) {
      for (const eItem of envPair.value.items) {
        if (isPair(eItem) && isScalar(eItem.key) && isScalar(eItem.value)) {
          const eKey = String(eItem.key.value);
          const eVal =
            eItem.value.value !== null && eItem.value.value !== undefined
              ? String(eItem.value.value)
              : '';
          const valRange = getNodeRange(
            eItem.value as Node,
            lineCounter,
            rawYaml,
            getPairRange(eItem, lineCounter, rawYaml),
          );
          expressions.push(
            ...extractExpressionsFromValue(
              eVal,
              valRange,
              'env',
              lineCounter,
              rawYaml,
              { envKey: eKey },
            ),
          );
          for (const s of extractSecretNames(eVal)) secretsSet.add(s);
        }
      }
    }

    const runVal = getStringScalar(runPair?.value);
    const runRange =
      runPair && runPair.value
        ? getNodeRange(
            runPair.value as Node,
            lineCounter,
            rawYaml,
            getPairRange(runPair, lineCounter, rawYaml),
          )
        : undefined;
    if (runVal !== undefined && runRange) {
      expressions.push(
        ...extractExpressionsFromValue(
          runVal,
          runRange,
          'run',
          lineCounter,
          rawYaml,
        ),
      );
      for (const s of extractSecretNames(runVal)) secretsSet.add(s);
    }

    const ifVal = getStringScalar(ifPair?.value);
    const ifRange = ifPair
      ? getPairRange(ifPair, lineCounter, rawYaml)
      : undefined;
    if (ifVal !== undefined && ifRange) {
      expressions.push(
        ...extractExpressionsFromValue(
          ifVal,
          ifRange,
          'if',
          lineCounter,
          rawYaml,
        ),
      );
    }

    const usesVal = getStringScalar(usesPair?.value);
    const usesRange =
      usesPair && usesPair.value
        ? getNodeRange(
            usesPair.value as Node,
            lineCounter,
            rawYaml,
            getPairRange(usesPair, lineCounter, rawYaml),
          )
        : undefined;

    steps.push({
      id: getStringScalar(idPair?.value),
      index: idx,
      name: getStringScalar(namePair?.value),
      uses: usesVal,
      usesRange,
      withParams,
      withRange: withPair ? getPairRange(withPair, lineCounter, rawYaml) : undefined,
      run: runVal,
      runRange,
      env,
      envRange: envPair ? getPairRange(envPair, lineCounter, rawYaml) : undefined,
      ifCondition: ifVal,
      ifRange,
      expressions,
      secretsReferenced: Array.from(secretsSet),
      range: stepRange,
    });
  }

  return steps;
}

export function parseWorkflow(rawYaml: string): ParsedWorkflow {
  const lineCounter = new LineCounter();
  const doc = parseDocument(rawYaml, {
    lineCounter,
    keepSourceTokens: true,
    strict: false,
  });

  const parseErrors: ParseErrorInfo[] = doc.errors.map((err) => {
    const pos = err.pos;
    return {
      message: err.message,
      range: pos
        ? rangeFromOffsets(pos[0], pos[1], lineCounter, rawYaml)
        : undefined,
    };
  });

  const lineCount = rawYaml === '' ? 0 : rawYaml.split(/\r?\n/).length;

  if (!isMap(doc.contents)) {
    return {
      triggers: [],
      permissions: { mode: 'unset', scopes: {} },
      env: {},
      jobs: [],
      parseErrors,
      rawYaml,
      lineCount,
    };
  }

  const root = doc.contents;
  const name = getStringScalar(findPair(root, 'name')?.value);
  // In YAML 1.1 compatibility inputs, `on` may occasionally be parsed as boolean `true`
  const onPair = findPair(root, 'on') ?? findPair(root, 'true');
  const triggers = parseTriggers(onPair, lineCounter, rawYaml);
  const isReusableWorkflow = triggers.some((t) => t.event === 'workflow_call');
  let workflowRunTargets: string[] | undefined;
  if (onPair && isMap(onPair.value)) {
    const wrPair = findPair(onPair.value, 'workflow_run');
    if (wrPair && isMap(wrPair.value)) {
      workflowRunTargets = getStringArray(
        findPair(wrPair.value, 'workflows')?.value,
      );
    }
  }
  const permissions = parsePermissions(
    findPair(root, 'permissions'),
    lineCounter,
    rawYaml,
  );
  const workflowEnv = parseEnvMap(
    findPair(root, 'env')?.value,
    lineCounter,
    rawYaml,
  );

  const jobsPair = findPair(root, 'jobs');
  const jobs: ParsedJob[] = [];

  if (jobsPair && isMap(jobsPair.value)) {
    for (const jItem of jobsPair.value.items) {
      if (!isPair(jItem) || !isScalar(jItem.key) || !isMap(jItem.value)) {
        continue;
      }
      const jobId = String(jItem.key.value);
      const jobMap = jItem.value;
      const jobRange = getPairRange(jItem, lineCounter, rawYaml);
      const jobName = getStringScalar(findPair(jobMap, 'name')?.value);
      const runsOnArr = getStringArray(findPair(jobMap, 'runs-on')?.value);
      const runsOn =
        runsOnArr === undefined
          ? undefined
          : runsOnArr.length === 1
            ? runsOnArr[0]
            : runsOnArr;
      const needs = getStringArray(findPair(jobMap, 'needs')?.value) ?? [];
      const jobPermissions = parsePermissions(
        findPair(jobMap, 'permissions'),
        lineCounter,
        rawYaml,
      );
      const jobEnv = parseEnvMap(
        findPair(jobMap, 'env')?.value,
        lineCounter,
        rawYaml,
      );
      const jobIfPair = findPair(jobMap, 'if');
      const jobUsesPair = findPair(jobMap, 'uses');
      const jobUsesVal = getStringScalar(jobUsesPair?.value);
      const jobUsesRange =
        jobUsesPair && jobUsesPair.value
          ? getNodeRange(
              jobUsesPair.value as Node,
              lineCounter,
              rawYaml,
              getPairRange(jobUsesPair, lineCounter, rawYaml),
            )
          : undefined;

      const jobWithPair = findPair(jobMap, 'with');
      const jobWithParams: Record<
        string,
        ScalarWithRange<string | boolean | number>
      > = {};
      if (jobWithPair && isMap(jobWithPair.value)) {
        for (const wItem of jobWithPair.value.items) {
          if (isPair(wItem) && isScalar(wItem.key) && isScalar(wItem.value)) {
            const wKey = String(wItem.key.value);
            const rawVal = wItem.value.value;
            const typedVal =
              typeof rawVal === 'boolean' || typeof rawVal === 'number'
                ? rawVal
                : rawVal !== null && rawVal !== undefined
                  ? String(rawVal)
                  : '';
            jobWithParams[wKey] = {
              value: typedVal,
              range: getPairRange(wItem, lineCounter, rawYaml),
            };
          }
        }
      }

      const jobSecretsPair = findPair(jobMap, 'secrets');
      let secretsMode: ParsedJob['secretsMode'];
      let secretsParams: ParsedJob['secretsParams'];
      const secretsRange = jobSecretsPair
        ? getPairRange(jobSecretsPair, lineCounter, rawYaml)
        : undefined;
      if (jobSecretsPair) {
        const sVal = jobSecretsPair.value;
        if (isScalar(sVal) && String(sVal.value).trim() === 'inherit') {
          secretsMode = 'inherit';
        } else if (isMap(sVal)) {
          secretsMode = 'map';
          secretsParams = parseEnvMap(sVal, lineCounter, rawYaml);
        } else {
          secretsMode = 'none';
        }
      }

      const strategyPair = findPair(jobMap, 'strategy');
      let strategyMatrix: Record<string, unknown[]> | undefined;
      let matrixFanoutCount: number | undefined;
      const strategyRange = strategyPair
        ? getPairRange(strategyPair, lineCounter, rawYaml)
        : undefined;
      if (strategyPair && isMap(strategyPair.value)) {
        const matrixPair = findPair(strategyPair.value, 'matrix');
        if (matrixPair && isMap(matrixPair.value)) {
          strategyMatrix = {};
          let product = 1;
          let hasAxes = false;
          for (const mItem of matrixPair.value.items) {
            if (isPair(mItem) && isScalar(mItem.key)) {
              const mKey = String(mItem.key.value);
              if (mKey === 'include' || mKey === 'exclude') continue;
              if (isSeq(mItem.value)) {
                const vals = mItem.value.items.map((el) =>
                  isScalar(el) ? el.value : String(el),
                );
                strategyMatrix[mKey] = vals;
                if (vals.length > 0) {
                  product *= vals.length;
                  hasAxes = true;
                }
              }
            }
          }
          if (hasAxes) {
            matrixFanoutCount = product;
          } else {
            const incPair = findPair(matrixPair.value, 'include');
            if (incPair && isSeq(incPair.value) && incPair.value.items.length > 0) {
              matrixFanoutCount = incPair.value.items.length;
            }
          }
        }
      }

      const steps = parseSteps(
        findPair(jobMap, 'steps')?.value,
        lineCounter,
        rawYaml,
      );

      const jobSecrets = new Set<string>();
      for (const envEntry of Object.values(jobEnv)) {
        for (const s of extractSecretNames(envEntry.value)) jobSecrets.add(s);
      }
      for (const wEntry of Object.values(jobWithParams)) {
        if (typeof wEntry.value === 'string') {
          for (const s of extractSecretNames(wEntry.value)) jobSecrets.add(s);
        }
      }
      if (secretsParams) {
        for (const sEntry of Object.values(secretsParams)) {
          for (const s of extractSecretNames(sEntry.value)) jobSecrets.add(s);
        }
      }
      for (const step of steps) {
        for (const s of step.secretsReferenced) jobSecrets.add(s);
      }

      jobs.push({
        id: jobId,
        name: jobName,
        runsOn,
        needs,
        uses: jobUsesVal,
        usesRange: jobUsesRange,
        withParams:
          Object.keys(jobWithParams).length > 0 ? jobWithParams : undefined,
        withRange: jobWithPair
          ? getPairRange(jobWithPair, lineCounter, rawYaml)
          : undefined,
        secretsMode,
        secretsRange,
        secretsParams,
        strategyMatrix,
        matrixFanoutCount,
        strategyRange,
        permissions: jobPermissions,
        env: jobEnv,
        ifCondition: getStringScalar(jobIfPair?.value),
        ifRange: jobIfPair
          ? getPairRange(jobIfPair, lineCounter, rawYaml)
          : undefined,
        steps,
        secretsReferenced: Array.from(jobSecrets),
        range: jobRange,
      });
    }
  }

  return {
    name,
    triggers,
    onRange: onPair ? getPairRange(onPair, lineCounter, rawYaml) : undefined,
    isReusableWorkflow,
    workflowRunTargets,
    permissions,
    env: workflowEnv,
    jobs,
    jobsRange: jobsPair
      ? getPairRange(jobsPair, lineCounter, rawYaml)
      : undefined,
    parseErrors,
    rawYaml,
    lineCount,
  };
}
