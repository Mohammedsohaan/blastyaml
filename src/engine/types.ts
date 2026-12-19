export interface SourcePosition {
  /** 1-indexed line number */
  line: number;
  /** 1-indexed column number */
  col: number;
  /** 0-indexed character offset in source YAML */
  offset: number;
}

export interface SourceRange {
  start: SourcePosition;
  end: SourcePosition;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type RuleId =
  | 'BY-001'
  | 'BY-002'
  | 'BY-003'
  | 'BY-004'
  | 'BY-005'
  | 'BY-006'
  | 'BY-007'
  | 'BY-008'
  | 'BY-009'
  | 'BY-010'
  | 'BY-011'
  | 'BY-012'
  | 'BY-013'
  | 'BY-014'
  | 'BY-015'
  | 'BY-016';

export type WorkflowPermissionLevel = 'read' | 'write' | 'none';

export interface WorkflowPermissions {
  mode: 'read-all' | 'write-all' | 'map' | 'unset';
  scopes: Record<string, WorkflowPermissionLevel>;
  range?: SourceRange;
}

export interface WorkflowTrigger {
  event: string;
  types?: string[];
  branches?: string[];
  branchesIgnore?: string[];
  paths?: string[];
  range: SourceRange;
}

export interface ExpressionRef {
  /** Full `${{ ... }}` token */
  raw: string;
  /** Inner expression text trimmed */
  expression: string;
  /** First matched untrusted context path if tainted, otherwise primary expression */
  path: string;
  isUntrusted: boolean;
  trustReason?: string;
  /** Where this expression appeared */
  locationKind: 'run' | 'with' | 'env' | 'if' | 'other';
  withKey?: string;
  envKey?: string;
  range: SourceRange;
}

export interface ScalarWithRange<T = string | boolean | number> {
  value: T;
  range: SourceRange;
}

export interface ParsedStep {
  id?: string;
  index: number;
  name?: string;
  uses?: string;
  usesRange?: SourceRange;
  withParams: Record<string, ScalarWithRange<string | boolean | number>>;
  withRange?: SourceRange;
  run?: string;
  runRange?: SourceRange;
  env: Record<string, ScalarWithRange<string>>;
  envRange?: SourceRange;
  ifCondition?: string;
  ifRange?: SourceRange;
  expressions: ExpressionRef[];
  secretsReferenced: string[];
  range: SourceRange;
}

export interface ParsedJob {
  id: string;
  name?: string;
  runsOn?: string | string[];
  needs: string[];
  uses?: string;
  usesRange?: SourceRange;
  withParams?: Record<string, ScalarWithRange<string | boolean | number>>;
  withRange?: SourceRange;
  secretsMode?: 'inherit' | 'map' | 'none';
  secretsRange?: SourceRange;
  secretsParams?: Record<string, ScalarWithRange<string>>;
  strategyMatrix?: Record<string, unknown[]>;
  matrixFanoutCount?: number;
  strategyRange?: SourceRange;
  permissions: WorkflowPermissions;
  env: Record<string, ScalarWithRange<string>>;
  ifCondition?: string;
  ifRange?: SourceRange;
  steps: ParsedStep[];
  secretsReferenced: string[];
  range: SourceRange;
}

export interface ParseErrorInfo {
  message: string;
  range?: SourceRange;
}

export interface ParsedWorkflow {
  name?: string;
  triggers: WorkflowTrigger[];
  onRange?: SourceRange;
  isReusableWorkflow?: boolean;
  workflowRunTargets?: string[];
  permissions: WorkflowPermissions;
  env: Record<string, ScalarWithRange<string>>;
  jobs: ParsedJob[];
  jobsRange?: SourceRange;
  parseErrors: ParseErrorInfo[];
  rawYaml: string;
  lineCount: number;
}

export type DagNodeType = 'trigger' | 'job' | 'step' | 'sink';

export interface DagNode {
  id: string;
  type: DagNodeType;
  label: string;
  subtitle?: string;
  jobId?: string;
  stepIndex?: number;
  riskScore: number;
  tainted: boolean;
  severity?: Severity;
  range?: SourceRange;
}

export type DagEdgeType = 'triggers' | 'depends_on' | 'contains' | 'taint_flow';

export interface DagEdge {
  id: string;
  source: string;
  target: string;
  type: DagEdgeType;
  label?: string;
  tainted: boolean;
}

export interface AttackPathNode {
  nodeId: string;
  role: 'source' | 'propagation' | 'amplifier' | 'sink';
  label: string;
  detail: string;
  range?: SourceRange;
}

export interface AttackPath {
  id: string;
  findingId: string;
  title: string;
  severity: Severity;
  nodes: AttackPathNode[];
  edgeIds: string[];
}

export interface PatchEdit {
  id: string;
  description: string;
  /** Exact 0-indexed [startOffset, endOffset) range in rawYaml to replace */
  startOffset: number;
  endOffset: number;
  replacementText: string;
  range: SourceRange;
}

export interface Finding {
  id: string;
  ruleId: RuleId;
  title: string;
  severity: Severity;
  cvssLikeScore: number;
  cwe?: string;
  description: string;
  remediation: string;
  jobId?: string;
  stepIndex?: number;
  range: SourceRange;
  evidence: string;
  patchEdits?: PatchEdit[];
}

export interface HardeningPatch {
  originalYaml: string;
  patchedYaml: string;
  unifiedDiff: string;
  appliedFindingIds: string[];
  skippedFindingIds: string[];
}

export interface SarifRegion {
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface SarifPhysicalLocation {
  artifactLocation: {
    uri: string;
  };
  region: SarifRegion;
}

export interface SarifLocation {
  physicalLocation: SarifPhysicalLocation;
  message?: { text: string };
}

export interface SarifThreadFlowLocation {
  location: SarifLocation;
  kinds?: string[];
}

export interface SarifCodeFlow {
  message?: { text: string };
  threadFlows: Array<{
    locations: SarifThreadFlowLocation[];
  }>;
}

export interface SarifReportingDescriptor {
  id: RuleId;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  helpUri?: string;
  defaultConfiguration: {
    level: 'error' | 'warning' | 'note';
  };
  properties?: {
    tags?: string[];
    'security-severity'?: string;
  };
}

export interface SarifResult {
  ruleId: RuleId;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: SarifLocation[];
  codeFlows?: SarifCodeFlow[];
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      version: string;
      informationUri: string;
      rules: SarifReportingDescriptor[];
    };
  };
  results: SarifResult[];
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: SarifRun[];
}

export interface AnalysisSummary {
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  riskScore: number;
  blastRadius: 'none' | 'low' | 'moderate' | 'high' | 'critical';
  passed: boolean;
}

export interface AnalysisResult {
  workflow: ParsedWorkflow;
  dag: {
    nodes: DagNode[];
    edges: DagEdge[];
  };
  findings: Finding[];
  attackPaths: AttackPath[];
  patch: HardeningPatch;
  sarif: SarifLog;
  summary: AnalysisSummary;
}

export interface RulePolicyOverride {
  enabled?: boolean;
  severity?: Severity;
}

export interface PolicyPack {
  id: string;
  name: string;
  version: 1;
  rules: Partial<Record<RuleId, RulePolicyOverride>>;
  updatedAt?: string;
}

export interface PolicyValidationResult {
  valid: boolean;
  errors: string[];
  policy?: PolicyPack;
}

export interface AnalyzeOptions {
  /** Artifact URI used in SARIF output and unified diff headers */
  filename?: string;
  /** Optional custom policy pack for rule toggles and severity overrides */
  policy?: PolicyPack;
}
