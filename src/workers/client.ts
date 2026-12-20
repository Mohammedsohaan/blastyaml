import type { AnalyzeOptions } from '../engine/types';
import {
  AnalysisCancelledError,
  isAnalysisCancelledError,
  type AnalyzeSuccessPayload,
  type WorkerRequest,
  type WorkerResponse,
} from './protocol';

export { AnalysisCancelledError, isAnalysisCancelledError };
export type { AnalyzeSuccessPayload, WorkerRequest, WorkerResponse };

export {
  POLICY_STORAGE_KEY,
  createDefaultPolicyPack,
  loadPolicyPack,
  resetPolicyPack,
  savePolicyPack,
  validatePolicyPack,
  type StorageLike,
} from '../engine/policy';
export { RULE_DEFINITIONS } from '../engine/rules';
export {
  ALL_RULE_IDS_V3,
  RULE_CATALOG_V3,
  runAllRulesV3,
  type RulePersona,
  type UnifiedFinding,
  type UnifiedRuleMeta,
} from '../engine/rules/registryV3';
export {
  WORKFLOW_BENCHMARK_ROWS,
  buildCommandPaletteItems,
  createOfflineLockGuard,
  type CommandPaletteItem,
  type OfflineLockGuard,
  type WorkflowBenchmarkRow,
} from '../engine/trustErgonomics';
export {
  buildActionSupplyChainXray,
  computeRepoSecurityGrade,
  detectCrossWorkflowChains,
  scanRepositoryFiles,
  type ActionSupplyChainXray,
  type CrossWorkflowChain,
  type RepoFileEntry,
  type RepoScanResult,
} from '../engine/repoScanner';
export {
  resolveWorkflowShas,
  type ResolvedActionRef,
} from '../engine/shaResolver';
export {
  generateAgentSkillTemplate,
  generateExecutiveAuditHtml,
  generateGhPrCommand,
  generateHardenedDependabotYml,
  generatePreCommitHook,
  generateReadmeBadge,
} from '../engine/devToolkit';
export {
  buildParallelStepsGantt,
  computePrSecurityDelta,
  evaluateGateBreaker,
  generateActionsRulesetPolicy,
  type ActionsRulesetResult,
  type GateBreakerResult,
} from '../engine/polishPackCore';
export {
  buildTransitivePinningTree,
  exportCiSbom,
  importExternalPolicyConfig,
} from '../engine/polishPackSupplyChain';
export {
  DEFENSE_CONTROLS,
  evaluateDefenseInDepth,
  type DefenseControl,
  type DefenseControlId,
  type DefenseStatus,
} from '../engine/defenseInDepth';
export {
  WHAT_IF_SCENARIOS,
  buildAttackReplayFrames,
  computeBlastRadiusFocus,
  evaluateWhatIfReachability,
  traceTaintFlow,
  type AttackReplayFrame,
  type AttackReplayState,
  type WhatIfScenario,
  type WhatIfScenarioId,
  type WhatIfTarget,
} from '../engine/dagInteractions';
export {
  buildSecretPermissionMatrix,
  buildSplitDagComparison,
  renderShareCardSvg,
  type HeatmapRiskLevel,
  type SecretPermissionMatrix,
  type SecretPermissionMatrixRow,
  type ShareCardSvgParams,
  type SplitDagComparison,
} from '../engine/visualExports';

export type {
  AnalysisResult,
  AnalysisSummary,
  AnalyzeOptions,
  AttackPath,
  AttackPathNode,
  DagEdge,
  DagEdgeType,
  DagNode,
  DagNodeType,
  ExpressionRef,
  Finding,
  HardeningPatch,
  ParseErrorInfo,
  ParsedJob,
  ParsedStep,
  ParsedWorkflow,
  PatchEdit,
  PolicyPack,
  PolicyValidationResult,
  RuleId,
  RulePolicyOverride,
  SarifLog,
  Severity,
  SourcePosition,
  SourceRange,
  WorkflowPermissionLevel,
  WorkflowPermissions,
  WorkflowTrigger,
} from '../engine/types';

export interface WorkerMessageEventLike {
  data: WorkerResponse;
}

export interface WorkerErrorEventLike {
  message?: string;
  error?: unknown;
}

export interface WorkerLike {
  postMessage(message: WorkerRequest): void;
  terminate(): void;
  addEventListener(
    type: 'message',
    listener: (event: WorkerMessageEventLike) => void,
  ): void;
  addEventListener(
    type: 'error',
    listener: (event: WorkerErrorEventLike) => void,
  ): void;
  addEventListener(type: 'messageerror', listener: () => void): void;
  removeEventListener(
    type: 'message',
    listener: (event: WorkerMessageEventLike) => void,
  ): void;
  removeEventListener(
    type: 'error',
    listener: (event: WorkerErrorEventLike) => void,
  ): void;
  removeEventListener(type: 'messageerror', listener: () => void): void;
}

export interface AnalyzerClientOptions {
  /** Custom worker factory for testing or custom bundling */
  workerFactory?: () => WorkerLike;
  /** Per-request timeout in ms (default: 30000; 0 disables timeout) */
  timeoutMs?: number;
}

interface PendingRequest {
  requestId: number;
  generation: number;
  resolve: (payload: AnalyzeSuccessPayload) => void;
  reject: (error: Error) => void;
  timer?: ReturnType<typeof setTimeout>;
}

function createDefaultWorker(): WorkerLike {
  if (typeof Worker === 'undefined') {
    throw new Error(
      'Web Workers are not available in the current runtime environment.',
    );
  }
  return new Worker(
    new URL('./analyzer.worker.ts', import.meta.url),
  ) as unknown as WorkerLike;
}

export class AnalyzerWorkerClient {
  private readonly workerFactory: () => WorkerLike;
  private readonly timeoutMs: number;
  private worker: WorkerLike | null = null;
  private disposed = false;
  private nextRequestId = 1;
  private currentGeneration = 0;
  private readonly pending = new Map<number, PendingRequest>();

  constructor(options: AnalyzerClientOptions = {}) {
    this.workerFactory = options.workerFactory ?? createDefaultWorker;
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  private readonly handleMessage = (event: WorkerMessageEventLike): void => {
    const data = event.data;
    if (!data || typeof data !== 'object') return;

    const entry = this.pending.get(data.requestId);
    if (!entry) {
      return;
    }

    this.pending.delete(data.requestId);
    if (entry.timer !== undefined) {
      clearTimeout(entry.timer);
    }

    if (data.generation < this.currentGeneration || data.type === 'cancelled') {
      entry.reject(
        new AnalysisCancelledError(
          `Request #${data.requestId} superseded by newer generation`,
        ),
      );
      return;
    }

    if (data.type === 'error') {
      const err = new Error(data.error.message || 'Worker analysis failed');
      if (data.error.name) {
        err.name = data.error.name;
      }
      entry.reject(err);
      return;
    }

    if (data.type === 'result') {
      entry.resolve({
        requestId: data.requestId,
        generation: data.generation,
        result: data.result,
        durationMs: data.durationMs,
      });
    }
  };

  private readonly handleWorkerError = (event: WorkerErrorEventLike): void => {
    const message =
      event.message ||
      (event.error instanceof Error
        ? event.error.message
        : 'Analyzer worker crashed');
    this.resetWorkerWithError(new Error(message));
  };

  private readonly handleMessageError = (): void => {
    this.resetWorkerWithError(
      new Error('Failed to deserialize response from analyzer worker'),
    );
  };

  private ensureWorker(): WorkerLike {
    if (this.disposed) {
      throw new Error('AnalyzerWorkerClient has been disposed.');
    }
    if (this.worker) {
      return this.worker;
    }
    const instance = this.workerFactory();
    instance.addEventListener('message', this.handleMessage);
    instance.addEventListener('error', this.handleWorkerError);
    instance.addEventListener('messageerror', this.handleMessageError);
    this.worker = instance;
    return instance;
  }

  private detachAndTerminateWorker(): void {
    if (!this.worker) return;
    this.worker.removeEventListener('message', this.handleMessage);
    this.worker.removeEventListener('error', this.handleWorkerError);
    this.worker.removeEventListener('messageerror', this.handleMessageError);
    this.worker.terminate();
    this.worker = null;
  }

  private resetWorkerWithError(err: Error): void {
    this.rejectAllPending(err);
    this.detachAndTerminateWorker();
  }

  private rejectAllPending(errFactory: Error | ((req: PendingRequest) => Error)): void {
    for (const [id, entry] of this.pending.entries()) {
      this.pending.delete(id);
      if (entry.timer !== undefined) {
        clearTimeout(entry.timer);
      }
      const err =
        typeof errFactory === 'function' ? errFactory(entry) : errFactory;
      entry.reject(err);
    }
  }

  /**
   * Analyzes workflow YAML off the main thread.
   * Calling analyze() supersedes any previous in-flight analysis request.
   */
  analyze(
    yaml: string,
    options?: AnalyzeOptions,
  ): Promise<AnalyzeSuccessPayload> {
    if (this.disposed) {
      return Promise.reject(
        new Error('AnalyzerWorkerClient has been disposed.'),
      );
    }

    let worker: WorkerLike;
    try {
      worker = this.ensureWorker();
    } catch (err) {
      return Promise.reject(
        err instanceof Error ? err : new Error(String(err)),
      );
    }

    const requestId = this.nextRequestId++;
    const generation = ++this.currentGeneration;

    // Supersede older in-flight requests cleanly on the client
    this.rejectAllPending(
      (req) =>
        new AnalysisCancelledError(
          `Request #${req.requestId} superseded by generation ${generation}`,
        ),
    );

    return new Promise<AnalyzeSuccessPayload>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      if (this.timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!this.pending.has(requestId)) return;
          this.pending.delete(requestId);
          this.detachAndTerminateWorker();
          reject(
            new Error(
              `Analyzer worker timed out after ${this.timeoutMs}ms on request #${requestId}`,
            ),
          );
        }, this.timeoutMs);
      }

      this.pending.set(requestId, {
        requestId,
        generation,
        resolve,
        reject,
        timer,
      });

      try {
        worker.postMessage({
          type: 'analyze',
          requestId,
          generation,
          yaml,
          options,
        });
      } catch (err) {
        this.pending.delete(requestId);
        if (timer !== undefined) {
          clearTimeout(timer);
        }
        this.detachAndTerminateWorker();
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /** Cancels any in-flight analysis requests and advances the generation guard. */
  cancel(): void {
    if (this.disposed) return;
    const generation = ++this.currentGeneration;
    this.rejectAllPending(
      (req) =>
        new AnalysisCancelledError(
          `Request #${req.requestId} cancelled at generation ${generation}`,
        ),
    );
    if (this.worker) {
      try {
        this.worker.postMessage({
          type: 'cancel',
          generation,
        });
      } catch {
        this.detachAndTerminateWorker();
      }
    }
  }

  /** Returns the count of currently pending requests. */
  get pendingCount(): number {
    return this.pending.size;
  }

  /** Returns whether this client has been disposed. */
  get isDisposed(): boolean {
    return this.disposed;
  }

  /** Terminates the worker and rejects all pending requests. Idempotent. */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.currentGeneration++;
    this.rejectAllPending(
      new AnalysisCancelledError('AnalyzerWorkerClient disposed'),
    );
    this.detachAndTerminateWorker();
  }
}

export function createAnalyzerClient(
  options?: AnalyzerClientOptions,
): AnalyzerWorkerClient {
  return new AnalyzerWorkerClient(options);
}
