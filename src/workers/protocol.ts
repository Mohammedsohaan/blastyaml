import type { AnalysisResult, AnalyzeOptions } from '../engine/types';

export type WorkerRequest =
  | {
      type: 'analyze';
      requestId: number;
      generation: number;
      yaml: string;
      options?: AnalyzeOptions;
    }
  | {
      type: 'cancel';
      generation: number;
    };

export type WorkerResponse =
  | {
      type: 'result';
      requestId: number;
      generation: number;
      result: AnalysisResult;
      durationMs: number;
    }
  | {
      type: 'cancelled';
      requestId: number;
      generation: number;
    }
  | {
      type: 'error';
      requestId: number;
      generation: number;
      error: {
        message: string;
        name?: string;
      };
    };

export interface AnalyzeSuccessPayload {
  requestId: number;
  generation: number;
  result: AnalysisResult;
  durationMs: number;
}

export class AnalysisCancelledError extends Error {
  readonly code = 'ANALYSIS_CANCELLED';

  constructor(message = 'Analysis request was cancelled') {
    super(message);
    this.name = 'AnalysisCancelledError';
  }
}

export function isAnalysisCancelledError(
  error: unknown,
): error is AnalysisCancelledError {
  return (
    error instanceof AnalysisCancelledError ||
    (typeof error === 'object' &&
      error !== null &&
      'name' in error &&
      (error as { name?: unknown }).name === 'AnalysisCancelledError')
  );
}
