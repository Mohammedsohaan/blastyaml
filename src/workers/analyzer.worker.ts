import { analyzeWorkflow } from '../engine/analyzer';
import type { WorkerRequest, WorkerResponse } from './protocol';

export interface WorkerRuntimeState {
  latestGeneration: number;
}

function nowMs(): number {
  if (
    typeof performance !== 'undefined' &&
    typeof performance.now === 'function'
  ) {
    return performance.now();
  }
  return Date.now();
}

export function createWorkerMessageHandler(
  postMessage: (response: WorkerResponse) => void,
  state: WorkerRuntimeState = { latestGeneration: 0 },
): (message: WorkerRequest) => void {
  return (message: WorkerRequest) => {
    if (!message || typeof message !== 'object') {
      return;
    }

    if (message.type === 'cancel') {
      if (message.generation > state.latestGeneration) {
        state.latestGeneration = message.generation;
      }
      return;
    }

    if (message.type === 'analyze') {
      if (message.generation < state.latestGeneration) {
        postMessage({
          type: 'cancelled',
          requestId: message.requestId,
          generation: message.generation,
        });
        return;
      }

      state.latestGeneration = message.generation;
      const start = nowMs();

      try {
        const result = analyzeWorkflow(message.yaml, message.options);
        const durationMs = Math.max(0, nowMs() - start);

        if (message.generation < state.latestGeneration) {
          postMessage({
            type: 'cancelled',
            requestId: message.requestId,
            generation: message.generation,
          });
          return;
        }

        postMessage({
          type: 'result',
          requestId: message.requestId,
          generation: message.generation,
          result,
          durationMs,
        });
      } catch (err) {
        postMessage({
          type: 'error',
          requestId: message.requestId,
          generation: message.generation,
          error: {
            message: err instanceof Error ? err.message : String(err),
            name: err instanceof Error ? err.name : undefined,
          },
        });
      }
    }
  };
}

interface DedicatedWorkerScopeLike {
  postMessage: (msg: WorkerResponse) => void;
  addEventListener: (
    type: 'message',
    listener: (event: { data: WorkerRequest }) => void,
  ) => void;
}

declare const WorkerGlobalScope:
  | (new () => DedicatedWorkerScopeLike)
  | undefined;

// Register listener only when executing inside a Web Worker global scope
if (
  typeof WorkerGlobalScope !== 'undefined' &&
  typeof self !== 'undefined' &&
  self instanceof WorkerGlobalScope
) {
  const workerScope = self as unknown as DedicatedWorkerScopeLike;
  const handle = createWorkerMessageHandler((response) => {
    workerScope.postMessage(response);
  });

  workerScope.addEventListener('message', (event) => {
    handle(event.data);
  });
}
