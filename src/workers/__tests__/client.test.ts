import { describe, expect, it } from 'vitest';
import { PRESETS_BY_ID } from '../../presets';
import { createWorkerMessageHandler } from '../analyzer.worker';
import {
  AnalysisCancelledError,
  AnalyzerWorkerClient,
  createAnalyzerClient,
  isAnalysisCancelledError,
  type WorkerErrorEventLike,
  type WorkerLike,
  type WorkerMessageEventLike,
  type WorkerRequest,
  type WorkerResponse,
} from '../client';

class MockAnalyzerWorker implements WorkerLike {
  private readonly messageListeners = new Set<
    (event: WorkerMessageEventLike) => void
  >();
  private readonly errorListeners = new Set<
    (event: WorkerErrorEventLike) => void
  >();
  private readonly messageErrorListeners = new Set<() => void>();
  private readonly handler: (msg: WorkerRequest) => void;
  public readonly postedMessages: WorkerRequest[] = [];
  public terminated = false;
  public deferResponses = true;
  public suppressResponses = false;

  constructor(options?: { defer?: boolean; suppress?: boolean }) {
    this.deferResponses = options?.defer ?? true;
    this.suppressResponses = options?.suppress ?? false;
    this.handler = createWorkerMessageHandler((response) => {
      if (this.terminated || this.suppressResponses) return;
      this.emitMessage(response);
    });
  }

  emitMessage(data: WorkerResponse): void {
    for (const listener of this.messageListeners) {
      listener({ data });
    }
  }

  emitError(message: string): void {
    for (const listener of this.errorListeners) {
      listener({ message });
    }
  }

  emitMessageError(): void {
    for (const listener of this.messageErrorListeners) {
      listener();
    }
  }

  postMessage(message: WorkerRequest): void {
    this.postedMessages.push(message);
    if (this.terminated) return;
    if (this.deferResponses) {
      queueMicrotask(() => {
        if (!this.terminated) {
          this.handler(message);
        }
      });
    } else {
      this.handler(message);
    }
  }

  terminate(): void {
    this.terminated = true;
  }

  addEventListener(
    type: 'message' | 'error' | 'messageerror',
    listener:
      | ((event: WorkerMessageEventLike) => void)
      | ((event: WorkerErrorEventLike) => void)
      | (() => void),
  ): void {
    if (type === 'message') {
      this.messageListeners.add(
        listener as (event: WorkerMessageEventLike) => void,
      );
    } else if (type === 'error') {
      this.errorListeners.add(
        listener as (event: WorkerErrorEventLike) => void,
      );
    } else {
      this.messageErrorListeners.add(listener as () => void);
    }
  }

  removeEventListener(
    type: 'message' | 'error' | 'messageerror',
    listener:
      | ((event: WorkerMessageEventLike) => void)
      | ((event: WorkerErrorEventLike) => void)
      | (() => void),
  ): void {
    if (type === 'message') {
      this.messageListeners.delete(
        listener as (event: WorkerMessageEventLike) => void,
      );
    } else if (type === 'error') {
      this.errorListeners.delete(
        listener as (event: WorkerErrorEventLike) => void,
      );
    } else {
      this.messageErrorListeners.delete(listener as () => void);
    }
  }
}

describe('Analyzer Web Worker & Client Bridge (M2)', () => {
  describe('createWorkerMessageHandler', () => {
    it('analyzes workflow YAML and returns deterministic findings, patch, and SARIF', () => {
      const responses: WorkerResponse[] = [];
      const handle = createWorkerMessageHandler((res) => responses.push(res));

      handle({
        type: 'analyze',
        requestId: 1,
        generation: 1,
        yaml: PRESETS_BY_ID['comment2shell'].yaml,
        options: { filename: '.github/workflows/comment.yml' },
      });

      expect(responses).toHaveLength(1);
      const res = responses[0];
      expect(res.type).toBe('result');
      if (res.type === 'result') {
        expect(res.requestId).toBe(1);
        expect(res.generation).toBe(1);
        expect(res.durationMs).toBeGreaterThanOrEqual(0);
        expect(res.result.findings.length).toBeGreaterThan(0);
        expect(res.result.patch.unifiedDiff).toContain('comment.yml');
        expect(res.result.sarif.version).toBe('2.1.0');
      }
    });

    it('drops stale generation analyze requests after cancel or newer generation', () => {
      const responses: WorkerResponse[] = [];
      const handle = createWorkerMessageHandler((res) => responses.push(res));

      handle({ type: 'cancel', generation: 5 });
      handle({
        type: 'analyze',
        requestId: 10,
        generation: 3,
        yaml: PRESETS_BY_ID['hardened-baseline'].yaml,
      });

      expect(responses).toEqual([
        { type: 'cancelled', requestId: 10, generation: 3 },
      ]);
    });

    it('reports structured errors without throwing out of the worker handler', () => {
      const responses: WorkerResponse[] = [];
      const handle = createWorkerMessageHandler((res) => responses.push(res));

      handle({
        type: 'analyze',
        requestId: 2,
        generation: 1,
        // @ts-expect-error testing runtime defensive error handling for invalid payload
        yaml: null,
      });

      expect(responses).toHaveLength(1);
      expect(responses[0].type).toBe('error');
      if (responses[0].type === 'error') {
        expect(responses[0].error.message.length).toBeGreaterThan(0);
      }
    });
  });

  describe('AnalyzerWorkerClient', () => {
    it('executes analysis off-thread via WorkerLike and returns findings', async () => {
      const worker = new MockAnalyzerWorker();
      const client = new AnalyzerWorkerClient({ workerFactory: () => worker });

      const payload = await client.analyze(PRESETS_BY_ID['comment2shell'].yaml);
      expect(payload.requestId).toBe(1);
      expect(payload.generation).toBe(1);
      expect(payload.result.summary.blastRadius).toBe('critical');
      expect(client.pendingCount).toBe(0);

      client.dispose();
      expect(worker.terminated).toBe(true);
      expect(client.isDisposed).toBe(true);
    });

    it('supersedes older in-flight requests when analyze() is called rapidly', async () => {
      const worker = new MockAnalyzerWorker();
      const client = new AnalyzerWorkerClient({ workerFactory: () => worker });

      const firstPromise = client.analyze(PRESETS_BY_ID['comment2shell'].yaml);
      const secondPromise = client.analyze(
        PRESETS_BY_ID['hardened-baseline'].yaml,
      );

      await expect(firstPromise).rejects.toSatisfy((err: unknown) =>
        isAnalysisCancelledError(err),
      );
      const second = await secondPromise;
      expect(second.requestId).toBe(2);
      expect(second.generation).toBe(2);
      expect(second.result.summary.passed).toBe(true);
      expect(client.pendingCount).toBe(0);

      client.dispose();
    });

    it('supports explicit cancel() and keeps client operational for future runs', async () => {
      const worker = new MockAnalyzerWorker();
      const client = new AnalyzerWorkerClient({ workerFactory: () => worker });

      const pending = client.analyze(PRESETS_BY_ID['comment2shell'].yaml);
      client.cancel();

      await expect(pending).rejects.toBeInstanceOf(AnalysisCancelledError);
      expect(worker.postedMessages.some((m) => m.type === 'cancel')).toBe(true);

      const next = await client.analyze(PRESETS_BY_ID['hardened-baseline'].yaml);
      expect(next.result.summary.passed).toBe(true);
      client.dispose();
    });

    it('recovers from worker crash events by terminating and respawning on next analyze()', async () => {
      const workers: MockAnalyzerWorker[] = [];
      const client = new AnalyzerWorkerClient({
        workerFactory: () => {
          const w = new MockAnalyzerWorker({ suppress: workers.length === 0 });
          workers.push(w);
          return w;
        },
      });

      const failedRun = client.analyze(PRESETS_BY_ID['comment2shell'].yaml);
      workers[0].emitError('Simulated worker OOM');
      await expect(failedRun).rejects.toThrow('Simulated worker OOM');
      expect(workers[0].terminated).toBe(true);

      const recovered = await client.analyze(
        PRESETS_BY_ID['hardened-baseline'].yaml,
      );
      expect(workers).toHaveLength(2);
      expect(recovered.result.summary.passed).toBe(true);
      client.dispose();
    });

    it('handles messageerror events by rejecting and resetting worker', async () => {
      const worker = new MockAnalyzerWorker({ suppress: true });
      const client = new AnalyzerWorkerClient({ workerFactory: () => worker });

      const pending = client.analyze(PRESETS_BY_ID['comment2shell'].yaml);
      worker.emitMessageError();

      await expect(pending).rejects.toThrow(
        'Failed to deserialize response from analyzer worker',
      );
      expect(worker.terminated).toBe(true);
      client.dispose();
    });

    it('enforces request timeout and cleans up hung workers', async () => {
      const worker = new MockAnalyzerWorker({ suppress: true });
      const client = new AnalyzerWorkerClient({
        workerFactory: () => worker,
        timeoutMs: 25,
      });

      await expect(
        client.analyze(PRESETS_BY_ID['comment2shell'].yaml),
      ).rejects.toThrow(/timed out/i);
      expect(worker.terminated).toBe(true);
      expect(client.pendingCount).toBe(0);
      client.dispose();
    });

    it('resets a broken worker when postMessage throws and respawns on next analyze()', async () => {
      const workers: MockAnalyzerWorker[] = [];
      let shouldThrowOnPost = true;
      const client = new AnalyzerWorkerClient({
        workerFactory: () => {
          const w = new MockAnalyzerWorker();
          const origPost = w.postMessage.bind(w);
          w.postMessage = (msg) => {
            if (shouldThrowOnPost) {
              throw new Error('Port closed');
            }
            origPost(msg);
          };
          workers.push(w);
          return w;
        },
      });

      await expect(
        client.analyze(PRESETS_BY_ID['comment2shell'].yaml),
      ).rejects.toThrow('Port closed');
      expect(workers[0].terminated).toBe(true);

      shouldThrowOnPost = false;
      const recovered = await client.analyze(
        PRESETS_BY_ID['hardened-baseline'].yaml,
      );
      expect(workers).toHaveLength(2);
      expect(recovered.result.summary.passed).toBe(true);
      client.dispose();
    });

    it('is safe to instantiate during SSR when global Worker is undefined', async () => {
      const client = createAnalyzerClient();
      expect(client.isDisposed).toBe(false);
      await expect(
        client.analyze(PRESETS_BY_ID['hardened-baseline'].yaml),
      ).rejects.toThrow(/not available/i);
      client.dispose();
      // Idempotent second dispose
      client.dispose();
      expect(client.isDisposed).toBe(true);
    });
  });
});
