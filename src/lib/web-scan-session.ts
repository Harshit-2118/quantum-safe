/** State published to the UI for the current inputs and request only. */
export type WebScanState<T> =
  | { phase: "idle" }
  | { phase: "pending" }
  | { phase: "complete"; result: T }
  | { phase: "error"; message: string };

export function createWebScanSession<T>(publish: (state: WebScanState<T>) => void) {
  let generation = 0;
  let active: AbortController | undefined;
  let ready: { result: T } | undefined;

  function advance(): number {
    const next = ++generation;
    const previous = active;
    active = undefined;
    ready = undefined;
    previous?.abort();
    return next;
  }

  return {
    invalidate() {
      const next = advance();
      if (next === generation) publish({ phase: "idle" });
    },
    /** Cancel an in-flight request without clearing the user's inputs. */
    cancel() {
      if (!active) return;
      const next = advance();
      if (next === generation) publish({ phase: "idle" });
    },
    /** A retained click handler cannot export an invalidated render's result. */
    withCurrentResult(expected: T, consume: (result: T) => void): boolean {
      if (!ready || ready.result !== expected) return false;
      consume(ready.result);
      return true;
    },
    dispose() {
      advance();
    },
    /** Guard other asynchronous views derived from the current input/result. */
    guard() {
      const current = generation;
      return () => current === generation;
    },
    async run(request: (signal: AbortSignal) => Promise<T>) {
      const requestGeneration = advance();
      if (requestGeneration !== generation) return;
      const controller = new AbortController();
      active = controller;
      publish({ phase: "pending" });
      if (requestGeneration !== generation) return;

      let settled: WebScanState<T>;
      try {
        const result = await request(controller.signal);
        settled = { phase: "complete", result };
      } catch (error) {
        settled = {
          phase: "error",
          message: error instanceof Error ? error.message : "An unexpected error occurred.",
        };
      }
      // Abort is best-effort. A transport or response parser might complete after
      // input edits or newer requests; stale completions publish nothing at all.
      if (requestGeneration !== generation) return;
      active = undefined;
      if (settled.phase === "complete") ready = { result: settled.result };
      publish(settled);
    },
  };
}
