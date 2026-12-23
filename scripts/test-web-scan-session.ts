import assert from "node:assert/strict";
import { createWebScanSession, type WebScanState } from "../src/lib/web-scan-session";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

function fixture() {
  const states: WebScanState<string>[] = [];
  const session = createWebScanSession<string>((state) => states.push(state));
  const reply = () => {
    const response = deferred<string>();
    let signal: AbortSignal | undefined;
    const settled = session.run((input) => {
      signal = input;
      // Deliberately ignore abort, as some transports and parsers can still settle.
      return response.promise;
    });
    assert(signal);
    return { response, signal, settled };
  };
  return { session, states, reply };
}

async function main() {
  {
    const { session, states, reply } = fixture();
    const request = reply();
    request.response.resolve("old grade/export");
    await request.settled;
    assert.deepEqual(states, [{ phase: "pending" }, { phase: "complete", result: "old grade/export" }]);
    const isCurrent = session.guard();
    session.invalidate();
    assert.equal(isCurrent(), false);
    assert.deepEqual(states.at(-1), { phase: "idle" }, "editing/removal/mode changes must discard completed output");
  }
  {
    const { session, states, reply } = fixture();
    const old = reply();
    session.invalidate();
    assert.equal(old.signal.aborted, true);
    old.response.resolve("old success after edit");
    await old.settled;
    assert.deepEqual(states, [{ phase: "pending" }, { phase: "idle" }]);
  }
  {
    const { states, reply } = fixture();
    const old = reply();
    const next = reply();
    assert.equal(old.signal.aborted, true);
    old.response.reject(new Error("old failure"));
    await old.settled;
    assert.deepEqual(states, [{ phase: "pending" }, { phase: "pending" }], "stale error/settled state must not clear newer busy state");
    next.response.resolve("new result");
    await next.settled;
    assert.deepEqual(states.at(-1), { phase: "complete", result: "new result" });
  }
  {
    const { states, reply } = fixture();
    const old = reply();
    const next = reply();
    next.response.resolve("new result");
    await next.settled;
    old.response.resolve("old result");
    await old.settled;
    assert.deepEqual(states, [{ phase: "pending" }, { phase: "pending" }, { phase: "complete", result: "new result" }]);
  }
  {
    const { session, states, reply } = fixture();
    const request = reply();
    request.response.reject(new Error("current failure"));
    await request.settled;
    assert.deepEqual(states.at(-1), { phase: "error", message: "current failure" });
    session.invalidate();
    assert.deepEqual(states.at(-1), { phase: "idle" }, "reset must clear a current error");
    const retry = reply();
    retry.response.resolve("successful retry");
    await retry.settled;
    assert.deepEqual(states.at(-1), { phase: "complete", result: "successful retry" });
  }
  {
    const { session, states, reply } = fixture();
    const request = reply();
    session.invalidate();
    request.response.reject(new Error("old failure after reset"));
    await request.settled;
    assert.deepEqual(states, [{ phase: "pending" }, { phase: "idle" }]);
  }
  {
    const { session, states, reply } = fixture();
    const request = reply();
    session.dispose();
    assert.equal(request.signal.aborted, true);
    request.response.resolve("success after cleanup");
    await request.settled;
    assert.deepEqual(states, [{ phase: "pending" }], "cleanup must not publish stale updates");
    const next = reply();
    next.response.resolve("new mount request");
    await next.settled;
    assert.deepEqual(states.at(-1), { phase: "complete", result: "new mount request" });
  }
  {
    const { session, states, reply } = fixture();
    const displayed = reply();
    displayed.response.resolve("stale grade");
    await displayed.settled;
    const exported: string[] = [];
    // Represents a closure retained by a render before React flushes the update.
    const exportDisplayed = () => session.withCurrentResult("stale grade", result => exported.push(result));
    assert.equal(exportDisplayed(), true);
    session.invalidate();
    assert.equal(exportDisplayed(), false);
    assert.deepEqual(exported, ["stale grade"]);
    const old = reply();
    assert.equal(exportDisplayed(), false);
    session.cancel();
    assert.equal(old.signal.aborted, true);
    assert.deepEqual(states.at(-1), { phase: "idle" });
    const retried = reply();
    old.response.resolve("delayed cancelled result");
    await old.settled;
    assert.deepEqual(states.at(-1), { phase: "pending" });
    retried.response.resolve("retry grade");
    await retried.settled;
    session.cancel(); // A retained Cancel click after completion must preserve the result.
    assert.equal(session.withCurrentResult("retry grade", result => exported.push(result)), true);
    assert.equal(exportDisplayed(), false);
    session.dispose();
    assert.equal(session.withCurrentResult("retry grade", result => exported.push(result)), false);
    assert.deepEqual(exported, ["stale grade", "retry grade"]);
  }
  console.log("Web scan session: 8/8 lifecycle cases passed (including cancel and stale exports).");
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
