/** Browser-only transport policy. Server limits, catalog validation and authorization
 * remain authoritative. These checks avoid accidental large sends and prevent
 * untrusted error bodies from becoming UI messages. */
import type { AnalystResult } from "./ai-offline-analyst";
import { DETECTION_RULES } from "./crypto-rules";
import { readWebReport, type WebReportInput } from "./web-scan-report";

import { UPLOAD_LIMITS, isTlsUpload } from "./web-upload-limits";
import { createWebScanSession, type WebScanState } from "./web-scan-session";

type ScanInput = { text: string; files: readonly File[]; staticTls: boolean };
export type AnalystAction = "offline" | "provider";
export class AnalystClientError extends Error {
  readonly providerBlocked: boolean;
  constructor(message: string, providerBlocked: boolean) {
    super(message);
    this.providerBlocked = providerBlocked;
  }
}

export const SCAN_TOO_LARGE = "Scan input is too large. Reduce the pasted text or the size or number of files and try again.";
const SCAN_MALFORMED = "The scanner could not read this input. Check the files and text and try again.";
const SCAN_BUSY = "The scanner is busy. Wait a moment before trying again.";
const SCAN_UNAVAILABLE = "The scanner is unavailable right now. Your input is still available to retry.";
const INVALID_REPORT = "The scan returned an invalid report. No result is shown.";

export function scanInputError({ text, files, staticTls }: ScanInput): string | null {
  const cap = UPLOAD_LIMITS;
  // Every UTF-16 unit requires at least one UTF-8 byte. Reject huge strings
  // before allocating their encoded copy.
  if (text.length > cap.textBytes || files.length > cap.fileCount) return SCAN_TOO_LARGE;
  let wireTextBytes = new TextEncoder().encode(text).byteLength;
  if (wireTextBytes > cap.textBytes) return SCAN_TOO_LARGE;
  const hasPaste = Boolean(text.trim());
  if (!hasPaste && !files.length) return "Please upload files or paste text to scan.";
  // FormData serializes LF and bare CR in text fields as CRLF. Count the
  // additional wire bytes/lines without allocating a normalized string.
  // File contents stay unread; each uploaded file contributes at least one
  // logical line and the server checks the actual complete multipart body.
  let lines = files.length + Number(hasPaste);
  if (hasPaste) {
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c === 13 || c === 10) {
        if (c === 13 && text.charCodeAt(i + 1) === 10) i++;
        else wireTextBytes++;
        lines++;
        if (lines > cap.logicalLineCount || wireTextBytes > cap.textBytes) return SCAN_TOO_LARGE;
      }
    }
  }
  let bytes = 0, tls = 0;
  for (const file of files) {
    bytes += file.size;
    if (file.size > cap.fileBytes || bytes > cap.aggregateFileBytes ||
        file.name.length > cap.filenameBytes || new TextEncoder().encode(file.name).byteLength > cap.filenameBytes)
      return SCAN_TOO_LARGE;
    if (staticTls && isTlsUpload(file.name)) {
      tls += file.size;
      if (file.size > cap.tlsFileBytes || tls > cap.tlsAggregateFileBytes) return SCAN_TOO_LARGE;
    }
  }
  return null;
}

function scanError(status: number) {
  if (status === 413) return SCAN_TOO_LARGE;
  if (status === 400 || status === 415 || status === 422) return SCAN_MALFORMED;
  if (status === 429 || status === 503) return SCAN_BUSY;
  if (status === 408) return "The scanner did not receive the input in time. Check your connection and try again.";
  return SCAN_UNAVAILABLE;
}

/** Do not keep a rejected upstream body or wait for its cancellation. */
function discardBody(response: Response) {
  try { void response.body?.cancel().catch(() => {}); } catch { /* best effort */ }
}

export async function requestWebScan(input: ScanInput, signal: AbortSignal, send: typeof fetch = fetch): Promise<WebReportInput> {
  if (signal.aborted) throw new Error(SCAN_UNAVAILABLE);
  const problem = scanInputError(input);
  if (problem) throw new Error(problem);
  const form = new FormData();
  if (input.staticTls) form.append("sourceTls", "1");
  if (input.text.trim()) form.append("text", input.text);
  for (const file of input.files) form.append("files", file);
  let response: Response;
  try {
    response = await send("/api", { method: "POST", body: form, signal,
      cache: "no-store", redirect: "error" });
  } catch { throw new Error(SCAN_UNAVAILABLE); }
  if (signal.aborted) { discardBody(response); throw new Error(SCAN_UNAVAILABLE); }
  if (!response.ok) {
    discardBody(response);
    throw new Error(scanError(response.status));
  }
  try {
    const report = readWebReport(await boundedJson(response, UPLOAD_LIMITS.responseBytes, signal));
    if (report) return report;
  } catch { /* never display raw response or parser exception */ }
  throw new Error(INVALID_REPORT);
}

/** JSON is only an input to closed validation, never rendered as an error.
 * Limit actual consumed bytes as well as declared size; avoid retaining a large
 * upstream error or provider response at this client boundary. */
async function boundedJson(response: Response, max: number, signal: AbortSignal): Promise<unknown> {
  if (signal.aborted) { discardBody(response); throw new Error("Cancelled."); }
  const contentLength = response.headers.get("content-length");
  if (contentLength !== null &&
    (!/^\d+$/.test(contentLength) || Number(contentLength) > max)) {
    discardBody(response);
    throw new Error("Response too large.");
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Missing response.");
  const cancel = () => {
    try { void reader.cancel().catch(() => {}); } catch { /* best effort */ }
  };
  let bytes = 0, text = "", chunks = 0, empty = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  signal.addEventListener("abort", cancel, { once: true });
  try {
    if (signal.aborted) throw new Error("Cancelled.");
    for (;;) {
      const part = await reader.read();
      if (signal.aborted) throw new Error("Cancelled.");
      if (part.done) break;
      // Bound work even for adversarial zero-progress or tiny-chunk streams.
      if (++chunks > Math.min(max + 1, 32768)) throw new Error("Response fragment limit.");
      empty = part.value.byteLength ? 0 : empty + 1;
      if (empty > 16) throw new Error("Response made no progress.");
      bytes += part.value.byteLength;
      if (bytes > max) throw new Error("Response too large.");
      text += decoder.decode(part.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } catch {
    cancel();
    throw new Error("Invalid response.");
  } finally {
    signal.removeEventListener("abort", cancel);
    reader.releaseLock();
  }
}

function analystError(status: number, code: unknown, action: AnalystAction): string {
  if (status === 403) return "External provider access was denied by the server. You can still analyze offline.";
  if (status === 503 && code === "provider-disabled") return "External provider analysis is disabled on this deployment. Analyze offline instead.";
  if (status === 503 && action === "provider") return "The configured provider is unavailable. Analyze offline instead, or try again later.";
  if (status === 429 && code === "quota") return "The provider usage limit has been reached. You can still analyze offline.";
  if (status === 429) return "The analyst is busy. Wait before trying again.";
  if (status === 408) return "The analyst request timed out. Try again when ready.";
  if (status === 499) return "The analyst request was cancelled.";
  if (status === 502 || status === 504) return "Provider analysis failed or timed out. You can still analyze offline.";
  if (status === 400 || status === 415 || status === 413) return "The analyst could not accept this catalog request.";
  return "Analysis is unavailable right now. No analysis is shown.";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function readAnalysis(value: unknown, action: AnalystAction): AnalystResult | null {
  if (!isRecord(value) || value.verdict !== "needs-review" ||
      !["quantumImpact", "migrationPlan", "riskNarrative", "model", "analyzedAt"].every(k => typeof value[k] === "string") ||
      !Number.isFinite(Date.parse(value.analyzedAt as string)) ||
      !Array.isArray(value.signals) || !value.signals.every(s => typeof s === "string") ||
      value.mode !== (action === "offline" ? "offline" : "llm")) return null;
  // Copy only the existing display contract; ignore any unexpected keys.
  return {
    verdict: value.verdict as AnalystResult["verdict"], quantumImpact: value.quantumImpact as string,
    migrationPlan: value.migrationPlan as string, riskNarrative: value.riskNarrative as string,
    signals: value.signals as string[], model: value.model as string,
    mode: value.mode as AnalystResult["mode"], analyzedAt: value.analyzedAt as string,
  };
}

export async function requestCatalogAnalysis(catalogId: string, action: AnalystAction, signal: AbortSignal,
  send: typeof fetch = fetch): Promise<AnalystResult> {
  // Even if another client UI caller is added later, only send catalog IDs.
  // This is defense in depth; the API makes the actual authority decision.
  if (typeof catalogId !== "string" || catalogId.length > 128 ||
      new TextEncoder().encode(catalogId).byteLength > 128 ||
      !DETECTION_RULES.some(rule => rule.name === catalogId) || (action !== "offline" && action !== "provider"))
    throw new Error("This catalog entry cannot be analyzed.");
  if (signal.aborted) throw new Error("Analysis is unavailable right now. No analysis is shown.");
  let response: Response;
  try {
    response = await send("/api/ai-analyst", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version: 1, catalogId, action }), signal,
      cache: "no-store", redirect: "error",
    });
  } catch { throw new Error("Analysis is unavailable right now. No analysis is shown."); }
  if (signal.aborted) { discardBody(response); throw new Error("Analysis was cancelled."); }
  if (!response.ok) {
    let code: unknown;
    // Only distinguish closed provider and quota codes at the matching status.
    // Never display raw text, paths, provider diagnostics or arbitrary keys.
    if (response.status === 503 || response.status === 429) {
      try {
        const result = await boundedJson(response, 4096, signal);
        if (isRecord(result)) code = result.code;
      } catch { /* use safe status-only fallback */ }
    } else discardBody(response);
    throw new AnalystClientError(analystError(response.status, code, action), action === "provider" &&
      (response.status === 403 || (response.status === 503 && code === "provider-disabled")));
  }
  try {
    const result = readAnalysis(await boundedJson(response, 64 * 1024, signal), action);
    if (result) return result;
  } catch { /* never display raw parse error or response */ }
  throw new Error("The analyst returned an invalid response. No analysis is shown.");
}

export type CatalogAnalysisState = WebScanState<{ catalogId: string; analysis: AnalystResult }> & {
  providerBlocked: boolean;
  catalogId: string | null;
};

/** The actual dialog session owns one request at a time. New/closed catalog
 * contexts invalidate old completions; disabled or denied provider access is
 * not repeatedly submitted within the same open dialog. Explicit offline is
 * always available and does not silently repeat a provider request. */
export function createCatalogAnalysisSession(publish: (state: CatalogAnalysisState) => void) {
  let currentId: string | null = null, running: object | null = null, blocked = false;
  const session = createWebScanSession<{ catalogId: string; analysis: AnalystResult }>(
    state => publish({ ...state, catalogId: currentId, providerBlocked: blocked }));
  return {
    reset(catalogId: string | null) {
      currentId = catalogId;
      blocked = false;
      running = null;
      session.invalidate();
    },
    dispose() {
      currentId = null;
      blocked = false;
      running = null;
      session.dispose();
    },
    async run(catalogId: string, action: AnalystAction, send: typeof fetch = fetch): Promise<boolean> {
      if (currentId !== catalogId || running || (action === "provider" && blocked)) return false;
      const token = {};
      running = token;
      try {
        await session.run(async signal => {
          const isCurrent = session.guard();
          try {
            return { catalogId, analysis: await requestCatalogAnalysis(catalogId, action, signal, send) };
          } catch (error) {
            if (isCurrent() && error instanceof AnalystClientError && error.providerBlocked) blocked = true;
            throw error;
          }
        });
        return true;
      } finally {
        if (running === token) running = null;
      }
    },
  };
}
