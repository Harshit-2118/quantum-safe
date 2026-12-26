import { Buffer } from "node:buffer";
import { UPLOAD_LIMITS, isTlsUpload, type UploadLimits } from "./web-upload-limits";

export type AdmittedUpload = { pasted: string | null; uploads: File[]; requestedTls: boolean };
type UploadErrorCode = "malformed-input" | "input-too-large" | "scan-busy" | "scan-unavailable";
const ERROR_INFO = {
  "malformed-input": { status: 400, error: "The scan input is malformed or could not be read." },
  "input-too-large": { status: 413, error: "The scan exceeds the allowed input or analysis limits." },
  "scan-busy": { status: 503, error: "The scanner is busy. Please try again later." },
  "scan-unavailable": { status: 500, error: "The scanner is temporarily unavailable." },
} as const;
export class UploadAdmissionError extends Error {
  readonly code: UploadErrorCode;
  constructor(code: UploadErrorCode) { super(code); this.code = code; }
}
function malformed(): never { throw new UploadAdmissionError("malformed-input"); }
function tooLarge(): never { throw new UploadAdmissionError("input-too-large"); }
function cancelBody(body: ReadableStream<Uint8Array> | null) {
  // A hostile/slow upstream cancellation callback must not hold an app slot.
  try { if (body && !body.locked) void body.cancel().catch(() => {}); } catch { /* best effort */ }
}
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+/;

/** Strict parameter grammar; duplicate parameter names are ambiguous. */
function parameters(value: string, expected: string, quotedPairs = true): Map<string, string> {
  const semi = value.indexOf(";");
  if (value.slice(0, semi < 0 ? undefined : semi).trim().toLowerCase() !== expected) malformed();
  const params = new Map<string, string>();
  let rest = semi < 0 ? "" : value.slice(semi);
  while (rest.length) {
    const key = /^;[ \t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \t]*=[ \t]*/.exec(rest);
    if (!key) malformed();
    const name = key[1].toLowerCase();
    if (params.has(name)) malformed();
    rest = rest.slice(key[0].length);
    let field = "";
    if (rest.startsWith('"')) {
      let i = 1, closed = false;
      for (; i < rest.length; i++) {
        const ch = rest[i];
        if (ch === '"') { closed = true; i++; break; }
        if (ch === "\\" && quotedPairs) {
          if (++i >= rest.length) malformed();
          field += rest[i];
        } else {
          if (/[\u0000-\u001f\u007f]/.test(ch)) malformed();
          field += ch;
        }
      }
      if (!closed) malformed();
      rest = rest.slice(i);
    } else {
      const token = TOKEN.exec(rest);
      if (!token) malformed();
      field = token[0]; rest = rest.slice(field.length);
    }
    params.set(name, field);
    rest = rest.replace(/^[ \t]+/, "");
    if (rest.length && !rest.startsWith(";")) malformed();
  }
  return params;
}
function readBoundary(headers: Headers): string {
  const type = headers.get("content-type");
  if (!type || type.length > 1024) malformed();
  const p = parameters(type, "multipart/form-data");
  const boundary = p.get("boundary");
  // RFC multipart boundary characters; an unquoted value still has to be
  // an HTTP token. Preserve original Content-Type for the native parser.
  if (!boundary || !/^[0-9A-Za-z'()+_,.\/:=? -]{1,70}$/.test(boundary) || boundary.endsWith(" ")) malformed();
  const encoding = headers.get("content-encoding");
  if (encoding !== null && encoding.trim().toLowerCase() !== "identity") malformed();
  return boundary;
}
function declaredLength(headers: Headers, max: number): number | null {
  const value = headers.get("content-length");
  if (value === null) return null;
  if (!/^[0-9]+$/.test(value)) malformed();
  const digits = value.replace(/^0+(?=\d)/, "");
  const maximum = String(max);
  if (digits.length > maximum.length || (digits.length === maximum.length && digits > maximum)) tooLarge();
  return Number(digits);
}

/** Read a bounded *actual* stream. Never call request.formData, clone or tee.
 * One growing contiguous copy avoids tiny-chunk object amplification.
 * A single upstream chunk may already be allocated outside application control.
 */
async function readBody(request: Request, declared: number | null, limits: UploadLimits): Promise<Uint8Array> {
  if (!request.body || request.signal.aborted) malformed();
  const reader = request.body.getReader();
  let bytes: Uint8Array<ArrayBuffer> = new Uint8Array(Math.min(16 * 1024, limits.bodyBytes));
  let used = 0, completed = false, interrupted = false, reads = 0, emptyReads = 0;
  const deadline = performance.now() + limits.readMilliseconds;
  const interrupt = () => {
    interrupted = true;
    // reader.cancel settles pending read even if the underlying cancel hook
    // takes longer; do not await that hook.
    try { void reader.cancel().catch(() => {}); } catch { /* best effort */ }
  };
  request.signal.addEventListener("abort", interrupt, { once: true });
  const timer = setTimeout(interrupt, limits.readMilliseconds);
  try {
    if (request.signal.aborted) interrupt();
    while (true) {
      if (++reads > limits.maxReadCalls) tooLarge();
      if (performance.now() >= deadline) malformed();
      const item = await reader.read();
      if (interrupted || request.signal.aborted || performance.now() >= deadline) malformed();
      if (item.done) { completed = true; break; }
      const chunk = item.value;
      if (!(chunk instanceof Uint8Array)) malformed();
      if (chunk.byteLength === 0) { if (++emptyReads > limits.maxEmptyReads) malformed(); } else emptyReads = 0;
      if (chunk.byteLength > limits.bodyBytes - used) tooLarge();
      if (declared !== null && chunk.byteLength > declared - used) malformed();
      if (used + chunk.byteLength > bytes.byteLength) {
        const next = new Uint8Array(Math.min(limits.bodyBytes, Math.max(used + chunk.byteLength, bytes.byteLength * 2)));
        next.set(bytes.subarray(0, used)); bytes = next;
      }
      bytes.set(chunk, used); used += chunk.byteLength;
    }
    if (!used || (declared !== null && used !== declared)) malformed();
    return bytes.subarray(0, used);
  } catch (error) {
    if (error instanceof UploadAdmissionError) throw error;
    return malformed();
  } finally {
    clearTimeout(timer);
    request.signal.removeEventListener("abort", interrupt);
    if (!completed) interrupt();
    try { reader.releaseLock(); } catch { /* best effort after read settles */ }
  }
}

const CRLF = Buffer.from("\r\n");
const HEADER_END = Buffer.from("\r\n\r\n");
const END = Buffer.from("--");
function equalAt(buffer: Buffer, token: Buffer, start: number) {
  return start + token.length <= buffer.length && buffer.subarray(start, start + token.length).equals(token);
}

/** Validate browser-style multipart framing, count and actual part bytes
 * before the native parser can allocate FormData/File objects. No preamble,
 * MIME folded headers, transfer encoding, duplicate/unknown disposition
 * parameters or nonempty epilogue. The native parser still performs the
 * authoritative decode and the resulting fields are validated again.
 */
type MultipartWitness = { pasted: string | null; fileSizes: number[]; tlsEligible: boolean[]; requestedTls: boolean };
function preflight(bytes: Uint8Array, boundary: string, limits: UploadLimits): MultipartWitness {
  const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const first = Buffer.from("--" + boundary);
  const marker = Buffer.from("\r\n--" + boundary);
  if (!equalAt(buffer, first, 0)) malformed();
  let at = first.length, fileCount = 0, aggregate = 0, framing = first.length;
  let tlsAggregate = 0, tlsOverflow = false, logicalLines = 0;
  let sawText = false, sawTls = false;
  let pasted: string | null = null;
  const fileSizes: number[] = [];
  const tlsEligible: boolean[] = [];
  // Preserve a pasted BOM as data; native multipart formData preserves it.
  // A BOM in a header is not a valid header name and is rejected.
  const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  while (true) {
    if (equalAt(buffer, END, at)) {
      at += END.length; framing += END.length;
      if (equalAt(buffer, CRLF, at)) { at += CRLF.length; framing += CRLF.length; }
      if (at !== buffer.length) malformed();
      if (framing > limits.framingBytes || (sawTls && tlsOverflow)) tooLarge();
      return { pasted, fileSizes, tlsEligible, requestedTls: sawTls };
    }
    if (!equalAt(buffer, CRLF, at)) malformed();
    const headerStart = at + CRLF.length;
    const headerEnd = buffer.indexOf(HEADER_END, headerStart);
    if (headerEnd < 0) malformed();
    if (headerEnd - headerStart > limits.headerBytes) tooLarge();
    const headerText = utf8.decode(buffer.subarray(headerStart, headerEnd));
    const headers = new Map<string, string>();
    for (const line of headerText.split("\r\n")) {
      const m = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*)$/.exec(line);
      if (!m || /[\u0000-\u0008\u000a-\u001f\u007f]/.test(m[2])) malformed();
      const name = m[1].toLowerCase();
      if (headers.has(name) || (name !== "content-disposition" && name !== "content-type")) malformed();
      headers.set(name, m[2].trim());
    }
    const disposition = headers.get("content-disposition");
    if (!disposition) malformed();
    // Browser FormData and the native parser keep backslashes literal in
    // disposition filenames. Do not MIME-unescape one into a different
    // filename/extension; Content-Type boundary still uses quoted pairs.
    const params = parameters(disposition, "form-data", false);
    if ([...params.keys()].some(k => k !== "name" && k !== "filename")) malformed();
    const name = params.get("name"), filename = params.get("filename");
    if (name !== "files" && name !== "text" && name !== "sourceTls") malformed();
    if ((name === "files") !== (filename !== undefined)) malformed();
    if (filename !== undefined && Buffer.byteLength(filename, "utf8") > limits.filenameBytes) tooLarge();
    const partStart = headerEnd + HEADER_END.length;
    let partEnd = buffer.indexOf(marker, partStart);
    // Boundary-like data is not a separator unless the full delimiter suffix
    // is valid. A delimiter at start of a part body without CRLF is data.
    while (partEnd >= 0 && !equalAt(buffer, CRLF, partEnd + marker.length) &&
      !equalAt(buffer, END, partEnd + marker.length)) partEnd = buffer.indexOf(marker, partEnd + marker.length);
    if (partEnd < 0) malformed();
    const size = partEnd - partStart;
    // The regex scanner splits on LF (CRLF is one terminator, bare CR is
    // content). Bound input line work before FormData/File allocation even
    // if there would be zero findings. Invalid UTF-8 files count conservatively.
    if (name === "files" || name === "text") {
      if (++logicalLines > limits.logicalLineCount) tooLarge();
      let lf = buffer.indexOf(10, partStart);
      while (lf >= 0 && lf < partEnd) {
        if (++logicalLines > limits.logicalLineCount) tooLarge();
        lf = buffer.indexOf(10, lf + 1);
      }
    }
    if (name === "files") {
      if (++fileCount > limits.fileCount || size > limits.fileBytes || size > limits.aggregateFileBytes - aggregate) tooLarge();
      aggregate += size; fileSizes.push(size);
      const eligible = filename !== undefined && isTlsUpload(filename);
      tlsEligible.push(eligible);
      if (eligible) {
        if (size > limits.tlsFileBytes || size > limits.tlsAggregateFileBytes - tlsAggregate) tlsOverflow = true;
        tlsAggregate += size;
      }
    } else if (name === "text") {
      if (sawText) malformed(); sawText = true;
      if (size > limits.textBytes) tooLarge();
      // Parser replacement of ill-formed UTF-8 would break exact text-byte
      // accounting. File binary bytes remain untouched for existing coverage.
      pasted = utf8.decode(buffer.subarray(partStart, partEnd));
      if (!pasted.trim()) malformed();
    } else {
      if (sawTls) malformed(); sawTls = true;
      if (size !== 1 || buffer[partStart] !== 49) malformed();
    }
    framing += partStart - at + marker.length;
    if (framing > limits.framingBytes) tooLarge();
    at = partEnd + marker.length;
  }
}

function validateForm(form: FormData, limits: UploadLimits, witness: MultipartWitness): AdmittedUpload {
  let pasted: string | null = null, requestedTls = false, aggregate = 0, tlsAggregate = 0;
  const uploads: File[] = [];
  for (const [key, value] of form) {
    if (key === "text") {
      if (pasted !== null || typeof value !== "string" || !value.trim()) malformed();
      if (Buffer.byteLength(value, "utf8") > limits.textBytes) tooLarge();
      pasted = value;
    } else if (key === "sourceTls") {
      if (requestedTls || value !== "1") malformed();
      requestedTls = true;
    } else if (key === "files") {
      if (typeof value === "string" || !(value instanceof File)) malformed();
      if (uploads.length >= limits.fileCount || value.size > limits.fileBytes ||
          value.size > limits.aggregateFileBytes - aggregate || Buffer.byteLength(value.name, "utf8") > limits.filenameBytes) tooLarge();
      aggregate += value.size; uploads.push(value);
    } else malformed();
  }
  if (pasted !== witness.pasted || requestedTls !== witness.requestedTls ||
      uploads.length !== witness.fileSizes.length || uploads.some((f,i)=>f.size !== witness.fileSizes[i] ||
        (requestedTls && isTlsUpload(f.name) !== witness.tlsEligible[i]))) malformed();
  if (pasted === null && !uploads.length) malformed();
  if (requestedTls) for (const file of uploads) {
    if (!isTlsUpload(file.name)) continue;
    if (file.size > limits.tlsFileBytes || file.size > limits.tlsAggregateFileBytes - tlsAggregate) tooLarge();
    tlsAggregate += file.size;
  }
  return { pasted, uploads, requestedTls };
}
function errorResponse(code: UploadErrorCode) {
  const { status, error } = ERROR_INFO[code];
  return Response.json({ error, code }, { status, headers: { "Cache-Control": "no-store" } });
}
type Options = {
  limits?: Partial<UploadLimits>;
  parseForm?: (request: Request) => Promise<FormData>;
  respond?: (body: unknown, status: number) => Response;
};
type Scanner = (input: AdmittedUpload, signal: AbortSignal) => unknown | Promise<unknown>;

/** Per-instance admission. No waiting queue, no early release while admitted
 * parser/scanner work remains in flight. The read deadline stops async reads,
 * not synchronous CPU. Server framework/proxy buffering is outside this limit.
 */
export function createUploadHandler(scan: Scanner, options: Options = {}) {
  const limits: UploadLimits = { ...UPLOAD_LIMITS, ...options.limits };
  for (const n of Object.values(limits)) if (!Number.isSafeInteger(n) || n <= 0) throw new TypeError("Invalid upload limits");
  const parse = options.parseForm ?? ((r: Request) => r.formData());
  const respond = options.respond ?? ((body: unknown, status: number) => {
    const json = JSON.stringify(body);
    if (Buffer.byteLength(json, "utf8") > limits.responseBytes) tooLarge();
    return new Response(json, { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
  });
  let active = 0;
  return async (request: Request): Promise<Response> => {
    if (active >= limits.concurrency) { cancelBody(request.body); return errorResponse("scan-busy"); }
    active++;
    try {
      let input: AdmittedUpload;
      try {
        const boundary = readBoundary(request.headers);
        const declared = declaredLength(request.headers, limits.bodyBytes);
        const bytes = await readBody(request, declared, limits);
        const witness = preflight(bytes, boundary, limits);
        if (request.signal.aborted) malformed();
        const boundedBody = new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(bytes); controller.close(); } });
        const init = { method: "POST", headers: { "Content-Type": request.headers.get("content-type")! },
          body: boundedBody, duplex: "half" };
        const boundedRequest = new Request("https://scanner.invalid/api", init);
        input = validateForm(await parse(boundedRequest), limits, witness);
      } catch (error) {
        cancelBody(request.body);
        return errorResponse(error instanceof UploadAdmissionError ? error.code : "malformed-input");
      }
      if (request.signal.aborted) return errorResponse("malformed-input");
      const result = await scan(input, request.signal);
      if (request.signal.aborted) return errorResponse("malformed-input");
      return respond(result, 200);
    } catch (error) {
      return errorResponse(error instanceof UploadAdmissionError ? error.code : "scan-unavailable");
    } finally { active--; }
  };
}
