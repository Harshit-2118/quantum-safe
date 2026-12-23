/**
 * One deliberately separate, local terminal disclosure. Never use this module
 * to build a report, a persistent lookup table, or an export. The caller must
 * pass sites from this scan only; stored public metadata is not source proof.
 */
export type PrivateSiteLookupGuard = {
  stdinIsTTY: boolean;
  stdoutIsTTY: boolean;
  stderrIsTTY: boolean;
  conflictingOptions: boolean;
  ci?: boolean;
};

export type PrivateSite = {
  id: string;
  file: string;
  line: number;
  column?: number;
  evidenceScope?: "source-bound" | "metadata-only";
};

export function assertPrivateSiteLookupAllowed(selector: unknown, guard: PrivateSiteLookupGuard): asserts selector is string {
  if (typeof selector !== "string" || selector.length !== 68 || !/^qs1-[a-f0-9]{64}$/.test(selector)) {
    throw new Error("Private lookup requires one exact finding ID from a report, not a file ordinal.");
  }
  assertTerminalGuard(guard);
}

function assertTerminalGuard(guard:PrivateSiteLookupGuard):void {
  if (guard.stdinIsTTY !== true || guard.stdoutIsTTY !== true || guard.stderrIsTTY !== true ||
      guard.conflictingOptions !== false || (guard.ci !== undefined && guard.ci !== false)) {
    throw new Error("Private lookup must be a standalone local command in an interactive terminal. Redirects and CI are not allowed.");
  }
}

function safeRelativePath(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 4096 &&
    !/^[A-Za-z]:/.test(value) && !/[\\\x00]/.test(value) &&
    value.split("/").every(part => part !== "" && part !== "." && part !== "..");
}

/** Quote names so terminal controls, line breaks and directional marks cannot affect the display. */
function quotePath(value: string): string {
  return JSON.stringify(value).replace(/[^\x20-\x7e]/g, character =>
    "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0"));
}

function positiveCoordinate(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

type Request = PrivateSiteLookupGuard & {
  scanComplete: boolean;
  sites: readonly PrivateSite[];
  write: (line: string) => void;
};

/** Recheck terminal conditions immediately before the single write. */
export function writePrivateSiteLookup(selector: unknown, request: Request): void {
  assertPrivateSiteLookupAllowed(selector, request);
  if (request.scanComplete !== true || !Array.isArray(request.sites)) {
    throw new Error("Private lookup needs a complete fresh scan of the same project and analysis options.");
  }
  let line: string;
  try {
    let match: PrivateSite | undefined;
    for (const site of request.sites) {
      if (site?.id !== selector) continue;
      if (match) throw new Error();
      match = site;
    }
    if (!match) throw new Error();
    const { file, line: row, column, evidenceScope } = match;
    if (evidenceScope !== "metadata-only" || !safeRelativePath(file) ||
        !positiveCoordinate(row) || (column !== undefined && !positiveCoordinate(column))) throw new Error();
    line = "Current protected site (relative to scan root): " + quotePath(file) +
      ", line " + row + (column === undefined ? "" : ", column " + column) + "\n";
  } catch {
    throw new Error("The finding ID did not identify one current protected site.");
  }
  try {
    request.write(line);
  } catch {
    throw new Error("Private terminal output was unavailable.");
  }
}

// Numeric selectors identify a *current* scan row, never an archived project
// identity or an approval. No mapping is serialized to a file or a report.
export function assertTlsPairLookupAllowed(selector:unknown, guard:PrivateSiteLookupGuard): asserts selector is string {
  assertTerminalGuard(guard);
  if (typeof selector!=="string" || selector.length>101 || selector!==selector.trim() ||
      !/^[1-9][0-9]*:[1-9][0-9]*:[1-9][0-9]*@[1-9][0-9]*:[1-9][0-9]*:[1-9][0-9]*$/.test(selector) ||
      !selector.split(/[:@]/).map(Number).every(positiveCoordinate)) {
    throw new Error("TLS pair lookup requires provider-input:line:column@caller-input:line:column.");
  }
}

type TlsPair = {input:number;line:number;column:number;invocation?:{input?:number;line:number;column:number}};
type PairRequest = PrivateSiteLookupGuard & {
  scanComplete:boolean; rows:readonly TlsPair[]; files:ReadonlyMap<number,string>; write:(line:string)=>void;
};
export function writeTlsPairLookup(selector:unknown, request:PairRequest):void {
  assertTlsPairLookupAllowed(selector,request);
  if (request.scanComplete!==true) throw new Error("TLS pair lookup requires a complete current project scan.");
  let match:TlsPair|undefined;
  const [a,b,c,d,e,f]=selector.split(/[:@]/).map(Number);
  if (a===d || !Array.isArray(request.rows)) throw new Error("TLS pair lookup needs two distinct current inputs.");
  for (const row of request.rows) {
    const invocation=row?.invocation;
    if (row?.input!==a || row.line!==b || row.column!==c ||
        invocation?.input!==d || invocation.line!==e || invocation.column!==f) continue;
    if (match) throw new Error("TLS pair lookup did not identify exactly one current observation.");
    match=row;
  }
  const provider=request.files.get(a), caller=request.files.get(d);
  if (!match || !safeRelativePath(provider) || !safeRelativePath(caller) || provider===caller)
    throw new Error("TLS pair lookup did not identify exactly one current observation.");
  try {
    request.write("Current provider: "+quotePath(provider)+":"+b+":"+c+"\nCurrent caller: "+quotePath(caller)+":"+e+":"+f+"\n");
  } catch {
    throw new Error("Private terminal output was unavailable.");
  }
}
