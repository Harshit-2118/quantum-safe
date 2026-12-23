/** Bounded lexical JSON preflight. The shared report validator follows this step. */
export const MAX_COMPARISON_BYTES = 8 * 1024 * 1024;
const MAX_DEPTH = 48, MAX_TOKENS = 300_000, MAX_FINDINGS = 3000;
const bad = () => { throw new Error("invalid or oversized report input"); };
export function parseComparisonInput(raw: Uint8Array): unknown {
  if (!raw.length || raw.length > MAX_COMPARISON_BYTES) return bad();
  const src = new TextDecoder("utf-8", {fatal:true,ignoreBOM:true}).decode(raw);
  const string = /"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
  const scalar = /(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/y;
  let at = 0, tokens = 0;
  const space = () => { while (src[at] === " " || src[at] === "\t" || src[at] === "\r" || src[at] === "\n") at++; };
  const str = () => {
    string.lastIndex = at;
    const token = string.exec(src)?.[0];
    if (!token) return bad();
    at += token.length;
    return token;
  };
  function value(depth: number): void {
    if (++tokens > MAX_TOKENS || depth > MAX_DEPTH) return bad();
    space();
    const ch = src[at];
    if (ch === "{") {
      at++; space();
      const keys = new Set<string>();
      if (src[at] !== "}") while (true) {
        if (++tokens > MAX_TOKENS) return bad();
        const key: string = JSON.parse(str());
        if (keys.has(key)) return bad();
        keys.add(key);
        space(); if (src[at++] !== ":") return bad();
        value(depth+1); space();
        if (src[at] !== ",") break;
        at++; space();
      }
      if (src[at++] !== "}") return bad();
    } else if (ch === "[") {
      at++; space();
      if (src[at] !== "]") while (true) {
        value(depth+1); space();
        if (src[at] !== ",") break;
        at++;
      }
      if (src[at++] !== "]") return bad();
    } else if (ch === '"') {
      str();
    } else {
      scalar.lastIndex = at;
      const token = scalar.exec(src)?.[0];
      if (!token || (/[\d-]/.test(token[0]) && !Number.isFinite(Number(token)))) return bad();
      at += token.length;
    }
  }
  value(0);
  space();
  if (at !== src.length) return bad();
  const parsed = JSON.parse(src);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || !Array.isArray(parsed.inventory) ||
      parsed.inventory.length > MAX_FINDINGS ||
      (Array.isArray(parsed.migrationActions) && parsed.migrationActions.length > MAX_FINDINGS * 2)) return bad();
  let members = 0;
  for (const bucket of parsed.inventory) {
    members += Array.isArray(bucket?.locations) ? bucket.locations.length : Array.isArray(bucket?.findings) ? bucket.findings.length : 0;
    if (members > MAX_FINDINGS) return bad();
  }
  return parsed;
}
