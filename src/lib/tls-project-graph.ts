// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT

/**
 * Closed, pathname-only virtual resolver for static TLS. The caller supplies
 * the complete admission list. This module does not import the filesystem,
 * TypeScript, package metadata, environment, or target code.
 */
export const TLS_PROJECT_GRAPH_LIMITS = Object.freeze({
  paths: 128, resolutions: 512, pathLength: 512, pathSegments: 48,
});
export type TlsProjectGraphStatus = "resolved" | "missing" | "ambiguous" | "unsupported" | "external" | "budget";
export type TlsProjectResolution =
  | Readonly<{ status: "resolved"; path: string }>
  | Readonly<{ status: Exclude<TlsProjectGraphStatus, "resolved">; path?: never }>;
export type TlsProjectGraphMetrics = Readonly<{
  suppliedPaths: number; admittedPaths: number; rejectedPaths: number;
  ambiguousPaths: number; resolutions: number; fileLimitReached: boolean; resolutionLimitReached: boolean;
}>;

const extensions = [".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cts", ".cjs"] as const;
const source = /\.(?:[cm]?[tj]s|[tj]sx)$/i;
const declaration = /\.d\.[cm]?ts$/i;
const controls = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const result = {
  missing: Object.freeze({ status: "missing" } as const),
  ambiguous: Object.freeze({ status: "ambiguous" } as const),
  unsupported: Object.freeze({ status: "unsupported" } as const),
  external: Object.freeze({ status: "external" } as const),
  budget: Object.freeze({ status: "budget" } as const),
};

function lexicalPath(path: unknown): string | undefined {
  if (typeof path !== "string" || !path.length || path.length > TLS_PROJECT_GRAPH_LIMITS.pathLength ||
      /^[\\/]/.test(path) || path.includes(":") || controls.test(path)) return;
  return path.replace(/\\/g, "/");
}

/** Normalize inside the virtual root. Deny an intermediate escape even if a later segment would re-enter. */
function walk(base: readonly string[], relative: string): string[] | undefined {
  const parts = relative.split("/");
  if (parts.length > TLS_PROJECT_GRAPH_LIMITS.pathSegments) return;
  const result = [...base];
  for (const part of parts) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (!result.length) return;
      result.pop();
    } else {
      if (part.length > 255 || result.length >= TLS_PROJECT_GRAPH_LIMITS.pathSegments) return;
      result.push(part);
    }
  }
  if (result.join("/").length > TLS_PROJECT_GRAPH_LIMITS.pathLength) return;
  return result;
}

/** Canonicalize a file identity only, not a directory or a Node package specifier. Case and Unicode are preserved. */
export function canonicalTlsPath(value: unknown): string | undefined {
  const normalized = lexicalPath(value);
  if (!normalized || /(?:^|\/)(?:\.{1,2})$|\/$/.test(normalized)) return;
  const stack = walk([], normalized);
  return stack?.length ? stack.join("/") : undefined;
}

const sourceFile = (path: string) => source.test(path) && !declaration.test(path);

export class TlsProjectGraph {
  #files = new Set<string>();
  #ambiguous = new Set<string>();
  #cache = new Map<string, TlsProjectResolution>();
  #supplied: number;
  #rejected = 0;
  #resolutionLimit = false;
  #fileLimit: boolean;

  constructor(paths: readonly string[]) {
    this.#supplied = paths.length;
    this.#fileLimit = paths.length > TLS_PROJECT_GRAPH_LIMITS.paths;
    if (this.#fileLimit) return;
    for (const candidate of paths) {
      const path = canonicalTlsPath(candidate);
      if (path === undefined) this.#rejected++;
      else if (this.#ambiguous.has(path)) continue;
      else if (this.#files.has(path)) {
        this.#files.delete(path);
        this.#ambiguous.add(path);
      } else this.#files.add(path);
    }
  }

  metrics(): TlsProjectGraphMetrics {
    return {
      suppliedPaths: this.#supplied, admittedPaths: this.#files.size, rejectedPaths: this.#rejected,
      ambiguousPaths: this.#ambiguous.size, resolutions: this.#cache.size, fileLimitReached: this.#fileLimit,
      resolutionLimitReached: this.#resolutionLimit,
    };
  }

  resolveNode(from: string, specifier: string): TlsProjectResolution {
    const path = canonicalTlsPath(from);
    if (!path || !sourceFile(path) || typeof specifier !== "string" ||
        !specifier.length || specifier.length > TLS_PROJECT_GRAPH_LIMITS.pathLength || controls.test(specifier)) {
      return result.unsupported;
    }
    const relative = /^\.{1,2}(?:[\\/]|$)/.test(specifier);
    if (!relative) {
      if (!/^(?:node:)?(?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/.test(specifier)) {
        return result.unsupported;
      }
      // Recognizing a package-shaped name does not give it provider identity.
      if (this.#fileLimit) return result.budget;
      return this.#ambiguous.has(path) ? result.ambiguous : this.#files.has(path) ? result.external : result.missing;
    }
    const spec = lexicalPath(specifier);
    if (!spec || /[%?#]/.test(spec)) return result.unsupported;
    const stack = walk(path.split("/").slice(0, -1), spec);
    if (!stack) return result.unsupported;
    const base = stack.join("/");
    const directory = /(?:^|\/)(?:\.{1,2})$|\/$/.test(spec);
    const suffix = !directory && /[^/]\.[^./]+$/.test(base);
    if (suffix && !sourceFile(base)) return result.unsupported;
    if (this.#fileLimit) return result.budget;
    if (this.#ambiguous.has(path)) return result.ambiguous;
    if (!this.#files.has(path)) return result.missing;
    const key = path + "\0" + base + (directory ? "/" : "");
    const seen = this.#cache.get(key);
    if (seen) return seen;
    if (this.#cache.size >= TLS_PROJECT_GRAPH_LIMITS.resolutions) {
      this.#resolutionLimit = true;
      return result.budget;
    }
    const has = (name: string) => this.#files.has(name) || this.#ambiguous.has(name);
    let candidates: string[];
    if (suffix && has(base)) candidates = [base];
    else if (suffix) {
      // An explicit emitted JS name may correspond to one admitted TS source.
      // Never infer JSX mapping, package exports, or a directory from it.
      const emitted = /\.(js|mjs|cjs)$/.exec(base);
      const stem = emitted ? base.slice(0, -emitted[0].length) : "";
      const fallbacks = emitted?.[1] === "js" ? [".ts", ".tsx"] :
        emitted?.[1] === "mjs" ? [".mts"] : emitted?.[1] === "cjs" ? [".cts"] : [];
      candidates = fallbacks.map(ext => stem + ext).filter(name => sourceFile(name) && has(name));
    } else {
      const indexing = (base ? base + "/" : "") + "index";
      candidates = [];
      for (const ext of extensions) {
        if (!directory && has(base + ext)) candidates.push(base + ext);
        if (has(indexing + ext)) candidates.push(indexing + ext);
      }
    }
    const resolution: TlsProjectResolution = !candidates.length ? result.missing :
      candidates.length > 1 || this.#ambiguous.has(candidates[0]) ? result.ambiguous :
        Object.freeze({ status: "resolved", path: candidates[0] } as const);
    this.#cache.set(key, resolution);
    return resolution;
  }
}
