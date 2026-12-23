import type { TlsSourceReport } from "./source-tls-report";
import type { ScanResult } from "./crypto-rules";

/** Browser report only. The CLI and core ScanResult contracts are unchanged. */
export type WebCoverageReason =
  | "line-length-limit"
  | "regex-error"
  | "unsupported-syntax"
  | "syntax-error"
  | "syntax-size-limit"
  | "syntax-unavailable"
  | "syntax-line-break-mismatch"
  | "syntax-budget"
  | "aes-binding-limit"
  | "upload-read-error"
  | "invalid-utf8"
  | "empty-file";

export type WebScanCoverageEntry = {
  input: "upload" | "paste";
  /** A one-based ordinal within this input kind; does not disclose a filename. */
  index: number;
  mode: "regex-only" | "syntax" | "syntax-fallback" | "unscanned";
  status: "complete" | "partial" | "unscanned";
  /** null means line-level omissions could not be measured. */
  omittedLines: number | null;
  reasons: WebCoverageReason[];
};

export type WebScanCoverage = {
  schemaVersion: "1.0";
  status: "complete" | "partial";
  inputsAttempted: number;
  inputsScanned: number;
  inputsUnscanned: number;
  /** Known line omissions only; see entries for unmeasured inputs. */
  omittedLines: number;
  entries: WebScanCoverageEntry[];
};

export type WebScanResult = Omit<ScanResult, "readiness"> & {
  coverage: WebScanCoverage;
  sourceTls?:TlsSourceReport;
  /** Absent evidence must not produce a score. Legacy web responses lack coverage. */
  readiness: ScanResult["readiness"] | null;
};
