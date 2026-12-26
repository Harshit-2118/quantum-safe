/** Client-safe defaults. All byte values are UTF-8/wire bytes, not string length. */
export const UPLOAD_LIMITS = Object.freeze({
  bodyBytes: 4 * 1024 * 1024 + 256 * 1024 + 64 * 1024,
  fileBytes: 2 * 1024 * 1024,
  aggregateFileBytes: 4 * 1024 * 1024,
  fileCount: 32,
  textBytes: 256 * 1024,
  framingBytes: 64 * 1024,
  headerBytes: 8 * 1024,
  filenameBytes: 512,
  tlsFileBytes: 256 * 1024,
  tlsAggregateFileBytes: 1024 * 1024,
  concurrency: 2,
  readMilliseconds: 15_000,
  maxReadCalls: 65_536,
  maxEmptyReads: 64,
  // Regex scanner visits every rule on each nonblank logical LF-delimited line.
  logicalLineCount: 50_000,
  findingCount: 4096,
  responseBytes: 16 * 1024 * 1024,
});
export type UploadLimits = { [K in keyof typeof UPLOAD_LIMITS]: number };
export function isTlsUpload(name: string) { return /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(name); }
