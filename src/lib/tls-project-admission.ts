// Static, request-scoped budget arithmetic. No filesystem or parser access.
export type AdmissionLanguage = "python" | "node";
export const TLS_ADMISSION_LIMITS = Object.freeze({
  entries: 4096, depth: 24, inventoryBytes: 24 * 1024 * 1024, findingsPerFile: 2048, findingsTotal: 16_384,
  python: { files: 128, perFile: 512 * 1024, total: 4 * 1024 * 1024 },
  node: { files: 64, perFile: 180_000, total: 800_000 },
} as const);
export const compareTlsPaths = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
export function tlsAdmissionLanguage(file: string): AdmissionLanguage | undefined {
  if (/\.py$/i.test(file)) return "python";
  if (/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(file)) return "node";
}
// POSIX backslashes are real filename characters, not virtual separators.
export const safePhysicalTlsPath=(file:string)=>!/[\\:\u0000-\u001f\u007f-\u009f\u2028\u2029\ufffd]/u.test(file) &&
  Buffer.byteLength(file,"utf8")<=4096;
export const supportsProjectTlsFile = (file: string) => !/\.d\.[cm]?ts$/i.test(file);
export function fitsTlsAdmission(language: AdmissionLanguage, files: number, units: number, next: number) {
  const limit = TLS_ADMISSION_LIMITS[language];
  return Number.isSafeInteger(next) && next >= 0 && files < limit.files &&
    next <= limit.perFile && units + next <= limit.total;
}
