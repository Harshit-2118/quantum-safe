// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import type { CryptoOperation } from "./crypto-api";

export const saltSources = ["generated","provider-managed","literal","unknown","encoded-hash","rehash-target"] as const;
export type PasswordParameters = {
  saltSource: typeof saltSources[number];
  rounds?: number;
  variant?: "Argon2id" | "Argon2i" | "Argon2d";
  timeCost?: number;
  memoryKiB?: number;
  parallelism?: number;
  outputBytes?: number;
  saltBytes?: number;
};
export type PasswordAnalysis = {
  parameters: PasswordParameters;
  purpose: "salt-generation" | "hashing" | "verification" | "rehash-policy" | "raw-derivation";
  passwordStorage: "unknown";
  warnings: {code:string; message:string}[];
};

// OWASP Password Storage Cheat Sheet, checked 2026-12-18.
// Preserve alternative memory/time tradeoffs. No equivalence claim across lane counts.
const profiles = [[47104,1],[19456,2],[12288,3],[9216,4],[7168,5]] as const;
export function analyzePassword(parameters:PasswordParameters, operation:CryptoOperation, callee:string):PasswordAnalysis {
  const purpose = operation === "password-verification" ? "verification" :
    operation === "rehash-check" ? "rehash-policy" : operation === "salt-generation" ? "salt-generation" :
    callee.endsWith(".hash_secret_raw") ? "raw-derivation" : "hashing";
  const warnings: PasswordAnalysis["warnings"] = [];
  const result: PasswordAnalysis = {purpose, parameters, passwordStorage:"unknown", warnings};
  if (purpose === "verification") return result;
  const {rounds, variant, timeCost, memoryKiB, parallelism, saltBytes, saltSource} = parameters;
  const warn = (code:string, message:string) => warnings.push({code,message});
  if (saltSource === "literal")
    warn("literal-salt","Check whether this literal salt is reused. For password storage generate a fresh salt per hash.");
  if (rounds !== undefined && rounds < 10)
    warn("bcrypt-low-cost","If used for password storage, review this bcrypt cost against the OWASP minimum of 10.");
  if (parallelism !== undefined && parallelism < 1)
    warn("invalid-parallelism","Argon2 needs positive parallelism.");
  if (timeCost !== undefined && timeCost < 1)
    warn("invalid-time-cost","Argon2 needs a positive time cost.");
  if (memoryKiB !== undefined && memoryKiB < 8 * (parallelism ?? 1))
    warn("invalid-memory","Check Argon2 memory against the minimum of 8 KiB per lane.");
  if (saltBytes !== undefined && saltBytes < 8)
    warn("short-salt","Argon2 requires at least 8 bytes of salt.");
  if (purpose === "raw-derivation") return result;
  if (variant && variant !== "Argon2id")
    warn("review-variant","For password storage review the choice of variant against Argon2id.");
  if ((!variant || variant === "Argon2id") && parallelism === 1 && memoryKiB !== undefined &&
      timeCost !== undefined && !profiles.some(([memory,time]) => memoryKiB >= memory && timeCost >= time))
    warn("argon2id-profile-review","If this configuration targets Argon2id password storage, review memory and time against OWASP single-lane profiles.");
  return result;
}
