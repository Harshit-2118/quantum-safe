// Copyright (c) 2026 QuantumSafe Scanner Contributors; SPDX-License-Identifier: MIT
import {createCipheriv} from "node:crypto";
export function shadow(crypto: {createHash: (name: string) => unknown}) {
  return crypto.createHash("md5");
}
export function configure(key: any, nonce: any) {
  return createCipheriv("aes-256-gcm", key, nonce);
}
