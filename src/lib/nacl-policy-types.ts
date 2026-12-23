/** Pure closed PyNaCl evidence tokens. */
export const naclSources = ["unknown","literal","random","non-crypto-random","deterministic","generated","public-key"] as const;
export const naclWarnings = ["hardcoded-key","review-key-generator","predictable-nonce-source","possible-nonce-reuse"] as const;
