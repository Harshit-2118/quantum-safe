import type { Comparison } from "./comparison-types";

export const policyFamilies = [
  "python-tls","node-tls","python-jwt","python-kdf","node-kdf",
  "python-password","python-aes","node-aes","python-nacl",
] as const;
export const policyCoverages = ["complete","partial","unavailable"] as const;
export const policyStatuses = [
  "observed-distribution-changed","comparable-distribution-unchanged","coverage-changed","insufficient-evidence",
] as const;
export const POLICY_DISTINCT_LIMIT = 16384;
export const POLICY_RESULT_LIMIT = 24576;
export const POLICY_COUNT_LIMIT = 3000;
export type PolicyFamily = typeof policyFamilies[number];
export type PolicyCoverage = typeof policyCoverages[number];
export type PolicyStatus = typeof policyStatuses[number];
export type PolicyFact = {provider:string;operation:string;context:string;setting:string;value:string|number};
export type PolicyProjection = {family:PolicyFamily;coverage:PolicyCoverage;facts:(PolicyFact & {count:number})[]};
export type PolicyRow = PolicyFact & {before:number;after:number;delta:number|null};
export type SiteChange = Omit<PolicyFact,"value"> & {beforeValue:PolicyFact["value"];afterValue:PolicyFact["value"];count:number};
export type PolicySection = {family:PolicyFamily;status:PolicyStatus;beforeCoverage:PolicyCoverage;
  afterCoverage:PolicyCoverage;rows:PolicyRow[];siteChanges:SiteChange[]};
export type PolicyDiff = {schemaVersion:"2.0";format:"quantumsafe-policy-diff";inventory:Comparison;sections:PolicySection[]};
export const factKey = ({provider,operation,context,setting,value}: PolicyFact) =>
  JSON.stringify([provider,operation,context,setting,value]);
export const siteKey = ({provider,operation,context,setting,beforeValue,afterValue}: SiteChange) =>
  JSON.stringify([provider,operation,context,setting,beforeValue,afterValue]);
