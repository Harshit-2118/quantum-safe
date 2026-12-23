/** Coverage and advice policy at consumer boundaries, not a severity model. */
import type {Finding} from "./crypto-rules";
import {auditFieldFinding,applyFieldPurpose} from "./field-purpose";
const otherSource=/\.(?:java|go|cs|php|rb|rs|c|h|cc|cpp|hpp|kt|kts|swift|scala|sh|ps1|sql|vue|svelte)$/i;
/** Text discovery is not semantic coverage for these source types. Config and
 * documentation intentionally remain text-only, not failed source parsers. */
export function isUnsupportedSourceSyntax(path:string,status:string):boolean{
  return status==="unsupported-language"&&otherSource.test(path);
}
/** Grouping by algorithm must not borrow a concrete suggestion from the first
 * occurrence. Mixed evidence receives a verification question, independent
 * of input order. No operator plan or approval is manufactured. */
export function groupedPurposeAdvice(items:readonly Finding[]):string{
  if(!items.length)return "No source occurrences available; no migration is prescribed.";
  const advice=items.map(auditFieldFinding);
  const first=advice[0];
  if(advice.every(x=>x.evidence===first.evidence&&x.reason===first.reason&&x.guidance===first.guidance))return first.guidance;
  return "Occurrences have different source evidence or purposes. Review the individual binding, role, consumers and test or application context; no group-wide algorithm replacement is prescribed.";
}
/** Untrusted saved browser metadata cannot supply a migration instruction.
 * Preserve legacy shape and score arithmetic, replace only the advice prose. */
export function projectClosureAdvice(finding:Finding):Finding{return applyFieldPurpose(finding);}
