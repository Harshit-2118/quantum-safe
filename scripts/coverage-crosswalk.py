"""Crosswalk exactly named development-history records; imports no current native evidence."""
import argparse
import csv
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

# Deliberate per-pair review: semantic distinction is the changed rule, not syntax.
PAIRS=[
 ("PWR05","PWR06","same-contract","Same v1 input-count rejection. Farther past the limit is stress-distance only."),
 ("RAP03","PYN05","same-behavior","Explicit regular-package initializer re-export and named consumer linkage; filenames do not matter."),
 ("PWR29","RNA02","distinct","Outside-root batch record path quarantine differs from a relative import edge escaping a valid virtual root."),
 ("RA16","PWR11","distinct","Invalid worker response envelope and invalid worker request envelope are opposite directions."),
 ("PJC11","PJC11-V1","distinct-historical-contract","Legacy affirmative/deferred namespace differs from strict v1 unadmitted namespace; keep historical states."),
 ("PJC27","PJC27-V1","distinct-historical-contract","Legacy over-limit raw result versus v1 input-count rejection are distinct contract history."),
 ("RAD04","PWR24","historical-merge-boundary-variant","Both preserve unrelated direct evidence after byte exhaustion; RAD04 also distinguishes UTF-8 byte size from codepoint length."),
 ("RAD04","PWR41","historical-merge-boundary-variant","Historical merge preserved. PWR41 uses direct-only transport, not project graph fallback; do not add detector credit."),
 ("RNA19","PYN02","disputed","Namespace-only comparison crosses legacy and strict v1 history; no independently verified new behavior."),
 ("RNA20","PYN07","disputed","Concrete parent versus namespace-child exclusion has possible overlap; do not split merely on fixture layout."),
 ("TLS-NR27","TLS-NG15","distinct","Mutation via imported consumer alias writes an override; delete removes owner/member authority under a different AST/control path."),
 ("TLS-NR16","TLS-NG11","distinct","Real-looking global lexical receiver has no authority, whereas isolated block-local class must not poison real outer exports."),
 ("RGM01-PYTHON","RAP02","same-behavior","Opposite policies through one regular-package wrapper with distinct invocation points; independent Node neighbors add no Python attribution axis."),
 ("RGM09-PYTHON","RAP02","distinct","Separate caller roots at the same coordinate differentiate caller identity rather than same-file invocation location."),
 ("RGM10-PYTHON","RAP06","distinct","Two opposite same-line sites after an astral character test independent UTF-16 columns, not one normalized coordinate."),
 ("RGM07-PYTHON","RAD05","distinct","Isolated bad syntax retaining direct evidence is weaker and differs from preserving a cross-file caller graph."),
 ("RGM11-NODE","RGN04-NODE","same-behavior","Direct nonliteral explicit Node TLS setting remains unknown; wrapper-side names do not create a second unit."),
 ("EVD-N06","test-kdf-spreads:unknown-earlier-spread","same-property-conflicting-truth","Named N after opaque earlier spread is observable as source syntax; effective KDF configuration cannot be inferred. Original labels disagree and are retained."),
]

DUP_GATE={"RGM01-PYTHON":"RAP02","RGM11-NODE":"RGN04-NODE"}

def records(path,key,count):
 with path.open(encoding="utf-8-sig",newline="") as f:rows=list(csv.DictReader(f))
 by={x[key]:x for x in rows}
 if len(rows)!=count or len(by)!=count or "" in by:raise ValueError("missing or repeated accounting ID")
 return by

def by_results(path):
 r=json.loads(path.read_text(encoding="utf-8-sig"))
 rows=r["cases"];by={x["id"]:x for x in rows}
 if len(rows)!=len(by):raise ValueError("duplicate result IDs")
 return r,by

def canonical(i):return "QS-DEV1:"+i

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("input",type=Path);p.add_argument("output",type=Path)
 p.add_argument("--current",type=Path,help="optional final machine registry output; never inferred from historical records")
 p.add_argument("--delta",type=Path,help="required alongside --current; compare actual delta bytes")
 p.add_argument("--summary",type=Path)
 a=p.parse_args();d=a.input;dpath=d
 old=records(d/"prior-cases.csv","ID",257)
 rec=records(d/"prior-gate-reconciliation.csv","historical_id",257)
 gate=records(d/"prior-gate-cases.csv","ID",156)
 start=records(d/"windows-scenarios.csv","id",89)
 windows,win=by_results(d/"windows-results.json")
 digest=hashlib.sha256((d/"evidence-base.patch").read_bytes()).hexdigest()
 if windows["revision"]!=digest or start.keys()!=win.keys() or old.keys()!=rec.keys():
  raise ValueError("baseline evidence hash or IDs differ")
 proj=json.loads((d/"mixed-projection.json").read_text(encoding="utf-8-sig"))["results"]
 mix={x["id"]:x for x in proj}
 if len(proj)!=8 or len(mix)!=8 or any(mix[k]["status"]!="pass" or mix[k]["tlsAndReportTransport"]!="not-tested" for k in mix):
  raise ValueError("unexpected historical mixed projection extent")
 if bool(a.current)!=bool(a.delta):raise ValueError("--current requires an actual --delta artifact")
 current={}
 superseded={}
 if a.current:
  current_doc,current=by_results(a.current)
  rev=hashlib.sha256(a.delta.read_bytes()).hexdigest()
  bound=current_doc.get("execution",{}).get("artifacts",{}) or {}
  superseded={r["id"]:r["replacement"] for r in current_doc.get("superseded",[])}
  if any(k not in win or v not in current for k,v in superseded.items()):raise ValueError("unresolved supersession reference")
  if current_doc.get("revision")!=rev and bound.get("deltaSha256")!=rev:
   raise ValueError("current measured result is not bound to the supplied delta")
 old_windows=json.loads((dpath/"windows-eval.json").read_text(encoding="utf-8-sig"))["cases"]
 older={(x["id"],x["language"]):x["status"] for x in old_windows}
 if len(old_windows)!=len(older):raise ValueError("duplicate older Windows case result")
 pairs=defaultdict(list)
 for x,y,relation,why in PAIRS:
  if x not in old.keys()|gate.keys()|start.keys() or (y not in old.keys()|gate.keys()|start.keys() and not y.startswith("test-kdf-spreads:")):
   raise ValueError("unknown reviewed pair members")
  pairs[x].append((y,relation,why));pairs[y].append((x,relation,why))
 out=[]
 def add(cohort,i,rep,classification,r,hist,why,projection="",currentId=""):
  now=current.get(currentId)
  out.append(dict(cohort=cohort,id=i,canonicalId=rep,classification=classification,
        language=r["language"],provider=r.get("provider",""),operation=r.get("operation",""),
        scope=r.get("scope",""),sourceProperty=r.get("sourceProperty",""),callerPolicy=r.get("callerPolicy",""),
        expected=r.get("expected",""),historicalStatus=hist,historicalBaseline=r.get("baseline",""),
        historicalCandidate=r.get("candidate",""),historicalProjectionStatus=projection,
        olderWindowsExactStatus=older.get((i.removesuffix("-"+r["language"].upper()),r["language"]),""),
        currentId=currentId,currentStatus=now["status"] if now else "not-measured-current",
        sourceReference=r.get("test reference",r.get("harness","")),reason=why,pairs=pairs.get(i,[])))
 for i,r in sorted(start.items()):
  prior=win[i]
  if r["status"]!=prior["status"] or r["representative"]!=prior["representative"] or r["language"]!=prior["language"]:
   raise ValueError("Windows CSV differs from Windows results")
  historical=r["status"]
  note=("Original effective-value conflict survives as historical failure; named syntax is not effective policy." if i=="EVD-N06" else
        "Analyzer-only Windows projection is not a complete mixed workflow." if i in mix else
        "Unresolved semantic overlap; no starting lower-bound credit." if historical=="disputed" else
        "Verified installed starting revision only; does not imply candidate coverage.")
  add("baseline-registry",i,canonical(r["representative"]),"disputed" if historical=="disputed" else "registry-scenario",
      r,historical,note,"pass:analyzer-only" if i in mix else "",superseded.get(i,i))
 duplicate_groups=defaultdict(list)
 status_columns={"language":"language","expected":"expected","baseline":"historical_baseline","candidate":"historical_candidate",
                 "status":"historical_status","test reference":"test_reference"}
 for i,r in sorted(old.items()):
  m=rec[i]
  if any(r[a]!=m[b] for a,b in status_columns.items()):raise ValueError("historical crosswalk overwrote source evidence")
  kind=m["classification"];rep=m["representative_id"]
  if kind=="duplicate":
   if rep not in rec or rec[rep]["classification"]=="duplicate" or m["scenario_id"]!=rec[rep]["scenario_id"]:
    raise ValueError("invalid inherited duplicate")
   duplicate_groups[rep].append(i)
  hist_id=m["scenario_id"]
  reason=m["reason"]
  if kind=="scenario" and i not in start:
   reason+=" Requires exact case-level native result before credit."
  add("prior-ledger",i,hist_id,kind,r,r["status"],reason,currentId=i if i in start else "")
 if len(duplicate_groups)!=14 or sum(map(len,duplicate_groups.values()))!=16:raise ValueError("historical duplicates changed")
 for i,r in sorted(gate.items()):
  if i in DUP_GATE:
   rep=canonical(DUP_GATE[i]);kind="semantic-overlap";why="Same decisive property and attribution behavior; do not add counts."
  elif i in start or i in old:
   rep=canonical(i) if i in start else rec[i]["scenario_id"];kind="same-archived-id";why="Repeated historical membership, not another behavior."
  elif i.startswith(("RGM","RGN","TLS-NG")):
   rep=canonical(i);kind="authored-uncredited";why="No current exact measured membership; compare before any credit."
  else:
   rep="";kind="non-scenario";why="Worker/contract transport, consumer check, or installed availability gate; keep outside detection denominator."
  add("release-gate",i,rep,kind,r,r["status"],why,currentId=i if i in start else "")
 for row in out:row["pairs"]=json.dumps(row["pairs"],ensure_ascii=False,separators=(",",":"))
 with a.output.open("w",encoding="utf-8",newline="") as f:
  w=csv.DictWriter(f,fieldnames=list(out[0]),lineterminator="\n");w.writeheader();w.writerows(out)
 summary=dict(rowCount=len(out),cohorts=dict(Counter(x["cohort"] for x in out)),pairsReviewed=len(PAIRS),
              duplicateGroups=len(duplicate_groups),duplicateMemberRows=sum(map(len,duplicate_groups.values())),
              historicalBaselineSha256=digest,historicalWindowsLowerBound=windows["verifiedDistinctNativeLowerBound"],
              startingHistoricalStatus=dict(Counter(x["status"] for x in start.values())),
              historicalProjectionOnlyPasses=len(mix),olderWindowsExactResults=len(older),historicalImportedAsCurrent=0)
 if a.summary:a.summary.write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 print(json.dumps(summary,sort_keys=True))

if __name__=="__main__":main()
