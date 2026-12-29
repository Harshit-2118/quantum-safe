"""Independent source-inventory cardinality recount from approved raw data.
No imports of parity_runner, parity_matching, or candidate production modules.
Runs on previously captured private outputs, never executes target sources.
"""
import argparse,json,hashlib,collections
from pathlib import Path

def unique(pairs):
 out={}
 for k,v in pairs:
  if k in out:raise ValueError("duplicate JSON field")
  out[k]=v
 return out
def read_bounded(p,limit=24*1024*1024):
 p=Path(p).absolute()
 assert not p.is_symlink() and p.resolve(strict=True)==p and p.is_file() and p.stat().st_size<=limit,"nonregular-or-unbounded-input"
 return p.read_bytes()
def reject(value):raise ValueError("nonfinite-json")
def load(p):return json.loads(read_bounded(p),object_pairs_hook=unique,parse_constant=reject)
def sha(b):return hashlib.sha256(b).hexdigest()
def span(x):return x["start"],x["end"]
def anchor(x):return x["anchorStart"],x["anchorEnd"]

def maxmatch(graph):
 # Breadth-first alternating paths, deliberately not the original DFS order.
 owner={};matched={}
 for start in sorted(graph,reverse=True):
  queue=collections.deque([start]);prev={start:None};right_prev={};found=None
  while queue and found is None:
   l=queue.popleft()
   for p in sorted(graph[l],reverse=True):
    if p in right_prev:continue
    right_prev[p]=l
    if p not in owner:found=p;break
    nxt=owner[p]
    if nxt not in prev:prev[nxt]=p;queue.append(nxt)
  if found is None:continue
  p=found
  while True:
   l=right_prev[p];old=matched.get(l)
   matched[l]=p;owner[p]=l
   if old is None:break
   p=old
 return matched

def calculate(args,path,mode):
 assert sha(read_bounded(args.handoff/"expansion.json"))=="871b15f6812ae4699bcef19489536fa9c26d73828bbaf2715508bea8a951674f","manifest-pin"
 assert sha(read_bounded(args.handoff/"history/detail-v3-labels.jsonl"))=="b11493dea9f1670d093e762498b038de33bd8d51f82e795df6b71c27d5fbcc8b","label-pin"
 assert sha(read_bounded(args.crosswalk))=="0e2394bef90651f413e6d591e378236980ffb1e4bf349dfeacfa16160bd62e07","crosswalk-pin"
 data=load(args.handoff/"expansion.json")
 lookup={r["id"]:r for r in data}
 rawlabels=[json.loads(l,object_pairs_hook=unique,parse_constant=reject) for l in read_bounded(args.handoff/"history/detail-v3-labels.jsonl").splitlines()]
 labels={s["id"]:s for s in rawlabels if s["inclusion"]=="eligible"}
 assert len(labels)==315
 policy=load(args.crosswalk)["sourceInventory"];ops=set(policy["operations"]);fam=set(policy["families"]);oal=policy["operationAliases"];fal=policy["familyAliases"]
 allowedop={oal.get(x,x) for x in ops};allowedfam={fal.get(x,x) for x in fam}
 facts={};states={};status_byfile={}
 for f in sorted((path/"private").glob(f"ordinary--source-inventory--{mode}--*.json")):
  obj=load(f);assert obj["scope"]=="local-source-only" and obj["mode"]==mode
  for record in obj["files"]:
   # Public source-only route explicitly supplies a source digest and path;
   # never apply this logic to anonymized default/project output.
   candidates=[r for r in data if record["sha256"]==r["sha256"] and record["path"]==(Path(r["path"]).name if mode=="isolated" else "/".join(Path(r["path"]).parts[2:]))]
   assert len(candidates)==1;source=candidates[0];fid=source["id"];assert fid not in facts
   facts[fid]=[]
   status_byfile[fid]=record["status"]
   source_bytes=read_bounded(args.handoff/source["path"],1024*1024);assert sha(source_bytes)==source["sha256"]
   n=len(source_bytes.decode("utf-8"))
   for z in record["facts"]:
    assert 0<=z["start"]<=z["anchorStart"]<z["anchorEnd"]<=z["end"]<=n
    operation=oal.get(z["operation"],z["operation"]) if z["operation"] in ops else None
    family=fal.get(z["family"],z["family"]) if z["family"] in fam else None
    if operation=="comparison" and family=="constant-time-compare":operation="constant-time-compare"
    if z["evidenceTier"]!="source-only" or z["origin"] not in ("call","configuration") or operation is None or family in (None,"unknown","unavailable","not-applicable","ambiguous","dynamic"):continue
    facts[fid].append((z["id"],span(z),anchor(z),operation,family,z["provider"],z["evidenceTier"],z["origin"]))
 assert set(facts)==set(lookup)
 graph={};row_ids={}
 for id,s in labels.items():
  fid=s["file"];p=s["operation"];q=s["family"]
  if p not in allowedop or q not in allowedfam:states[id]="incomparable";continue
  if status_byfile[fid] not in ("parsed","partial"):states[id]="unavailable";continue
  states[id]="unmatched"
  graph[id]=[fid+":"+r[0] for r in facts[fid] if (span(s)==r[1] or anchor(s)==r[2]) and (p,q)==(r[3],r[4])]
  row_ids.update({fid+":"+r[0]:r for r in facts[fid]})
 chosen=maxmatch(graph)
 for id in chosen:states[id]="exact"
 original=next(r for r in load(path/"analysis.json")["ordinary"]["runs"] if r["command"]=="source-inventory" and r["mode"]==mode)
 expected={r["id"]:r["state"] for r in original["sites"]}
 assert collections.Counter(states.values())==collections.Counter(expected.values())
 differences=sorted(k for k in expected if states[k]!=expected[k])
 provider_raw=collections.Counter("same" if labels[k]["provider"]==row_ids[p][5] else "different" for k,p in chosen.items())
 def provider_contract(x):
  return "OpenSSL" if (x[5],x[3],x[4])==("OpenSSL.SSL","tls-policy","TLS") and x[7] in ("call","configuration") else x[5]
 provider=collections.Counter("same" if labels[k]["provider"]==provider_contract(row_ids[p]) else "different" for k,p in chosen.items())
 tier=collections.Counter("same" if labels[k]["evidenceTier"]==row_ids[p][6] else "different" for k,p in chosen.items())
 return {"tree":load(path/"summary.json")["tree"],"mode":mode,"exactAndPartitions":dict(collections.Counter(states.values())),
         "evaluated":len(graph),"siteStateDisagreement":differences,"exactIds":sorted(chosen),"rawProviderAgreement":dict(provider_raw),"contractProviderAgreement":dict(provider),"tierAgreement":dict(tier),
         "independentMethod":"Raw public source digest+path admission; closed op/family aliases and exact span OR selector; breadth-first augmenting-path matching. No original scorer import; no project opacity reverse map."}

def main():
 if not __debug__:raise RuntimeError('validation requires non-optimized Python')
 p=argparse.ArgumentParser()
 p.add_argument("--handoff",type=Path,required=True);p.add_argument("--crosswalk",type=Path,required=True);p.add_argument("--capture",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
 a=p.parse_args()
 out=[calculate(a,a.capture,m) for m in ("isolated","project")]
 with a.output.open("x",encoding="utf-8") as f:f.write("".join(json.dumps(x,sort_keys=True,separators=(",",":"))+"\n" for x in out))
 for x in out:print(x["mode"],x["exactAndPartitions"],"disagreement",len(x["siteStateDisagreement"]),x["rawProviderAgreement"],x["contractProviderAgreement"],x["tierAgreement"])

if __name__=="__main__":main()
