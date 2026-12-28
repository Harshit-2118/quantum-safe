"""Independent Phase 3 handoff/contract/historical assertions. No target runs."""
from pathlib import Path
import collections
import json
import shutil
import tempfile
import sys
import argparse

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import parity_provenance as p

args = argparse.ArgumentParser()
args.add_argument("--handoff", type=Path, required=True)
args.add_argument("--candidate", type=Path, required=True)
args.add_argument("--runtime-root", type=Path)
args.add_argument("--output", type=Path)
a = args.parse_args()
root = a.handoff.resolve()
candidate = a.candidate.resolve()
output = a.output
m = p.validate_manifest(root)
identity = p.verify_handoff(root)
history = p.historical_recount(root, m)
runtime = p.runtime_manifest((a.runtime_root or candidate).resolve())
matrix = p.contract_matrix(candidate)
by_id = {r["id"]: r for r in m}
contracts = {r["id"]: r for r in matrix}
checks = []


def test(id, expected, observed, ok, mode="native"):
    if not ok:
        raise AssertionError(f"{id}: {expected}")
    checks.append({"id": id, "state": "pass", "first": observed, "expected": expected,
                   "observed": observed, "mode": mode, "batch": "P3-PROVENANCE", "test": id})
    print(id, "PASS", observed.encode("ascii", "backslashreplace").decode())


def rejects(fn, reason=None):
    try:
        fn()
    except (p.ProvenanceError, OSError) as exc:
        return reason is None or str(exc) == reason
    return False


test("01-01", "all 68 explicit checksums and 1150 archive contents verified",
     f"{identity['checksumMembers']} checksum members; {identity['scopedFiles']} source members; exact baseline tree",
     identity["checksumMembers"] == 68 and identity["scopedFiles"] == 1150 and
     identity["baseTree"] == "1592e93d40d571a1d69492e322f00f7d4ec273baf05f181f2865b3cb4e3d030a")
test("01-02", "31 unique explicit IDs and exactly their scoped paths",
     f"{len(m)} IDs, {len({r['path'] for r in m})} paths, {sum(r['bytes'] for r in m)} admitted bytes",
     set(by_id) == p.EXPECTED_IDS and len({r['path'] for r in m}) == 31 and sum(r["bytes"] for r in m) == 335825)
repo_count = collections.Counter(r["repo"] for r in m)
test("01-03", "six repositories map to one commit each and expected file counts",
     ", ".join(f"{k}={v}" for k,v in sorted(repo_count.items())),
     repo_count == {"django/django": 6, "panva/jose": 8, "auth0/node-jsonwebtoken": 5,
                    "mitmproxy/mitmproxy": 3, "nodejs/node": 6, "psf/requests": 3} and all(
                       len({r["commit"] for r in m if r["repo"] == k}) == 1 for k in repo_count))
test("01-04", "31 referenced licenses resolve to six distinct verified license bytes",
     f"{len({r['license'] for r in m})} licenses, {len({r['licenseSha256'] for r in m})} distinct digests",
     len({r["license"] for r in m}) == len({r["licenseSha256"] for r in m}) == 6)
expansion = p.decode(p.pinned(root, "expansion.json"))
split = p.decode(p.pinned(root, "split.json"))
sums = p.checksum_index(root)
bad_split = [dict(r) for r in split]
bad_split[0]["sha256"] = "0"*64
test("01-05", "repair 20/replication 11 scoped files and mismatched split identity fails",
     "20 repair/11 replication; 1 deliberate stale split rejected",
     collections.Counter(r["split"] for r in m) == {"repair":20,"replication":11} and
     rejects(lambda: p._validate_rows(expansion,bad_split,sums,root),"split-provenance-mismatch"))
test("01-06", "all 31 exact SHA256 and git blob hashes, historical source lengths match",
     "31 source SHA-256/SHA-1 git blobs verified; 31 historical lengths checked",
     all(r["sha256"] == sums[r["path"]] and p.SHA1.fullmatch(r["blob"]) for r in m) and
     sum(r["bytes"] == r["codepoints"] for r in m) == 31 and
     history["rows"][-1]["statusFiles"]["partial"] == 31)
end = {k: sum(r["lineEndings"][k] for r in m) for k in m[0]["lineEndings"]}
test("01-07", "exact line ledger; no normalization",
     "exact original file line totals " + json.dumps(end,sort_keys=True,separators=(",",":")),
     end["crlf"] == end["bareCr"] == end["otherBreak"] == end["astral"] == 0 and end["lf"] > 0)
astral = "A😀B\r\nC"
test("01-08", "UTF16 points map to codepoints; invalid surrogate, bare CR, outside-line rejected",
     "A😀B CRLF: 3 valid points; 3 invalid points rejected",
     p.coordinate(astral,1,4)==2 and p.coordinate(astral,2,1)==5 and
     p.coordinate(astral,1,5)==3 and rejects(lambda:p.coordinate(astral,1,3),"split-surrogate")
     and rejects(lambda:p.coordinate("A\rB",1,2),"unsupported-line-ending")
     and rejects(lambda:p.coordinate(astral,1,6),"column-outside-source"),"synthetic")
# No fixture code executed: only inert file reads, admission and rejected path variants.
with tempfile.TemporaryDirectory(prefix="parity-provenance-") as tmp:
    t = Path(tmp)
    (t/"source.py").write_bytes(b'raise RuntimeError("must not run")\n')
    (t/"source.js").write_bytes(b'throw new Error("must not run");\n')
    safe = p.read_regular(t,"source.py").startswith(b"raise") and p.read_regular(t,"source.js").startswith(b"throw")
    # Admit only explicit immutable source IDs, not newly placed extra code.
    altered = [dict(r) for r in expansion]
    altered[0]["path"] = "expansion/django-cache/source.py"
    unsafe = rejects(lambda:p._validate_rows(altered,split,sums,root),"source-provenance-invalid") and all(
        rejects(lambda n=n: p.safe_name(n)) for n in ("../x","a/../x","/abs","a\\b","a/CON","a/.hidden","a/trailing "))
    test("01-09", "read inert text without execution; extra path and traversal/control aliases fail",
         "2 inert throwing source texts read only; 8 unauthorized path cases rejected",
         safe and unsafe,"synthetic")
frameworks = {n: runtime['dependencies'][n]['status'] for n in ('tsx','next','react')}
test("01-10", "identify observed runtime and parser/validator manifest versions; do not claim framework installation",
     f"Node {runtime['node']}; Python {runtime['python']}; TypeScript {runtime['dependencies']['typescript'].get('version')}; Ajv {runtime['dependencies']['ajv'].get('version')}; manifest statuses {frameworks}",
     runtime["node"]!="unavailable" and runtime["dependencies"]["typescript"].get("version")=="5.9.3"
     and runtime["dependencies"]["ajv"].get("version")=="6.15.0"
     and all(runtime["dependencies"][d]["status"] in {"manifest-observed","not-present-in-explicit-runtime"} for d in ("tsx","next","react")))
with tempfile.TemporaryDirectory(prefix="parity-provenance-") as tmp:
    t = Path(tmp)
    # Copy exact expansion inputs only, never a recursive working tree.
    for name in ["expansion.json", "split.json", "SHA256SUMS"]+[n for n in sums if n.startswith("expansion/")]:
        dest=t/name; dest.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(root/name,dest)
    source = t/m[0]["path"]; source.write_bytes(source.read_bytes()+b"\n")
    tamper = rejects(lambda:p.validate_manifest(t),"source-digest-or-blob-mismatch")
    shutil.copyfile(root/m[0]["path"],source)
    # Test independently when symlink privilege is available (Linux here).
    target = t/"same.py"; shutil.copyfile(source,target); source.unlink(); source.symlink_to(target)
    linked = rejects(lambda:p.validate_manifest(t),"linked-member")
    source.unlink(); source.hardlink_to(target)
    hard = rejects(lambda:p.validate_manifest(t),"nonregular-or-aliased-member")
    test("01-11", "digest mutation and symlink/hardlink aliases are refused",
         "3 distinct admission tamper variants rejected",tamper and linked and hard,"synthetic")
f=by_id["R01"]
p.verify_receipt_source(m,"R01",f["sha256"],f["bytes"])
test("01-12","receipt identity pins file ID, SHA256 and byte count",
     "one current receipt accepted; stale digest, stale length, wrong ID rejected",
     all(rejects(lambda ident=ident,h=h,n=n:p.verify_receipt_source(m,ident,h,n),"stale-receipt-source") for ident,h,n in
            [("R01","a"*64,f["bytes"]),("R01",f["sha256"],f["bytes"]+1),("R02",f["sha256"],f["bytes"])]),"synthetic")
# Each contract task checks a distinct source witness and capability distinction.
test("02-01","default text differs from JSON inventory contract","text default vs JSON schema 1.13; two static rows",
     contracts["scan-auto-text"]["siteComparison"]=="text-display-only" and
     "1.13" in contracts["scan-auto-json"]["coordinates"],"static")
test("02-02","explicit trusted Python syntax opt-in changes coverage, not runtime execution",
     "program source traces explicit flag and bounded Python project collector",
     "--python-syntax" in contracts["scan-python-syntax"]["command"] and
     "pythonProject" in contracts["scan-python-syntax"]["fileStatus"],"static")
test("02-03","default JS project path exposes context budget",
     "64-file/4MiB total and 1MiB per-file context caps; fallback documented",
     "64-file/4MiB" in contracts["scan-js-ts-project"]["fileStatus"],"static")
test("02-04","source-inventory isolated explicit-admission and zero-based geometry",
     "native V1 command default isolated; closed role/extent contract",
     contracts["source-isolated"]["admission"]=="explicit files only" and "half-open" in contracts["source-isolated"]["coordinates"],"static")
test("02-05","source project mode does not upgrade parsed source to full project",
     "collector statically marks project parsed source partial; distinct mode",
     "parsed upgraded only to partial" in contracts["source-project"]["fileStatus"],"static")
test("02-06","authority v3 is lexical qualification, not authenticated package or runtime",
     "v3 precision proof fields and fixed not-established authority",
     "authenticatedAuthority not-established" in contracts["source-authority"]["evidenceSemantics"],"static")
test("02-07","configuration v1 categories and geometry are separate opt-in sidecar",
     "JS/TS only; finite operation/selector/configuration spans; no values",
     contracts["source-config-proof"]["languages"]==["javascript","typescript"] and
     "config" in contracts["source-config-proof"]["coordinates"],"static")
rr=[r for r in matrix if "restricted" in r["id"]]
test("02-08","CLI and source v1-v3/config restricted reports are separate, all site-incomparable",
     f"{len(rr)} restricted modes traced; site identity deliberately removed",
     len(rr)==5 and all("structurally incompatible" in r["siteComparison"] for r in rr),"static")
test("02-09","native CBOM export distinct from source-only graph",
     "CycloneDX asset groups vs source graph interop not-native-cbom",
     "CycloneDX 1.6" in contracts["web-cbom"]["coordinates"] and
     "not native-CBOM" in contracts["source-graph"]["evidenceSemantics"],"static")
test("02-10","readiness score is a heuristic aggregate; partial coverage readiness null",
     "weighted score on completed reported web scope; not accuracy",
     "partial coverage readiness null"==contracts["web-score"]["fileStatus"],"static")
test("02-11","web paste and upload semantics differ; framework execution not inferred",
     "paste regex-only vs per-file syntax/fallback; static inspection only",
     "regex-only" in contracts["web-paste"]["fileStatus"] and
     "syntax-fallback" in contracts["web-upload"]["fileStatus"] and
     all(contracts[name]["verification"]=="contract-inspected" for name in ("web-paste","web-upload")),"static")
test("02-12","review input and create-only template preserve operator scope distinction",
     "review import retains stale/unmatched; create-only unreviewed template",
     "unmatched/stale" in contracts["scan-review-import"]["fileStatus"] and
     "new file only" in contracts["scan-review-export"]["fileStatus"],"static")
# Independent historical check separately from the 24 assigned task assertions.
final=[r for r in history["rows"] if (r["phase"],r["mode"],r["endpoint"])==("final","project","strict")][0]
assert tuple(final["counts"][k] for k in ("tp","fp","fn"))==(77,164,238)
assert tuple(history["population"][k] for k in ("eligible","unknown","excluded"))==(315,94,70)
assert final["dimensions"]["language"]["typescript"]["recall"] is None
assert final["statusFiles"]=={"complete":0,"partial":31,"unavailable":0}
assert final["unmatchedReasons"]=={"no-related-operation-or-selector":70,"only-unknown-or-excluded-related":21,"span-or-single-use":1,"taxonomy-mismatch":72}
print("historical-recount PASS 77/164/238; 315/94/70; all partial; six repository macro")
if output:
    output.mkdir(parents=True,exist_ok=True)
    def emit(name, rows):
        path=output/name
        with path.open("w",encoding="utf-8",newline="\n") as stream:
            for row in rows:
                stream.write(json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=False)+"\n")
    emit("detail-provenance-manifest.jsonl", [{"version":1, "kind":"input-identity",**identity},
                                                {"version":1,"kind":"runtime-manifest",**runtime}] +
                                               [{"version":1,"kind":"admission",**r} for r in m])
    emit("detail-provenance-contracts.jsonl",matrix)
    emit("detail-provenance-history.jsonl",[history])
    emit("detail-provenance-tasks.jsonl",checks)
