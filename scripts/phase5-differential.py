#!/usr/bin/env python3
"""Development-only exact semantic comparison of native scanner output.

The input is structured output captured from a trusted scanner child, not scanned
code. Private receipts embed bounded bytes and must remain in scratch; use the
comparison's digest-only result for review. Hashes are identity checks, not
authenticity claims. Anchors must be supplied independently of receipts.
"""
from __future__ import annotations

import argparse
import base64
import collections
import datetime
import hashlib
import json
import math
import os
import stat
from pathlib import Path
import re
import sys
from functools import lru_cache

MAX_BYTES = 24 * 1024**2
MAX_RECEIPT_BYTES = 40 * 1024**2
MAX_STDERR = 2 * 1024**2
MAX_NODES = 2_000_000
MAX_DEPTH = 100
MAX_CHANGES = 48
HEX = re.compile(r"[0-9a-f]{64}\Z")
VERSION = 1
SCHEMAS = {
    "inventory": "inventory-1.13.schema.json",
    "source-inventory": "recovery-source-v1.schema.json",
    "scale-summary": "scale-coverage-1.0.schema.json",
}
FLOW = {
    "calls", "unresolvedCalls", "interproceduralCalls", "skippedCalls",
    "limitReached", "dynamicImports", "dynamicDispatch", "classDefinitions",
    "methodResolution", "superResolution",
}
REQUIRED_CALL = {"algorithm", "resolvedCallee", "matchedText", "start", "end",
                 "evidence", "conditional", "callChains"}
# Only /generatedAt in inventory-1.13 is wall-clock metadata; its type and
# shape must validate even though the timestamp is kept separately.
VOLATILE = {"inventory": (("generatedAt",),)}


class Invalid(ValueError):
    """Receipt or payload does not satisfy the comparison contract."""


class Unavailable(RuntimeError):
    """A prerequisite or child outcome prevents meaningful equivalence."""


def require(ok, reason):
    if not ok:
        raise Invalid(reason)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise Invalid("noncanonical-json") from exc


def _tree_guard(value):
    todo = [(value, 0)]
    seen = 0
    while todo:
        obj, depth = todo.pop()
        seen += 1
        require(seen <= MAX_NODES and depth <= MAX_DEPTH, "json-structure-budget")
        t = type(obj)
        if t is dict:
            require(len(obj)+seen+len(todo)<=MAX_NODES, "json-structure-budget")
            require(all(type(k) is str for k in obj), "non-string-object-key")
            todo.extend((x, depth+1) for x in obj.values())
        elif t is list:
            require(len(obj)+seen+len(todo)<=MAX_NODES, "json-structure-budget")
            todo.extend((x, depth+1) for x in obj)
        elif t is float:
            require(math.isfinite(obj), "nonfinite-json")
        else:
            require(t in (str, int, bool, type(None)), "non-json-type")
    return value


def strict_json(raw: bytes, maximum=MAX_BYTES):
    require(type(raw) is bytes and len(raw) <= maximum, "raw-byte-budget")
    def pairs(rows):
        out = {}
        for k, v in rows:
            require(k not in out, "duplicate-json-key")
            out[k] = v
        return out
    def bad(_):
        raise Invalid("nonfinite-json")
    try:
        obj = json.loads(raw.decode("utf-8", errors="strict"),
                         object_pairs_hook=pairs, parse_constant=bad)
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, Invalid):
            raise
        raise Invalid("invalid-json") from exc
    _tree_guard(obj)
    # Lone surrogate escapes are not valid UTF-8 scalar strings.
    canonical(obj)
    return obj


def _record(obj, keys, optional=frozenset()):
    require(type(obj) is dict and keys <= obj.keys() <= keys | optional,
            "invalid-object-fields")


def _integer(value, minimum=0):
    require(type(value) is int and value >= minimum, "invalid-integer")


def _str(x):
    require(type(x) is str, "invalid-string")


def _hash(s):
    require(type(s) is str and HEX.fullmatch(s) is not None, "invalid-sha256")


def _point(x):
    _record(x, {"line", "column"})
    _integer(x["line"], 1)
    _integer(x["column"], 1)


def _flow(obj, extra=frozenset()):
    _record(obj, FLOW | extra)
    for k in ("unresolvedCalls", "interproceduralCalls"):
        _integer(obj[k])
    require(type(obj["limitReached"]) is bool, "invalid-worker-boolean")
    require(type(obj["skippedCalls"]) is dict, "invalid-worker-skipped")
    for n in obj["skippedCalls"].values():
        _integer(n)
    for k in ("calls", "dynamicImports", "dynamicDispatch", "classDefinitions",
              "methodResolution", "superResolution"):
        require(type(obj[k]) is list and all(type(x) is dict for x in obj[k]),
                "invalid-worker-list")
    for call in obj["calls"]:
        require(REQUIRED_CALL <= call.keys(), "invalid-worker-call")
        for k in ("algorithm", "resolvedCallee", "matchedText"):
            _str(call[k])
        if "path" in call:
            _str(call["path"])
        _point(call["start"])
        _point(call["end"])
        require((call["end"]["line"],call["end"]["column"]) >=
                (call["start"]["line"],call["start"]["column"]), "reversed-worker-span")
        require(type(call["conditional"]) is bool, "invalid-worker-conditional")
        require(type(call["evidence"]) is list and
                all(type(x) is dict for x in call["evidence"]), "invalid-worker-evidence")
        require(type(call["callChains"]) is list and
                all(type(x) is list and all(type(y) is dict for y in x)
                    for x in call["callChains"]), "invalid-worker-chain")
        if "displaySpan" in call:
            _record(call["displaySpan"], {"start", "end"})
            _point(call["displaySpan"]["start"])
            _point(call["displaySpan"]["end"])


def _context(obj):
    _record(obj, {"status", "parserVersion", "kinds"}, {"flow"})
    require(obj["status"] in ("parsed", "parse-error", "annotation-error"),
            "invalid-context-status")
    _str(obj["parserVersion"])
    require(type(obj["kinds"]) is list and
            all(k in ("comment", "docstring", "import", "import-alias", "call",
                      "call-argument", "string", "code", "reference")
                for k in obj["kinds"]), "invalid-context-kinds")
    require((obj["status"] == "parsed") == ("flow" in obj), "context-flow-status")
    if "flow" in obj:
        _flow(obj["flow"])


@lru_cache(maxsize=16)
def _validator(schema_bytes):
    try:
        from jsonschema import Draft7Validator
    except ImportError as exc:
        raise Unavailable("jsonschema-unavailable") from exc
    doc = strict_json(schema_bytes)
    # All supplied schemas use only local references. Refuse a future remote
    # reference rather than accidentally reaching a service.
    todo = [doc]
    while todo:
        x = todo.pop()
        if type(x) is dict:
            if "$ref" in x:
                require(type(x["$ref"]) is str and x["$ref"].startswith("#"),
                        "nonlocal-schema-reference")
            todo.extend(x.values())
        elif type(x) is list:
            todo.extend(x)
    try:
        Draft7Validator.check_schema(doc)
        return Draft7Validator(doc)
    except Exception as exc:
        raise Invalid("invalid-native-schema") from exc


def schema_identity(lane, schema_root):
    if lane not in SCHEMAS:
        return None
    try:
        raw = (Path(schema_root) / SCHEMAS[lane]).read_bytes()
    except OSError as exc:
        raise Unavailable("native-schema-unavailable") from exc
    return digest(raw)


def _scale_arithmetic(obj):
    terminals=("graphAnalyzed","graphPartial","fileOnly","textOnly","skipped","unavailable")
    for row in (*obj["languages"].values(),obj["totals"]):
        for value in row.values():
            _integer(value)
        require(sum(row[k] for k in terminals)==row["discovered"],"scale-terminal-count")
        require(row["graphAnalyzed"]+row["graphPartial"]<=row["graphAdmitted"]<=row["read"] and
            row["graphAnalyzed"]+row["graphPartial"]+row["fileOnly"]==row["parsed"] and
            row["parsed"]<=row["read"]<=row["admitted"]<=row["discovered"],"scale-participation-count")
        require(row["withheld"]==(row["read"] if obj["privacyWithheld"] else 0),"scale-withheld-count")
    for field,n in obj["totals"].items():
        require(n==sum(row[field] for row in obj["languages"].values()),"scale-language-count")
    res=obj["resources"]; total=obj["totals"]
    for value in res.values():
        _integer(value)
    require(obj["discoveryComplete"] or obj["incomplete"],"scale-discovery-state")
    require(total["read"]<=res["filesRead"] and total["graphAdmitted"]<=res["retainedFiles"]<=total["read"] and
        total["graphAdmitted"]<=res["workFiles"] and res["units"]<=res["workFiles"] and
        res["retainedBytes"]<=res["bytesRead"]<=16*1024**2 and res["entriesRead"]<=4097 and
        res["retainedFiles"]<=1000 and res["workFiles"]<=2*res["retainedFiles"] and
        res["workBytes"]<=2*res["retainedBytes"] and res["workFiles"]<=2000 and
        res["workBytes"]<=32*1024**2 and obj["reportedFindings"]<=4096,"scale-resource-count")


def validate_payload(lane, payload, schema_root=None):
    """Validate version/native report schema or exact worker envelope.

    Worker optional call-specific evidence fields intentionally remain intact,
    not projected, and any additions/removals are compared exactly.
    """
    _tree_guard(payload)
    if lane in SCHEMAS:
        if schema_root is None:
            schema_root = Path(__file__).resolve().parents[1] / "schemas"
        try:
            raw = (Path(schema_root) / SCHEMAS[lane]).read_bytes()
        except OSError as exc:
            raise Unavailable("native-schema-unavailable") from exc
        v = _validator(raw)
        require(v.is_valid(payload), "native-schema-rejected")
        if lane == "scale-summary":
            _scale_arithmetic(payload)
    elif lane in ("worker-single", "worker-flow"):
        _flow(payload)
    elif lane == "worker-project":
        _flow(payload, {"modules", "imports", "issues", "files"})
        _integer(payload["modules"])
        require(type(payload["files"]) is dict, "invalid-project-files")
        require(payload["modules"] <= len(payload["files"]), "invalid-project-module-count")
        for name, obj in payload["files"].items():
            _str(name)
            _flow(obj)
        for k, keys in (("imports", {"path", "module"}),
                        ("issues", {"path", "reason", "module"})):
            require(type(payload[k]) is list, "invalid-project-row-list")
            for row in payload[k]:
                _record(row, keys)
                for item in row.values():
                    _str(item)
    elif lane == "worker-context":
        _context(payload)
    elif lane == "worker-batch":
        _record(payload, {"version", "items"})
        require(type(payload["version"]) is int and payload["version"] == 1,
                "invalid-worker-batch-version")
        require(type(payload["items"]) is list and 0 < len(payload["items"]) <=128,
                "invalid-worker-batch-items")
        for i, row in enumerate(payload["items"], 1):
            _record(row, {"ordinal","sourceSha256","requestSha256","result"})
            require(type(row["ordinal"]) is int and row["ordinal"] == i,
                    "invalid-worker-batch-ordinal")
            _hash(row["sourceSha256"])
            _hash(row["requestSha256"])
            _context(row["result"])
    else:
        raise Invalid("unknown-lane")
    return payload


def normalize(lane, payload, schema_root=None):
    validate_payload(lane, payload, schema_root)
    if lane not in VOLATILE:
        return payload, {}
    semantic = dict(payload)
    volatile = {}
    stamp = semantic.pop("generatedAt")
    # Even if JSON Schema lacks its format checker, the volatile value must be
    # the precise timezone-aware ISO timestamp produced by native CLI.
    require(type(stamp) is str and re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", stamp) is not None,
        "invalid-generated-at")
    try:
        datetime.datetime.fromisoformat(stamp.replace("Z","+00:00"))
    except ValueError as exc:
        raise Invalid("invalid-generated-at") from exc
    volatile["/generatedAt"] = stamp
    return semantic, volatile


def _differences(a, b, limit=MAX_CHANGES):
    rows = []
    pending = [((),a,b)]
    missing = object()
    while pending and len(rows) < limit:
        path, x, y = pending.pop()
        if x is missing or y is missing:
            kind = "added" if x is missing else "dropped"
        elif type(x) is not type(y):
            kind = "type-changed"
        elif type(x) is dict:
            for k in reversed(sorted(x.keys() | y.keys())):
                pending.append(((*path,k),x.get(k,missing),y.get(k,missing)))
            continue
        elif type(x) is list:
            if canonical(x) == canonical(y):
                continue
            fx, fy = collections.Counter(map(canonical,x)), collections.Counter(map(canonical,y))
            # Preserve order and multiplicity separately. Hash only, never
            # transmit raw values/keys from observations.
            rows.append({"pathSha256":digest(canonical(path)),
                         "kind":"order-only" if fx == fy else "list-multiset",
                         "beforeCount":len(x),"afterCount":len(y),
                         "droppedMultiplicity":sum((fx-fy).values()),
                         "addedMultiplicity":sum((fy-fx).values())})
            for i in reversed(range(max(len(x),len(y)))):
                pending.append(((*path,i), x[i] if i<len(x) else missing,
                                y[i] if i<len(y) else missing))
            continue
        elif canonical(x) != canonical(y):
            kind = "value-changed"
        else:
            continue
        rows.append({"pathSha256":digest(canonical(path)), "kind":kind,
                     "beforeSha256":None if x is missing else digest(canonical(x)),
                     "afterSha256":None if y is missing else digest(canonical(y))})
    return rows, bool(pending)


def compare_payloads(lane, a, b, schema_root=None):
    left, lv = normalize(lane,a,schema_root)
    right, rv = normalize(lane,b,schema_root)
    lsha, rsha = digest(canonical(left)),digest(canonical(right))
    same = lsha == rsha and canonical(left) == canonical(right)
    diffs, truncated = ([],False) if same else _differences(left,right)
    return {"state":"equal" if same else "delta", "exit":0 if same else 1,
            "baselineSemanticSha256":lsha,"candidateSemanticSha256":rsha,
            "baselineVolatileSha256":digest(canonical(lv)),
            "candidateVolatileSha256":digest(canonical(rv)),
            "differences":diffs,"differenceListTruncated":truncated}


IDENTITY = {"lane", "fixtureSha256", "runtimeSha256", "commandSha256",
            "environmentSha256", "treeSha256", "workerSha256", "schemaSha256"}
OUTCOME = {"state","exit","stdoutBytes","stderrBytes","stdoutSha256","stderrSha256"}
RECEIPT = {"version","identity","outcome","stdoutBase64","stderrBase64",
           "semanticSha256","volatileSha256"}


def validate_identity(identity):
    _record(identity, IDENTITY)
    require(identity["lane"] in (set(SCHEMAS)|{"worker-single","worker-flow",
            "worker-project","worker-context","worker-batch"}), "unknown-lane")
    for k in IDENTITY - {"lane","schemaSha256"}:
        _hash(identity[k])
    if identity["lane"] in SCHEMAS:
        _hash(identity["schemaSha256"])
    else:
        require(identity["schemaSha256"] is None,"unexpected-worker-schema")
    return identity


def capture(identity, stdout:bytes, stderr:bytes, exit_code, *,
            state="completed", schema_root=None):
    """Capture locally; callers must externally measure tree/worker digests."""
    validate_identity(identity)
    require(type(stdout) is bytes and type(stderr) is bytes and
            len(stdout)<=MAX_BYTES and len(stderr)<=MAX_STDERR, "capture-byte-budget")
    require(state in ("completed","timeout","overflow","spawn-failed","crash"),
            "invalid-outcome-state")
    require(exit_code is None or type(exit_code) is int,"invalid-exit")
    is_worker = identity["lane"] not in SCHEMAS
    accepted = {0} if is_worker else {0,2}
    semantic = volatile = None
    if state=="completed" and exit_code in accepted:
        p = strict_json(stdout)
        s,v = normalize(identity["lane"],p,schema_root)
        semantic,volatile = digest(canonical(s)),digest(canonical(v))
    return {"version":VERSION,"identity":dict(identity),
            "outcome":{"state":state,"exit":exit_code,"stdoutBytes":len(stdout),
            "stderrBytes":len(stderr),"stdoutSha256":digest(stdout),
            "stderrSha256":digest(stderr)},
            "stdoutBase64":base64.b64encode(stdout).decode("ascii"),
            "stderrBase64":base64.b64encode(stderr).decode("ascii"),
            "semanticSha256":semantic,"volatileSha256":volatile}


def _bytes(encoded):
    require(type(encoded) is str and len(encoded) <= (MAX_BYTES+2)//3*4,
            "encoded-byte-budget")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise Invalid("invalid-base64") from exc
    require(len(raw)<=MAX_BYTES and base64.b64encode(raw).decode("ascii")==encoded,
            "noncanonical-base64")
    return raw


def verify_receipt(receipt, expected, schema_root=None, *, allow_unavailable=False):
    """Validate against independently pinned expected identity, not receipt."""
    validate_identity(expected)
    _record(receipt, RECEIPT)
    require(type(receipt["version"]) is int and receipt["version"]==VERSION,
            "unsupported-receipt-version")
    validate_identity(receipt["identity"])
    require(canonical(receipt["identity"])==canonical(expected),"identity-mismatch")
    # Compare the actual schema digest to the independent pin as well.
    actual = schema_identity(expected["lane"],schema_root or
        Path(__file__).resolve().parents[1]/"schemas")
    require(actual==expected["schemaSha256"],"native-schema-identity-mismatch")
    _record(receipt["outcome"], OUTCOME)
    out=receipt["outcome"]
    require(out["state"] in ("completed","timeout","overflow","spawn-failed","crash"),
            "invalid-outcome-state")
    require(out["exit"] is None or type(out["exit"]) is int,"invalid-exit")
    for key in ("stdout","stderr"):
        _integer(out[key+"Bytes"])
        _hash(out[key+"Sha256"])
    stdout,stderr=map(_bytes,(receipt["stdoutBase64"],receipt["stderrBase64"]))
    require(len(stderr)<=MAX_STDERR,"stderr-byte-budget")
    for key,raw in (("stdout",stdout),("stderr",stderr)):
        require(len(raw)==out[key+"Bytes"] and digest(raw)==out[key+"Sha256"],
                "raw-identity-mismatch")
    available = out["state"]=="completed" and out["exit"] in (
         {0,2} if expected["lane"] in SCHEMAS else {0})
    if not available:
        require(receipt["semanticSha256"] is None and receipt["volatileSha256"] is None,
                "invalid-unavailable-digests")
        if allow_unavailable:
            return None
        raise Unavailable("child-not-comparable")
    p = strict_json(stdout)
    sem,vol=normalize(expected["lane"],p,schema_root)
    for k, val in (("semanticSha256",sem),("volatileSha256",vol)):
        _hash(receipt[k])
        require(receipt[k]==digest(canonical(val)),"normalized-identity-mismatch")
    return p


def compare_receipts(a,b,expected_a,expected_b,schema_root=None):
    # Compare the full command/environment/input and approved runtime even if
    # both recordings were forged consistently. Only tree and worker identity
    # may differ; those are separately pinned by the caller.
    validate_identity(expected_a);validate_identity(expected_b)
    for key in IDENTITY - {"treeSha256","workerSha256"}:
        require(expected_a[key]==expected_b[key],"incomparable-expectations")
    x=verify_receipt(a,expected_a,schema_root,allow_unavailable=True)
    y=verify_receipt(b,expected_b,schema_root,allow_unavailable=True)
    if x is None or y is None:
        raise Unavailable("child-not-comparable")
    result=compare_payloads(expected_a["lane"],x,y,schema_root)
    result.update({"baselineExit":a["outcome"]["exit"],
                   "candidateExit":b["outcome"]["exit"],
                   "baselineRawSha256":a["outcome"]["stdoutSha256"],
                   "candidateRawSha256":b["outcome"]["stdoutSha256"],
                   "baselineStderrSha256":a["outcome"]["stderrSha256"],
                   "candidateStderrSha256":b["outcome"]["stderrSha256"]})
    if a["outcome"]["exit"]!=b["outcome"]["exit"] or (
            a["outcome"]["stderrSha256"]!=b["outcome"]["stderrSha256"]):
        result["state"]="delta";result["exit"]=1
        result["outcomeDelta"]=True
    else:
        result["outcomeDelta"]=False
    return result


def cache_key(identity):
    """Key for immutable, scratch-only baseline capture, never a trust proof."""
    validate_identity(identity)
    return digest(canonical({"identity":identity,
        "comparatorSha256":digest(Path(__file__).read_bytes())}))


def _cache_path(directory, identity):
    d=Path(directory)
    require(d.is_dir() and not d.is_symlink(),"invalid-cache-directory")
    if os.name=="posix":
        st=d.stat()
        require(st.st_uid==os.getuid() and not stat.S_IMODE(st.st_mode)&0o077,
                "cache-directory-not-private")
    return d/(cache_key(identity)+".json")


def store_cached_receipt(directory, receipt, expected, schema_root=None):
    """Exclusive private creation; stale/existing paths are never overwritten."""
    verify_receipt(receipt,expected,schema_root)
    path=_cache_path(directory,expected)
    raw=canonical(receipt)
    require(len(raw)<=MAX_RECEIPT_BYTES,"cache-receipt-budget")
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)
    try:
        fd=os.open(path,flags,0o600)
    except OSError as exc:
        raise Invalid("cache-create-refused") from exc
    with os.fdopen(fd,"wb") as out:
        out.write(raw)
    return path


def load_cached_receipt(directory, expected, schema_root=None):
    path=_cache_path(directory,expected)
    try:
        st=path.lstat()
    except OSError as exc:
        raise Unavailable("cache-unavailable") from exc
    require(stat.S_ISREG(st.st_mode) and not path.is_symlink(),"cache-nonregular")
    if os.name=="posix":
        require(st.st_uid==os.getuid() and not stat.S_IMODE(st.st_mode)&0o077,
                "cache-file-not-private")
    # The directory is caller-owned and private; O_NOFOLLOW rejects aliases on
    # POSIX. An interrupted write remains invalid rather than being reused.
    try:
        fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
        with os.fdopen(fd,"rb") as f:
            now=os.fstat(f.fileno())
            require(stat.S_ISREG(now.st_mode) and (now.st_dev,now.st_ino)==(st.st_dev,st.st_ino),
                    "cache-file-changed")
            data=f.read(MAX_RECEIPT_BYTES+1)
    except OSError as exc:
        raise Invalid("cache-read-refused") from exc
    receipt=strict_json(data,MAX_RECEIPT_BYTES)
    verify_receipt(receipt,expected,schema_root)
    return receipt


def _read(path, maximum):
    p=Path(path)
    try:
        with p.open("rb") as f:
            data=f.read(maximum+1)
    except OSError as exc:
        raise Unavailable("input-unavailable") from exc
    return strict_json(data,maximum)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",required=True)
    p.add_argument("--candidate",required=True)
    p.add_argument("--anchors",required=True,
       help="independent exact baseline/candidate identity objects")
    p.add_argument("--schema-root",default=str(Path(__file__).resolve().parents[1]/"schemas"))
    a=p.parse_args(argv)
    try:
        anchors=_read(a.anchors,64*1024)
        _record(anchors,{"baseline","candidate"})
        result=compare_receipts(_read(a.baseline,MAX_RECEIPT_BYTES),
            _read(a.candidate,MAX_RECEIPT_BYTES),anchors["baseline"],
            anchors["candidate"],Path(a.schema_root))
    except Invalid as exc:
        result={"state":"invalid","exit":2,"reason":str(exc)}
    except Unavailable as exc:
        result={"state":"unavailable","exit":3,"reason":str(exc)}
    except (KeyError,TypeError,RecursionError,OverflowError) as exc:
        result={"state":"invalid","exit":2,"reason":"invalid-structure-"+type(exc).__name__}
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return result["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
