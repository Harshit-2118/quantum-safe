"""Bounded, offline, source-only diagnostic benchmark. Does not run a scanner.

The caller supplies explicitly admitted file bytes and independently reviewed
reference/prediction facts. This module validates structure and identity, not
real-world provenance/authentication. It never reads target files itself.
"""
from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
import hashlib
import json
import math
import re
from typing import Any

VERSION = 1
MAX_ROWS = 5_000
MAX_FILES = 128
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_AGGREGATE_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_EDGES = 200_000
MAX_VISITS = 5_000_000
FIELDS = ("operation", "family", "role", "provider", "authority", "caller", "configuration", "reachability")
ENDPOINTS = {
    "source-operation": ("operation", "family", "role"),
    "provider": ("provider",),
    "authority": ("provider", "authority"),
    "caller": ("caller",),
    "configuration": ("configuration",),
}
STATES = ("supported", "abstained", "disputed", "unsupported", "unavailable")
BASES = ("source", "graph", "native", "none", "authenticated-metadata", "execution")
UNITS = ("cp", "utf8", "utf16", "line-column-cp", "line-column-utf8", "line-column-utf16")
SPLITS = ("repair", "replication")
MODES = ("project", "isolated")
COVERAGES = ("parsed", "partial", "unsupported", "unavailable", "rejected")
AUTHORITY_VALUES = ("public-lexical", "public-const-receiver")
FILE_KEYS = ("path", "split", "sourceSha256", "coverage", "source")
ROW_KEYS = ("id", "path", "split", "sourceSha256", "raw", "fields")
FIELD_KEYS = ("state", "value", "basis", "reason")
RAW_KEYS = ("unit", "span", "selector")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,159}$")


class ContractError(ValueError):
    """Input violates the measurement contract; no score is returned."""


def _need(test: bool, message: str) -> None:
    if not test:
        raise ContractError(message)


def _keys(obj: Any, keys: tuple[str, ...], what: str) -> None:
    _need(isinstance(obj, dict) and set(obj) == set(keys), what + ": missing or unexpected field")


def _choice(value: Any, allowed: tuple[str, ...], what: str) -> str:
    _need(isinstance(value, str) and value in allowed, what + ": unknown value")
    return value


def _int(value: Any, limit: int, what: str) -> int:
    _need(type(value) is int and 0 <= value <= limit, what + ": invalid integer boundary")
    return value


def _string(value: Any, limit: int, what: str) -> str:
    _need(isinstance(value, str) and 0 < len(value) <= limit and value.strip() == value,
          what + ": invalid string")
    try:
        encoded = value.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise ContractError(what + ": invalid Unicode") from None
    _need(len(encoded) <= limit * 4 and all(ord(c) >= 32 and ord(c) != 127 for c in value),
          what + ": control character")
    return value


def _id(value: Any) -> str:
    _need(isinstance(value, str) and ID_RE.fullmatch(value) is not None, "invalid opaque ID")
    return value


def _path(value: Any) -> str:
    value = _string(value, 300, "path")
    _need(not value.startswith("/") and chr(92) not in value and ":" not in value and
          all(x not in ("", ".", "..") and x.rstrip(" .") == x for x in value.split("/")),
          "path is not canonical admitted relative")
    return value


def _hash(value: Any) -> str:
    _need(isinstance(value, str) and HEX64.fullmatch(value) is not None, "invalid source digest")
    return value


def _pair(value: Any, what: str) -> Any:
    _need(isinstance(value, (list, tuple)) and len(value) == 2, what + ": expected pair")
    return value


def load_json(data: bytes) -> Any:
    """Reject duplicate keys, non-finite numbers and oversized or deeply nested JSON."""
    _need(type(data) is bytes and len(data) <= MAX_JSON_BYTES, "JSON byte budget exceeded")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise ContractError("invalid JSON UTF-8") from None

    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, "duplicate JSON object field")
            result[key] = value
        return result

    def bad_number(_value):
        raise ContractError("non-finite JSON number")

    def finite_float(value):
        value = float(value)
        _need(math.isfinite(value),"non-finite JSON number")
        return value

    # Reject pathological nesting without any recursive scanner traversals.
    depth = 0
    quoted = escaped = False
    for ch in text:
        if quoted:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
        elif ch in "[{":
            depth += 1
            _need(depth <= 32, "JSON nesting budget exceeded")
        elif ch in "]}":
            depth -= 1
            _need(depth >= 0, "malformed JSON")
    try:
        result = json.loads(text, object_pairs_hook=unique, parse_constant=bad_number, parse_float=finite_float)
        # JSON escapes can encode lone surrogate halves despite valid input UTF-8.
        stack = [result]
        while stack:
            value = stack.pop()
            if isinstance(value,str):
                try:
                    value.encode("utf-8","strict")
                except UnicodeEncodeError:
                    raise ContractError("invalid JSON scalar Unicode") from None
            elif isinstance(value,list):
                stack.extend(value)
            elif isinstance(value,dict):
                stack.extend(value.keys())
                stack.extend(value.values())
        return result
    except (ValueError, RecursionError, OverflowError) as exc:
        if isinstance(exc, ContractError):
            raise
        raise ContractError("malformed JSON") from None


class CoordinateMap:
    """Exact UTF-8 decode with reversible scalar-boundary coordinate maps.

    For ASCII the byte/unit counters are identity; for non-ASCII compact
    integer prefix arrays avoid per-character Python object graphs.
    """
    def __init__(self, source: bytes):
        _need(type(source) is bytes and len(source) <= MAX_SOURCE_BYTES, "source byte budget exceeded")
        try:
            self.text = source.decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise ContractError("source is not valid scalar UTF-8") from None
        self.sha256 = hashlib.sha256(source).hexdigest()
        self._prefix = {"cp": None, "utf8": None, "utf16": None}
        if not self.text.isascii():
            a, b = array("I", [0]), array("I", [0])
            u8 = u16 = 0
            for ch in self.text:
                c = ord(ch)
                u8 += 1 if c < 0x80 else 2 if c < 0x800 else 3 if c < 0x10000 else 4
                u16 += 1 if c <= 0xFFFF else 2
                a.append(u8)
                b.append(u16)
            self._prefix["utf8"] = a
            self._prefix["utf16"] = b
        self._line_start, self._line_end = array("I", [0]), array("I")
        pos = 0
        while pos < len(self.text):
            ch = self.text[pos]
            if ch in "\r\n":
                self._line_end.append(pos)
                pos += 2 if ch == "\r" and self.text[pos:pos+2] == "\r\n" else 1
                self._line_start.append(pos)
            else:
                pos += 1
        self._line_end.append(len(self.text))

    def _unit_value(self, cp: int, unit: str) -> int:
        prefix = self._prefix[unit]
        return cp if prefix is None else prefix[cp]

    def to_codepoint(self, point: Any, unit: str) -> int:
        _choice(unit, UNITS, "coordinate unit")
        if unit.startswith("line-column-"):
            line, column = _pair(point, "line-column")
            _need(type(line) is int and 1 <= line <= len(self._line_start), "line outside source")
            base, end = self._line_start[line-1], self._line_end[line-1]
            unit = unit.removeprefix("line-column-")
            start_value, end_value = self._unit_value(base, unit), self._unit_value(end, unit)
            column = _int(column, end_value-start_value, "column")
            point = start_value + column
        prefix = self._prefix[unit]
        if prefix is None:
            return _int(point, len(self.text), "offset")
        point = _int(point, prefix[-1], "offset")
        i = bisect_left(prefix, point)
        _need(prefix[i] == point, "offset divides scalar boundary")
        return i

    def from_codepoint(self, cp: int, unit: str) -> int | list[int]:
        cp = _int(cp, len(self.text), "codepoint")
        _choice(unit, UNITS, "coordinate unit")
        if unit.startswith("line-column-"):
            line_index = bisect_right(self._line_start, cp) - 1
            _need(cp <= self._line_end[line_index], "line column cannot encode CRLF interior")
            unit = unit.removeprefix("line-column-")
            return [line_index+1, self._unit_value(cp,unit) - self._unit_value(self._line_start[line_index],unit)]
        return self._unit_value(cp, unit)

    def span(self, pair: Any, unit: str) -> list[int]:
        left, right = _pair(pair, "interval")
        start, end = self.to_codepoint(left, unit), self.to_codepoint(right, unit)
        _need(start < end, "empty or inverted interval")
        return [start, end]


def make_field(value=None, *, state=None, basis=None, reason="not-measured") -> dict:
    """Convenience constructor; use explicit state/basis for supported fields."""
    return {"state": state or ("supported" if value is not None else "unavailable"),
            "value": value, "basis": basis or ("source" if value is not None else "none"),
            "reason": reason}


def _fields(fields: Any, side: str, coverage: str) -> dict:
    _keys(fields, FIELDS, "attribute fields")
    result = {}
    for name in FIELDS:
        field = fields[name]
        _keys(field, FIELD_KEYS, "attribute")
        state = _choice(field["state"], STATES, "attribute state")
        basis = _choice(field["basis"], BASES, "attribute basis")
        reason = _string(field["reason"], 200, "attribute reason")
        value = field["value"]
        if state == "supported":
            value = _string(value, 160, "attribute value")
            _need(basis in ("source", "graph", "native"), "no authenticated/runtime claims admitted")
            _need(side == "prediction" or basis != "native", "native assertion is not independent reference")
            _need(name in ("operation", "family", "role") or basis != "native", "native assertion cannot upgrade provenance")
            _need(name != "reachability", "runtime/reachability unsupported by offline contract")
            _need(coverage in ("parsed", "partial"), "supported field in unadmitted/parse-unavailable file")
            if name == "authority":
                _choice(value, AUTHORITY_VALUES, "authority qualification")
        else:
            _need(value is None, "unsupported attribute cannot assert value")
        result[name] = {"state": state, "value": value, "basis": basis, "reason": reason}
    if result["authority"]["state"] == "supported":
        _need(result["provider"]["state"] == "supported", "authority without independently supported provider")
    return result


def _source_files(files: Any) -> dict:
    _need(isinstance(files, (list, tuple)) and len(files) <= MAX_FILES, "file count budget exceeded")
    result, portable = {}, set()
    aggregate = 0
    for row in files:
        _keys(row, FILE_KEYS, "admitted file")
        path = _path(row["path"])
        _need(path not in result and path.casefold() not in portable, "duplicate or portable-colliding source path")
        portable.add(path.casefold())
        split = _choice(row["split"], SPLITS, "split")
        coverage = _choice(row["coverage"], COVERAGES, "coverage")
        expected = _hash(row["sourceSha256"])
        source = row["source"]
        _need(type(source) is bytes and len(source) <= MAX_SOURCE_BYTES, "source byte budget exceeded")
        aggregate += len(source)
        _need(aggregate <= MAX_AGGREGATE_BYTES, "aggregate source budget exceeded")
        coord = CoordinateMap(source)
        _need(coord.sha256 == expected, "source digest mismatch")
        result[path] = {"path": path, "split":split, "sourceSha256": expected, "coverage": coverage, "coord": coord}
    return result


def _normalize(rows: Any, files: dict, side: str) -> list[dict]:
    _need(isinstance(rows, (list, tuple)) and len(rows) <= MAX_ROWS, "row count budget exceeded")
    result, ids = [], set()
    for row in rows:
        _keys(row, ROW_KEYS, side + " row")
        id_ = _id(row["id"])
        _need(id_ not in ids, "duplicate " + side + " identity")
        ids.add(id_)
        path = _path(row["path"])
        _need(path in files, "row refers to unadmitted path")
        file = files[path]
        split = _choice(row["split"], SPLITS, "split")
        digest = _hash(row["sourceSha256"])
        _need(split == file["split"] and digest == file["sourceSha256"], "cross-split or stale source evidence")
        raw = row["raw"]
        _keys(raw, RAW_KEYS, "raw coordinate")
        unit = _choice(raw["unit"], UNITS, "coordinate unit")
        span = file["coord"].span(raw["span"], unit)
        selector = file["coord"].span(raw["selector"], unit)
        _need(span[0] <= selector[0] < selector[1] <= span[1], "selector must be inside operation")
        rawcopy = {"unit":unit,"span":json.loads(json.dumps(raw["span"])),"selector":json.loads(json.dumps(raw["selector"]))}
        fields = _fields(row["fields"], side, file["coverage"])
        result.append({"id": id_, "path":path,"split":split,"sourceSha256": digest,
                       "raw": rawcopy, "canonical": {"unit": "cp", "span": span, "selector": selector},
                       "fields": fields, "coverage":file["coverage"]})
    return sorted(result,key=lambda r:r["id"])


def _site(row: dict) -> tuple:
    return (row["path"], row["split"], row["sourceSha256"], *row["canonical"]["span"], *row["canonical"]["selector"])


def maximum_matching(edges: dict[str, list[str] | tuple[str, ...]]) -> dict[str, str]:
    """Deterministic maximum cardinality using sorted BFS alternating paths.

    Independent rows share no implicit edge; input is a bounded explicit
    bipartite adjacency list. A returned prediction is used once.
    """
    _need(isinstance(edges, dict) and len(edges) <= MAX_ROWS, "matching node budget exceeded")
    adjacency, right_ids, edge_count = {}, set(), 0
    for key, values in edges.items():
        key = _id(key)
        _need(isinstance(values, (list,tuple)) and len(values) <= MAX_ROWS, "matching adjacency budget exceeded")
        neighbors = [_id(v) for v in values]
        _need(len(set(neighbors)) == len(neighbors), "duplicate matching edge")
        right_ids.update(neighbors)
        edge_count += len(neighbors)
        _need(len(right_ids) <= MAX_ROWS and edge_count <= MAX_EDGES, "matching edge/node budget exceeded")
        adjacency[key] = tuple(sorted(neighbors))
    left_match, right_match = {}, {}
    visits = 0
    for root in sorted(adjacency):
        if root in left_match:
            continue
        queue = deque([root])
        visited_left = {root}
        predecessor = {}
        free = None
        while queue and free is None:
            left = queue.popleft()
            for right in adjacency[left]:
                visits += 1
                _need(visits <= MAX_VISITS, "matching search budget exceeded")
                if right in predecessor:
                    continue
                predecessor[right] = left
                if right not in right_match:
                    free = right
                    break
                owner = right_match[right]
                if owner not in visited_left:
                    visited_left.add(owner)
                    queue.append(owner)
        if free is None:
            continue
        current = free
        while current is not None:
            left = predecessor[current]
            old = left_match.get(left)
            left_match[left] = current
            right_match[current] = left
            current = old
    return {k:left_match[k] for k in sorted(left_match)}


def _metric_counts(tp: int, fp: int, fn: int) -> dict:
    denominators = {"precision":tp+fp,"recall":tp+fn,"f1":2*tp+fp+fn}
    numerators = {"precision":tp,"recall":tp,"f1":2*tp}
    return {"tp":tp,"fp":fp,"fn":fn,**{
        k:(numerators[k]/den if den else None) for k,den in denominators.items()},
        "undefined":{k:"zero-denominator" for k,den in denominators.items() if not den}}


def _field_values(row: dict, names: tuple[str, ...]) -> tuple | None:
    fields = row["fields"]
    return tuple(fields[n]["value"] for n in names) if all(fields[n]["state"]=="supported" for n in names) else None


def _combined_state(row: dict, names: tuple[str, ...]) -> str:
    states = {row["fields"][n]["state"] for n in names}
    # Predeclared priority for mutually exclusive endpoint-level categories;
    # per-field states are separately shown without this compression.
    for state in ("disputed","unsupported","unavailable","abstained"):
        if state in states:
            return state
    return "supported"


def _endpoint(refs: list[dict], preds: list[dict], name: str, names: tuple[str, ...]) -> dict:
    ref_supported = {r["id"]:r for r in refs if _field_values(r,names) is not None}
    pred_supported = {p["id"]:p for p in preds if _field_values(p,names) is not None}
    ref_sites = {_site(r) for r in ref_supported.values()}
    eligible_pred_groups = defaultdict(list)
    for p in pred_supported.values():
        if _site(p) in ref_sites:
            eligible_pred_groups[(_site(p),_field_values(p,names))].append(p["id"])
    edges, edge_count = {}, 0
    for rid, ref in ref_supported.items():
        choices = eligible_pred_groups.get((_site(ref),_field_values(ref,names)), [])
        edge_count += len(choices)
        _need(edge_count <= MAX_EDGES, "matching edge budget exceeded")
        edges[rid] = choices
    actual = maximum_matching(edges)
    matched_preds = set(actual.values())
    missing = sorted(set(ref_supported) - set(actual))
    fp, unadjudicated, withheld = [], [], []
    for p in preds:
        pid = p["id"]
        if pid in matched_preds:
            continue
        if pid not in pred_supported:
            withheld.append(pid)
        elif _site(p) in ref_sites:
            fp.append(pid)
        else:
            unadjudicated.append(pid)
    ref_state = Counter(_combined_state(r,names) for r in refs)
    pred_state = Counter(_combined_state(p,names) for p in preds)
    full, evaluable = len(refs), len(ref_supported)
    metrics = _metric_counts(len(actual),len(fp),len(missing))
    return {
        "name":name, "requiredFields":list(names),
        "full":full, "evaluable":evaluable, "availability":evaluable/full if full else None,
        "availabilityReason":None if full else "zero-denominator",
        **metrics,
        "abstentions":ref_state["abstained"], "disputed":ref_state["disputed"],
        "unsupported":ref_state["unsupported"], "unavailable":ref_state["unavailable"],
        "predictionAbstentions":pred_state["abstained"],
        "predictionDisputed":pred_state["disputed"], "predictionUnsupported":pred_state["unsupported"],
        "predictionUnavailable":pred_state["unavailable"],
        "referenceStates":{s:ref_state[s] for s in STATES},
        "predictionStates":{s:pred_state[s] for s in STATES},
        "assignments":[{"label":r,"prediction":p} for r,p in actual.items()],
        "missingReferences":missing,
        "referenceWithheld":{s:[r["id"] for r in refs if _combined_state(r,names)==s] for s in STATES if s!="supported"},
        "knownFalsePredictions":fp, "unadjudicatedPredictions":unadjudicated,
        "withheldPredictions":withheld, "observationCount":len(preds),
        "censusComplete":False,
    }


def _uncertainty(refs, preds, file_table):
    result = {"name":"uncertainty","full":len(refs),"observationCount":len(preds),
              "metrics":None,"reason":"status-and-coverage-not-classification",
              "coverage":{s:sum(f["coverage"]==s for f in file_table) for s in COVERAGES}}
    for key, side in (("referenceFields",refs),("predictionFields",preds)):
        result[key] = {
            f:{s:sum(r["fields"][f]["state"]==s for r in side) for s in STATES}
            for f in FIELDS}
    return result


def report(refs: list[dict], preds: list[dict], files: list[dict], legacy: dict, mode: str) -> dict:
    """Evaluate diagnostic endpoints on one scan mode and admitted record set.

    Source-independent extraction, sealed input digest and unchanged legacy
    replay are caller responsibilities. The legacy figures are reproduced by
    the external frozen scorer and supplied here, never altered by diagnostics.
    """
    _choice(mode, MODES, "mode")
    _keys(legacy, ("tp","fp","fn"), "legacy strict counts")
    legacy_counts = {k:_int(legacy[k], MAX_ROWS, "legacy count") for k in ("tp","fp","fn")}
    file_map = _source_files(files)
    ref_rows = _normalize(refs,file_map,"reference")
    pred_rows = _normalize(preds,file_map,"prediction")
    # Contradictory reference answers at a single exact site are not silently
    # settled by choosing the easier one. Multiple roles can be represented
    # with distinct selectors; an unresolved exact semantic conflict must be
    # withheld by the independent reviewers before scoring.
    known_refs = {}
    for row in ref_rows:
        site = _site(row)
        for name, f in row["fields"].items():
            if f["state"] != "supported":
                continue
            key = (site,name)
            _need(key not in known_refs or known_refs[key]==f["value"], "conflicting supported reference attributes")
            known_refs[key]=f["value"]
    # Independently supported origin claims cannot contradict each other at
    # an identical source site. Competing raw operation hypotheses remain
    # distinct observations (one-use matching and explicit extras).
    known_origins = {}
    for row in pred_rows:
        site = _site(row)
        for name in ("provider","authority"):
            f = row["fields"][name]
            if f["state"] != "supported":
                continue
            key = (site,name)
            _need(key not in known_origins or known_origins[key]==f["value"],
                  "conflicting supported prediction origin claims")
            known_origins[key]=f["value"]
    file_table = [{k:v for k,v in f.items() if k!="coord"} for _,f in sorted(file_map.items())]
    result = {
        "version":VERSION,
        "mode":mode,
        "legacyStrict":_metric_counts(**legacy_counts),
        "endpoints":[_endpoint(ref_rows,pred_rows,name,names) for name,names in ENDPOINTS.items()],
        "uncertainty":_uncertainty(ref_rows,pred_rows,file_table),
        "files":file_table, "references":ref_rows, "predictions":pred_rows,
    }
    return result


def evaluate(bundle: dict, sources: dict[str,bytes]) -> dict:
    """Versioned serialized contract; caller provides separately admitted bytes."""
    _keys(bundle, ("version","mode","files","references","predictions","legacyStrict"),"input bundle")
    _need(isinstance(sources,dict), "explicit source map is required")
    _need(type(bundle["version"]) is int and bundle["version"] == VERSION, "unsupported contract version")
    _need(isinstance(bundle["files"],list) and len(bundle["files"])<=MAX_FILES, "file count budget exceeded")
    files=[]
    for f in bundle["files"]:
        _keys(f, ("path","split","sourceSha256","coverage"),"file descriptor")
        path = _path(f["path"])
        _need(path in sources, "missing supplied source")
        files.append({**f,"source":sources[path]})
    _need(set(sources)=={f["path"] for f in files},"source set differs from admitted file set")
    return report(bundle["references"],bundle["predictions"],files,bundle["legacyStrict"],bundle["mode"])
