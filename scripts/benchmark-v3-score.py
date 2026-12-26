#!/usr/bin/env python3
"""Offline benchmark V3 scorer; deliberately independent of the scanner."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys

VERSION = 1
UNKNOWN = {"unknown", "unavailable", "not-applicable", "n/a", "ambiguous", "disputed", "excluded", "unsupported", "none", "dynamic"}
INCLUSION = {"eligible", "unknown", "excluded", "disputed"}
COVERAGE = {"parsed", "partial", "unsupported", "unavailable", "rejected"}
LANGUAGE = {"python", "javascript", "typescript", "java", "go"}
SPLIT = {"repair", "replication", "legacy", "development", "synthetic"}
OPERATIONS = set("digest hash mac hmac kdf password-hash password-hashing encryption encrypt decryption decrypt cipher keygen key-generation key-derivation derive-key derive-bits signing sign verification verify signature tls tls-policy transport transport-selection randomness random random-generation key-import key-export key-conversion key-exchange key-agreement certificate certificate-validation validation compare constant-time-compare algorithm-selection configuration initialization finalization signing-configuration verification-configuration digest-configuration digest-update digest-finalization mac-configuration mac-update mac-finalization encryption-configuration declaration reference encoding checksum asymmetric-encryption asymmetric-decryption public-key private-key key-management secret-generation symmetric-key-generation aead-configuration signature-configuration token-encoding token-decoding password-verification salt-generation rehash-check mac-key-generation mac-signing mac-verification encapsulate decapsulate public-key-derivation key-wrap key-unwrap mask mask-token unmask-token CRL-generate".split())
ROLES = set("configuration creation initialization execution use finalization validation signing verification encryption decryption generation derivation selection import export conversion update comparison declaration reference application implementation consumer producer wrapper signing-configuration verification-configuration digest mac digest-configuration mac-configuration key-generation key-derivation tls-policy transport-selection randomness digest-update digest-finalization mac-update mac-finalization algorithm-selection operation symmetric-key-generation aead-configuration signature-configuration token-encoding token-decoding password-hashing password-verification salt-generation rehash-check mac-key-generation mac-signing mac-verification signing verification encryption decryption sign-or-verify encapsulation decapsulation encrypt-or-decrypt masking".split())
TIERS = set("source-only bound bound-static definite configuration declaration textual text name-only inferred partial conditional static direct indirect runtime-observed runtime unknown".split())
REACHABILITY = set("reachable unreachable conditional potential possible definite unknown declaration not-executed source-only static unproven dynamic not-applicable".split())
FIELDS = ("family", "role", "purpose", "context", "parameters", "consumer", "reachability", "evidenceTier")
MATCH_FIELDS = ("operation", "provider", "family", "evidenceTier")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
FAMILY = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+/():-]{0,95}\Z")


class Invalid(ValueError):
    pass


def check(ok, message):
    if not ok:
        raise Invalid(message)


def duplicate_free(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, "duplicate JSON property: " + key)
        result[key] = value
    return result


def forbidden_constant(value):
    raise Invalid("non-finite JSON value: " + value)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_jsonl(path):
    data = Path(path).read_bytes()
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeError as error:
        raise Invalid("not UTF-8") from error
    rows = []
    for i, line in enumerate(lines, 1):
        check(bool(line.strip()), f"empty row {i}")
        try:
            row = json.loads(line, object_pairs_hook=duplicate_free, parse_constant=forbidden_constant)
            # Also rejects exponent overflow, which JSON's parse_constant does not cover.
            canonical(row)
        except (ValueError, OverflowError) as error:
            raise Invalid(f"row {i}: {error}") from error
        check(isinstance(row, dict), f"row {i}: object required")
        rows.append(row)
    return rows, sha(data)


def token(value):
    return isinstance(value, str) and bool(ID.fullmatch(value))


def digest(value):
    return isinstance(value, str) and bool(SHA.fullmatch(value))


def known(value):
    if value is None:
        return False
    if isinstance(value, str):
        return value.strip().lower() not in UNKNOWN and bool(value.strip())
    if isinstance(value, dict):
        return bool(value) and any(known(v) for v in value.values())
    if isinstance(value, list):
        return bool(value) and any(known(v) for v in value)
    return True


def enum(value, choices):
    return isinstance(value, str) and (value in choices or value in UNKNOWN)


def relative_path(value):
    if not isinstance(value, str) or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and bool(path.parts) and all(p not in {".", ".."} for p in value.split("/")) and path.as_posix() == value


def index(rows, kind):
    result = {}
    check(isinstance(rows, (list, tuple)), f"{kind}: row sequence required")
    for row in rows:
        check(isinstance(row, dict), f"{kind}: object row required")
        check(row.get("schemaVersion", VERSION) == VERSION and type(row.get("schemaVersion", VERSION)) is int, f"{kind}: unsupported schema")
        ident = row.get("id")
        check(token(ident) and ident not in result, f"{kind}: duplicate or invalid ID {ident!r}")
        result[ident] = row
    return result


def validate_manifest(rows, source_root=None, verified_sources=None):
    result = index(rows, "file")
    check(bool(result), "empty file cohort")
    paths = set()
    for ident, row in result.items():
        for field in ("repo", "path", "sha256", "length", "language", "split", "base", "final"):
            check(field in row, f"{ident}: missing {field}")
        check(token(row["repo"]) and relative_path(row["repo"]), f"{ident}: invalid repo")
        check(relative_path(row["path"]) and row["path"] not in paths, f"{ident}: invalid or duplicate path")
        paths.add(row["path"])
        check(digest(row["sha256"]), f"{ident}: invalid SHA-256")
        check(type(row["length"]) is int and row["length"] >= 0, f"{ident}: invalid codepoint length")
        check(row["language"] in LANGUAGE and row["split"] in SPLIT, f"{ident}: invalid cohort")
        check(row["base"] in COVERAGE and row["final"] in COVERAGE, f"{ident}: invalid coverage")
        if "role" in row:
            check(row["role"] in {"source", "declaration"}, f"{ident}: invalid manifest role")
        if source_root is not None:
            root = Path(source_root).resolve(strict=True)
            target = root / row["path"]
            root_rel = target.relative_to(root)
            walk = root
            for part in root_rel.parts:
                walk = walk / part
                check(not walk.is_symlink(), f"{ident}: symlink prohibited")
            resolved = target.resolve(strict=True)
            check(resolved.is_relative_to(root) and resolved.is_file(), f"{ident}: outside verified root or not a file")
            raw = resolved.read_bytes()
            check(sha(raw) == row["sha256"], f"{ident}: stale file digest")
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError as error:
                raise Invalid(f"{ident}: invalid UTF-8") from error
            check(len(decoded) == row["length"], f"{ident}: stale file length")
            if verified_sources is not None:
                verified_sources[ident] = decoded
    return result


def utf16_point(source, line, column):
    """Adapter's LF/CRLF one-based UTF-16 point -> original codepoint offset."""
    if type(line) is not int or type(column) is not int or not (1 <= line < 2**53 and 1 <= column < 2**53):
        return None
    # Match the adapter's unsupported logical-line conventions. Do not guess.
    if re.search(r"\r(?=[^\n])|[\u2028\u2029](?=[\s\S])", source):
        return None
    at = 0
    for _ in range(1, line):
        next_lf = source.find("\n", at)
        if next_lf < 0:
            return None
        at = next_lf + 1
    end = source.find("\n", at)
    if end < 0:
        end = len(source)
    elif end > at and source[end - 1] == "\r":
        end -= 1
    remaining = column - 1
    for offset in range(at, end):
        if remaining == 0:
            return offset
        remaining -= 2 if ord(source[offset]) > 0xffff else 1
        if remaining < 0:  # Inside a surrogate pair.
            return None
    return end if remaining == 0 else None


def validate_rows(rows, files, kind, phase, verified_sources=None):
    result = index(rows, kind)
    seen_reference_sites = set()
    for ident, row in result.items():
        f = row.get("file")
        check(f in files, f"{ident}: unknown file")
        file = files[f]
        check(row.get("phase", phase) == phase and (kind != "label" or "phase" not in row), f"{ident}: wrong phase")
        check(row.get("sha256", file["sha256"]) == file["sha256"], f"{ident}: stale file hash")
        check(row.get("repo", file["repo"]) == file["repo"], f"{ident}: wrong repo")
        check(row.get("language", file["language"]) == file["language"], f"{ident}: wrong language")
        mode = row.get("locationKind", "span")
        check(mode in {"span", "point"} and (kind != "label" or mode == "span"), f"{ident}: invalid location kind")
        s, e, a, b = (row.get(k) for k in ("start", "end", "anchorStart", "anchorEnd"))
        if s is None and e is None:
            check(kind == "prediction" and mode == "point", f"{ident}: reference raw location required")
        else:
            check(type(s) is int and type(e) is int, f"{ident}: integer raw coordinates required")
            check(0 <= s <= e <= file["length"], f"{ident}: out-of-range raw coordinates")
            check((s < e) if mode == "span" else (s == e and s < file["length"]), f"{ident}: malformed raw location")
        if a is None and b is None:
            check(kind == "prediction", f"{ident}: reference anchor required")
        else:
            check(type(a) is int and type(b) is int, f"{ident}: integer anchor coordinates required")
            check(0 <= a <= b <= file["length"], f"{ident}: out-of-range anchor coordinates")
            check((s <= a < b <= e) if mode == "span" else (a == b and a < file["length"]), f"{ident}: malformed anchor location")
        raw = row.get("raw")
        if kind == "prediction" and verified_sources is not None and isinstance(raw, dict) and raw.get("coordinateSystem") == "one-based-utf16":
            check(all(field in raw for field in ("line", "column", "anchorLine", "anchorColumn")), f"{ident}: missing raw UTF-16 coordinate fields")
            source = verified_sources[f]
            actual = utf16_point(source, raw["line"], raw["column"])
            anchor_actual = utf16_point(source, raw["anchorLine"], raw["anchorColumn"])
            check(s == actual and a == anchor_actual, f"{ident}: inconsistent raw UTF-16 projection")
        for field in ("operation", "provider", "family", "role", "evidenceTier", "reachability", "purpose", "context", "parameters", "consumer", "inclusion", "reason"):
            check(field in row, f"{ident}: missing {field}")
        check(enum(row["operation"], OPERATIONS) and enum(row["role"], ROLES) and enum(row["evidenceTier"], TIERS) and enum(row["reachability"], REACHABILITY), f"{ident}: invalid enum")
        check(token(row["provider"]) and isinstance(row["family"], str) and bool(FAMILY.fullmatch(row["family"])), f"{ident}: invalid provider/family identifier")
        check(row["inclusion"] in INCLUSION and isinstance(row["reason"], str), f"{ident}: invalid inclusion/reason")
        check(row["inclusion"] == "eligible" or bool(row["reason"].strip()), f"{ident}: noneligible row requires reason")
        check(isinstance(row["parameters"], dict) or isinstance(row["parameters"], str) and not known(row["parameters"]), f"{ident}: parameters must be public structured facts or explicit unknown")
        for field in ("purpose", "context", "consumer"):
            check(isinstance(row[field], str) and bool(row[field].strip()), f"{ident}: invalid {field}")
        declaration_file = bool(re.search(r"\.d\.[cm]?ts$", file["path"])) or file.get("role") == "declaration"
        if declaration_file:
            check(row["evidenceTier"] not in {"bound", "bound-static", "runtime-observed"} and row["reachability"] not in {"reachable", "definite"}, f"{ident}: declaration file cannot assert bound execution")
        if "negativeControl" in row:
            check(kind == "label" and type(row["negativeControl"]) is bool and (not row["negativeControl"] or row["inclusion"] == "excluded"), f"{ident}: invalid explicit negative-control annotation")
        if row["inclusion"] == "eligible":
            if kind == "label":
                check(all(known(row[k]) for k in MATCH_FIELDS), f"{ident}: eligible reference cannot have unknown match attribute")
                # The primary endpoint cannot distinguish a repeated operation-site identity;
                # duplicate label IDs with different opaque names must not inflate recall.
                identity = (f, s, e) + tuple(row[k] for k in MATCH_FIELDS)
                check(identity not in seen_reference_sites, f"{ident}: duplicate eligible reference identity")
                seen_reference_sites.add(identity)
            check(row["evidenceTier"] not in {"text", "textual", "name-only"}, f"{ident}: text/name-only row not eligible")
            if declaration_file:
                check(row["evidenceTier"] == "declaration" and row["role"] == "declaration", f"{ident}: declaration file cannot assert execution")
            if row["evidenceTier"] == "declaration":
                check(row["role"] == "declaration" and row["reachability"] not in {"reachable", "definite"}, f"{ident}: contradictory declaration")
        if kind == "prediction":
            check(file[phase] in {"parsed", "partial"} or row["inclusion"] != "eligible", f"{ident}: eligible prediction in nonparsed file")
        rec = row.get("recommendation")
        if rec is not None:
            check(isinstance(rec, dict) and rec.get("status") in {"definite", "conditional", "none", "unknown"}, f"{ident}: invalid recommendation")
            check(type(rec.get("runtimeAssumptionDisclosed", False)) is bool and type(rec.get("warranted", False)) is bool, f"{ident}: invalid recommendation booleans")
            if kind == "label":
                check(not (rec["status"] == "none" and rec.get("warranted", False)), f"{ident}: contradictory reference recommendation")
    return result


def location_match(label, pred, endpoint):
    if label["file"] != pred["file"]:
        return False
    point = pred.get("locationKind", "span") == "point"
    if endpoint == "strict":
        return label["start"] == pred["start"] and (point or label["end"] == pred["end"])
    if endpoint == "canonical":
        return pred["anchorStart"] is not None and label["anchorStart"] == pred["anchorStart"] and (point or label["anchorEnd"] == pred["anchorEnd"])
    raise Invalid("unknown endpoint")


def matched_attributes(label, pred):
    return all(known(label[k]) and label[k] == pred[k] for k in MATCH_FIELDS)


def matching(labels, predictions, endpoint, semantic=False):
    """Maximum-cardinality deterministic bipartite assignment; isolated by file."""
    labels = {k: v for k, v in labels.items() if v["inclusion"] == "eligible"}
    predictions = {k: v for k, v in predictions.items() if v["inclusion"] == "eligible"}
    byfile = defaultdict(list)
    for ident, pred in predictions.items():
        byfile[pred["file"]].append(ident)
    neighbors = {}
    for ident, label in labels.items():
        candidates = [k for k in byfile[label["file"]] if location_match(label, predictions[k], endpoint) and (semantic or matched_attributes(label, predictions[k]))]
        neighbors[ident] = sorted(candidates)
    owners = {}

    def assign(ident, seen):
        for candidate in neighbors[ident]:
            if candidate in seen:
                continue
            seen.add(candidate)
            if candidate not in owners or assign(owners[candidate], seen):
                owners[candidate] = ident
                return True
        return False

    for ident in sorted(labels, key=lambda k: (len(neighbors[k]), k)):
        assign(ident, set())
    paired = sorted((l, p) for p, l in owners.items())
    used_l = {l for l, _ in paired}
    used_p = set(owners)
    result = [{"file": labels[l]["file"], "label": l, "prediction": p} for l, p in paired]
    result.extend({"file": labels[l]["file"], "label": l, "prediction": None} for l in sorted(labels.keys() - used_l))
    result.extend({"file": predictions[p]["file"], "label": None, "prediction": p} for p in sorted(predictions.keys() - used_p))
    return sorted(result, key=lambda r: (r["file"], r["label"] or "", r["prediction"] or ""))


def ratio(n, d):
    return n / d if d else None


def rates(tp, fp, fn):
    return {"tp": tp, "fp": fp, "fn": fn, "eligible": tp + fn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn)}


def tally(rows):
    tp = sum(r["label"] is not None and r["prediction"] is not None for r in rows)
    fp = sum(r["label"] is None for r in rows)
    fn = sum(r["prediction"] is None for r in rows)
    return rates(tp, fp, fn)


def sliced(rows, labels, predictions, files, group, phase):
    groups = defaultdict(list)
    for r in rows:
        source = files[r["file"]]
        label = labels.get(r["label"])
        pred = predictions.get(r["prediction"])
        key = source[group] if group in {"repo", "language", "split"} else (label or pred)[group]
        groups[key].append(r)
    # Preserve zero-count file-based cohorts.
    if group in {"repo", "language", "split"}:
        for f in files.values():
            groups[f[group]]
    if group not in {"repo", "language", "split"}:
        for row in list(labels.values()) + list(predictions.values()):
            groups[row[group]]
    result = {}
    for key, members in sorted(groups.items()):
        m = tally(members)
        belongs = lambda row: (files[row["file"]][group] if group in {"repo", "language", "split"} else row[group]) == key
        negatives = sum(row.get("negativeControl", False) and belongs(row) for row in labels.values())
        m.update({"knownNegatives": negatives if negatives else None,
                  "knownNegativeStatus": "explicit-source-labeled" if negatives else "unmeasured-no-explicit-controls",
                  "excludedReferences": sum(row["inclusion"] == "excluded" and belongs(row) for row in labels.values()),
                  "unknown": sum(row["inclusion"] == "unknown" and belongs(row) for row in labels.values()),
                  "disputed": sum(row["inclusion"] == "disputed" and belongs(row) for row in labels.values()),
                  "abstentions": sum(row["inclusion"] == "unknown" and belongs(row) for row in predictions.values()),
                  "unavailableExpected": sum(r["label"] is not None and files[r["file"]][phase] not in {"parsed", "partial"} for r in members),
                  "unsupportedOperations": sum(row["inclusion"] == "unknown" and row["reason"].startswith("unsupported") and belongs(row) for row in labels.values())})
        if group in {"repo", "language", "split"}:
            m["files"] = sum(f[group] == key for f in files.values())
            m["unavailableFiles"] = sum(f[group] == key and f[phase] not in {"parsed", "partial"} for f in files.values())
        result[key] = m
    return result


def semantic_ambiguities(labels, predictions):
    """Disclose non-unique site-only associations, without truth optimization."""
    groups = defaultdict(list)
    pred_by_site = defaultdict(list)
    for ident, row in predictions.items():
        if row["inclusion"] == "eligible" and row["anchorStart"] is not None:
            pred_by_site[(row["file"], row["anchorStart"])].append(ident)
    for ident, row in labels.items():
        if row["inclusion"] != "eligible":
            continue
        site = row["file"], row["anchorStart"]
        for p in pred_by_site[site]:
            if location_match(row, predictions[p], "canonical"):
                groups[site].append((ident,p))
    result = []
    for (file, anchor), edges in sorted(groups.items()):
        left = Counter(l for l, _ in edges)
        right = Counter(p for _, p in edges)
        if any(n > 1 for n in left.values()) or any(n > 1 for n in right.values()):
            result.append({"file": file, "anchorStart": anchor, "labelIds": sorted(left),
                           "predictionIds": sorted(right), "possiblePairs": len(edges)})
    return result


def semantic_scores(rows, labels, predictions):
    result = {}
    for field in ("operation", "provider") + FIELDS:
        known_count = matched_count = correct = 0
        for pair in rows:
            if pair["label"] is None:
                continue
            left = labels[pair["label"]][field]
            if not known(left):
                continue
            known_count += 1
            if pair["prediction"] is not None:
                matched_count += 1
                right = predictions[pair["prediction"]][field]
                if field == "parameters" and isinstance(left, dict):
                    ok = isinstance(right, dict) and all(k in right and right[k] == v for k, v in left.items() if known(v))
                else:
                    ok = known(right) and right == left
                correct += bool(ok)
        result[field] = {"known": known_count, "matched": matched_count, "correct": correct,
                         "coverageInclusiveRate": ratio(correct, known_count), "matchedRate": ratio(correct, matched_count)}
    return result


def recommendations(rows, labels, predictions):
    counts = Counter()
    pair_by_pred = {row["prediction"]: row["label"] for row in rows if row["prediction"] is not None}
    for ident, pred in predictions.items():
        label = labels.get(pair_by_pred.get(ident))
        if not pred.get("recommendation"):
            continue
        rec = pred["recommendation"]
        status = rec["status"]
        if status in {"none", "unknown"}:
            counts["abstentions"] += 1
            continue
        counts["advice"] += 1
        ref = label.get("recommendation", {}) if label else {}
        if not ref or ref.get("status") == "unknown":
            counts["unverified"] += 1
            if status == "definite":
                counts["misleadingDefinite"] += 1
            continue
        warranted = matched_attributes(label, pred) and ref.get("warranted", False)
        assumption_needed = ref.get("status") == "conditional"
        if warranted and (not assumption_needed or status == "conditional" and rec.get("runtimeAssumptionDisclosed", False)):
            counts["warranted"] += 1
        else:
            counts["unwarranted"] += 1
            if status == "definite":
                counts["misleadingDefinite"] += 1
    return {k: counts[k] for k in ["advice", "abstentions", "unverified", "warranted", "unwarranted", "misleadingDefinite"]}


def score(manifest, label_rows, prediction_rows, phase, source_root=None):
    check(phase in {"base", "final"}, "invalid phase")
    verified_sources = {} if source_root is not None else None
    files = validate_manifest(manifest, source_root, verified_sources)
    labels = validate_rows(label_rows, files, "label", phase, verified_sources)
    predictions = validate_rows(prediction_rows, files, "prediction", phase, verified_sources)
    check(not set(labels) & set(predictions), "label/prediction IDs overlap")
    # A source-reviewed zero-label file needs an explicit reason; silence is not a census.
    for ident, f in files.items():
        check(any(r["file"] == ident for r in labels.values()) or isinstance(f.get("zeroEligibleReason"), str) and bool(f["zeroEligibleReason"].strip()), f"{ident}: absent reference census")
    strict = matching(labels, predictions, "strict")
    anchor = matching(labels, predictions, "canonical")
    sem = matching(labels, predictions, "canonical", semantic=True)
    # Strict and anchor are parallel endpoints. Report set changes, not a monotonic claim.
    strict_pairs = {(r["label"], r["prediction"]) for r in strict if r["label"] and r["prediction"]}
    anchor_pairs = {(r["label"], r["prediction"]) for r in anchor if r["label"] and r["prediction"]}
    strict_matched_labels = {l for l, _ in strict_pairs}
    duplicates = []
    mismatches = []
    for pair in strict:
        if pair["label"] is None:
            pred = predictions[pair["prediction"]]
            if any(location_match(labels[l], pred, "strict") and matched_attributes(labels[l], pred) for l in strict_matched_labels):
                duplicates.append(pair["prediction"])
        if pair["label"] is not None and pair["prediction"] is None:
            label = labels[pair["label"]]
            nearby = [p for p, v in predictions.items() if v["inclusion"] == "eligible" and location_match(label, v, "canonical")]
            mismatches.append({"label": pair["label"], "reason": "unavailable-file" if files[pair["file"]][phase] not in {"parsed", "partial"} else "wrong-attribute-or-location" if nearby else "missing-operation", "nearby": sorted(nearby)})
    slices = {key: sliced(strict, labels, predictions, files, key, phase) for key in ("repo", "language", "family", "role", "split")}
    for group, values in slices.items():
        for key, value in values.items():
            belongs = lambda row: (files[row["file"]][group] if group in {"repo", "language", "split"} else row[group]) == key
            value["duplicates"] = sum(belongs(predictions[p]) for p in duplicates)
            value["unknownDefiniteClaims"] = sum(p["inclusion"] == "eligible" and not all(known(p[k]) for k in MATCH_FIELDS) and belongs(p) for p in predictions.values())
    macro = {}
    for k, groups in slices.items():
        macro[k] = {m: ratio(sum(v[m] for v in groups.values() if v[m] is not None), sum(v[m] is not None for v in groups.values())) for m in ("precision", "recall", "f1")}
        macro[k]["groups"] = len(groups)
    leave_one_out = {repo: tally([r for r in strict if files[r["file"]]["repo"] != repo]) for repo in slices["repo"]} if len(slices["repo"]) > 1 else {}
    coverage = Counter(f[phase] for f in files.values())
    eligible_predictions = [p for p in predictions.values() if p["inclusion"] == "eligible"]
    coverage.update({"attempted": len(files), "sourceOnlyPredictions": sum(p["evidenceTier"] == "source-only" for p in eligible_predictions), "boundPredictions": sum(p["evidenceTier"] in {"bound", "bound-static"} for p in eligible_predictions),
                     "unknownReferences": sum(l["inclusion"] == "unknown" for l in labels.values()), "excludedReferences": sum(l["inclusion"] == "excluded" for l in labels.values()),
                     "disputedReferences": sum(l["inclusion"] == "disputed" for l in labels.values()), "abstentions": sum(p["inclusion"] == "unknown" for p in predictions.values()),
                     "unknownDefiniteClaims": sum(p["inclusion"] == "eligible" and not all(known(p[k]) for k in MATCH_FIELDS) for p in predictions.values()),
                     "unlocatedEligiblePredictions": sum(p["inclusion"] == "eligible" and p["start"] is None for p in predictions.values()),
                     "textOnlyPredictions": sum(p["evidenceTier"] in {"text", "textual", "name-only"} for p in predictions.values()),
                     "unavailableExpected": sum(r["label"] is not None and files[r["file"]][phase] not in {"parsed", "partial"} for r in strict)})
    return {"schemaVersion": VERSION, "phase": phase, "primary": "strict", "strict": tally(strict),
            "fileAdmission": {ident: f[phase] for ident, f in sorted(files.items())},
            "canonical": tally(anchor), "parsedPopulationStrict": tally([r for r in strict if files[r["file"]][phase] in {"parsed", "partial"}]),
            "coverage": {k: coverage[k] for k in sorted(set(coverage) | COVERAGE)},
            "semantic": semantic_scores(sem, labels, predictions),
            "semanticAmbiguities": semantic_ambiguities(labels, predictions),
            "knownNegatives": sum(row.get("negativeControl", False) for row in labels.values()) or None,
            "recommendations": recommendations(sem, labels, predictions),
            "waterfall": {"anchorOnlyPairs": sorted(anchor_pairs - strict_pairs), "strictOnlyPairs": sorted(strict_pairs - anchor_pairs), "semanticLocationPairs": tally(sem), "unmatchedReasons": mismatches, "duplicatePredictions": sorted(duplicates)},
            "slices": slices, "micro": tally(strict), "macro": macro, "leaveOneRepoOut": leave_one_out,
            "rows": {k: [dict(r, phase=phase) for r in matches] for k, matches in (("strict", strict), ("canonical", anchor), ("semanticLocation", sem))},
            "noneligibleLabels": sorted(k for k, v in labels.items() if v["inclusion"] != "eligible"),
            "noneligiblePredictions": sorted(k for k, v in predictions.items() if v["inclusion"] != "eligible"),
            "sourceVerified": source_root is not None,
            "semanticInputSha256": {k: sha(canonical(sorted(rows, key=lambda r: r["id"]))) for k, rows in (("manifest", manifest), ("labels", label_rows), ("predictions", prediction_rows))}}


def compare(base, final):
    check(base["phase"] == "base" and final["phase"] == "final", "wrong phases")
    check(base["semanticInputSha256"]["manifest"] == final["semanticInputSha256"]["manifest"] and base["semanticInputSha256"]["labels"] == final["semanticInputSha256"]["labels"], "comparison requires frozen census and manifest")
    old = base["strict"]
    new = final["strict"]
    old_correct = {r["label"] for r in base["rows"]["strict"] if r["label"] and r["prediction"]}
    new_correct = {r["label"] for r in final["rows"]["strict"] if r["label"] and r["prediction"]}
    return {"schemaVersion": VERSION, "base": old, "final": new, "errorReduction": (old["fp"] + old["fn"]) - (new["fp"] + new["fn"]),
            "relativeErrorReduction": ratio((old["fp"] + old["fn"]) - (new["fp"] + new["fn"]), old["fp"] + old["fn"]),
            "lostCorrectLabels": sorted(old_correct - new_correct), "recoveredLabels": sorted(new_correct - old_correct),
            "coverageChanged": base["fileAdmission"] != final["fileAdmission"],
            "fileAdmissionChanged": base["fileAdmission"] != final["fileAdmission"],
            "claimCoverageChanged": any(base["coverage"].get(k,0) != final["coverage"].get(k,0) for k in ("sourceOnlyPredictions","boundPredictions","abstentions","unknownDefiniteClaims","unlocatedEligiblePredictions","textOnlyPredictions")),
            "fileAdmissionTransitions": {ident: {"base": status, "final": final["fileAdmission"][ident]} for ident,status in base["fileAdmission"].items() if status != final["fileAdmission"][ident]},
            "definiteAdviceDelta": final["recommendations"]["misleadingDefinite"] - base["recommendations"]["misleadingDefinite"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    scoring = sub.add_parser("score")
    for key in ("manifest", "labels", "predictions"):
        scoring.add_argument("--" + key, required=True)
    scoring.add_argument("--phase", choices=["base", "final"], required=True)
    scoring.add_argument("--source-root")
    scoring.add_argument("--out", required=True)
    comp = sub.add_parser("compare")
    for key in ("manifest", "labels", "base-predictions", "final-predictions"):
        comp.add_argument("--" + key, required=True)
    comp.add_argument("--source-root")
    comp.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        manifest, mh = load_jsonl(args.manifest)
        labels, lh = load_jsonl(args.labels)
        if args.command == "score":
            predictions, ph = load_jsonl(args.predictions)
            report = score(manifest, labels, predictions, args.phase, args.source_root)
            report["rawInputSha256"] = {"manifest": mh, "labels": lh, "predictions": ph}
        else:
            base_rows, bh = load_jsonl(args.base_predictions)
            final_rows, fh = load_jsonl(args.final_predictions)
            report = compare(score(manifest, labels, base_rows, "base", args.source_root), score(manifest, labels, final_rows, "final", args.source_root))
            report["rawInputSha256"] = {"manifest": mh, "labels": lh, "basePredictions": bh, "finalPredictions": fh}
        Path(args.out).write_bytes(canonical(report) + b"\n")
    except (Invalid, ValueError, KeyError, TypeError, OSError, RecursionError) as error:
        print(f"benchmark-v3-score: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
