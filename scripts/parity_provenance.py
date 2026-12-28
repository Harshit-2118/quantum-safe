"""Pinned Phase 3 development-only source provenance and historical recount.

Reads only explicitly enumerated, pinned inputs. Does not import or execute a
target program, infer a repository from a path, or use external discovery.
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import stat
import unicodedata
import zipfile
from pathlib import Path
from typing import Any

SHA256 = re.compile(r"[a-f0-9]{64}\Z")
SHA1 = re.compile(r"[a-f0-9]{40}\Z")
ID = re.compile(r"R(?:0[1-9]|[12][0-9]|3[01])\Z")
EXPECTED_IDS = {f"R{i:02}" for i in range(1, 32)}
PIN = {
    "SHA256SUMS": "ffabfd4c0742278c391b32ed24f2843c0ec0fe3fcaad039cafd6a7be0e475eb0",
    "expansion.json": "871b15f6812ae4699bcef19489536fa9c26d73828bbaf2715508bea8a951674f",
    "split.json": "158f713fc5b8c7e6325ced27ac5c66ad2e2967be5200b8b7f347432ec9f450bf",
    "base.json": "c46511122f328a31b3750ce138fe65634150ed631aadd13d0172e0ec8c0c84e1",
    "source.zip": "a7a7521c74775297500afaa05378179be8d6eb7f66080d46fda60c16b6d3436d",
    "parser-kit.zip": "90cb2d51c7fef98be4cd08e72ebca51bc352fda1db9f73714c7698f3857d6d3e",
    "history/detail-v3-labels.jsonl": "b11493dea9f1670d093e762498b038de33bd8d51f82e795df6b71c27d5fbcc8b",
    "history/detail-v3-files.jsonl": "70c558c5e030d87dd56a3c40bb507a8061d8efd46c6b0301f0e7e0446b3bfeeb",
    "history/detail-jsproof-pairs.jsonl": "0f49cfe57af4f5f0d9905596a511c5db0e53dcf667e5b5f91f011a18e60d42b1",
    "history/detail-jsproof-unmatched.jsonl": "cbfe377a9216c2b75a084e1ba27bce583e3ace02d4efbe3015982d95976c7239",
}
REPOSITORY_ROOTS = {
    "django/django": "django-cache", "panva/jose": "jose-keygen",
    "auth0/node-jsonwebtoken": "jsonwebtoken-rsa", "mitmproxy/mitmproxy": "mitmproxy-certs",
    "nodejs/node": "node-crypto-workload", "psf/requests": "requests-auth",
}
LANGUAGES = {".py": "python", ".js": "javascript", ".ts": "typescript"}
DEVICE_NAMES = {"CON", "PRN", "AUX", "NUL"} | {
    f"{p}{i}" for p in ("COM", "LPT") for i in range(1, 10)
}


class ProvenanceError(ValueError):
    """A closed, source-independent input failure reason."""


def require(ok: Any, reason: str) -> None:
    if not ok:
        raise ProvenanceError(reason)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate-json-field")
        out[k] = v
    return out


def decode(data: bytes):
    def constant(_):
        raise ProvenanceError("non-finite-json")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProvenanceError("invalid-json") from exc


def safe_name(name: str) -> str:
    require(isinstance(name, str) and 0 < len(name) <= 320, "unsafe-member")
    require(not re.search(r'[\\:\x00-\x1f<>?"*|]', name), "unsafe-member")
    for segment in name.split("/"):
        require(segment and segment not in (".", "..") and not segment.startswith(" ")
                and segment == segment.rstrip(" .")
                and (not segment.startswith(".") or segment == ".gitattributes")
                and segment.split(".")[0].upper() not in DEVICE_NAMES, "unsafe-member")
    return unicodedata.normalize("NFC", name).casefold()


def read_regular(root: Path, name: str, limit: int = 128 * 1024**2) -> bytes:
    """Bounded no-link read. Handoff is expected immutable and privately staged;
    metadata checks detect normal concurrent changes, not hostile directory ABA."""
    safe_name(name)
    root = Path(root).absolute()
    require(root.resolve() == root and root.is_dir(), "unsafe-handoff-root")
    p = root
    for component in name.split("/"):
        p /= component
        info = p.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
                "linked-member")
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit and info.st_nlink == 1,
            "nonregular-or-aliased-member")
    def identity(st):
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_BINARY", 0) |
                 getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        require(identity(os.fstat(f.fileno())) == identity(info) and p.resolve() == p,
                "input-changed")
        b = f.read(limit + 1)
        require(len(b) == info.st_size and identity(os.fstat(f.fileno())) == identity(info)
                and identity(p.lstat()) == identity(info) and p.resolve() == p,
                "input-changed")
    return b


def pinned(root: Path, name: str) -> bytes:
    b = read_regular(root, name)
    require(sha(b) == PIN[name], "stale-pinned-input")
    return b


def checksum_index(root: Path) -> dict[str, str]:
    rows = pinned(root, "SHA256SUMS").decode("ascii").splitlines()
    names = set()
    files = {}
    for row in rows:
        digest, name = row.split("  ", 1)
        key = safe_name(name)
        require(SHA256.fullmatch(digest) and key not in names, "invalid-checksum-index")
        names.add(key)
        files[name] = digest
    require(all(files.get(k) == v for k, v in PIN.items() if k != "SHA256SUMS"),
            "inconsistent-pin-set")
    return files


def verify_handoff(root: Path) -> dict:
    files = checksum_index(root)
    for n, digest in files.items():
        require(sha(read_regular(root, n)) == digest, "checksum-mismatch")
    # Verify the staged source archive against the original base manifest,
    # independent of tools/parity.py, using already pinned archive/base bytes.
    base = decode(pinned(root, "base.json"))
    manifest = base["files"]
    import io
    with zipfile.ZipFile(io.BytesIO(pinned(root, "source.zip"))) as z:
        seen = set()
        observed = {}
        infos = z.infolist()
        require(len(infos) <= 5000 and sum(i.file_size for i in infos) <= 128 * 1024**2,
                "archive-budget")
        for item in infos:
            key = safe_name(item.filename)
            require(key not in seen and item.file_size <= 24 * 1024**2 and
                    not item.flag_bits & 1 and stat.S_IFMT(item.external_attr >> 16) in
                    (0, stat.S_IFREG), "invalid-archive-member")
            seen.add(key)
            observed[item.filename] = sha(z.read(item))
    require(observed == manifest and len(observed) == 1150, "base-mismatch")
    return {"version": 1, "checksumMembers": len(files), "scopedFiles": len(observed),
            "baseCommit": base["commit"], "baseTree": sha(json.dumps(
                observed, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()),
            "checksumSha256": PIN["SHA256SUMS"]}


def line_endings(text: str) -> dict:
    crlf = text.count("\r\n")
    return {"crlf": crlf, "lf": text.count("\n") - crlf,
            "bareCr": text.count("\r") - crlf,
            "otherBreak": sum(text.count(c) for c in ("\x0b", "\x0c", "\x85", "\u2028", "\u2029")),
            "astral": sum(ord(c) > 0xFFFF for c in text)}


def coordinate(text: str, line: int, column: int) -> int:
    """Convert 1-based LF/CRLF UTF-16 point to 0-based Unicode code point.
    Refuse points in a surrogate pair, inside the line ending or out of range.
    Bare CR and unsupported line separators are explicit incomparable cases.
    """
    require(type(line) is int and type(column) is int and line > 0 and column > 0,
            "invalid-coordinate")
    ledger = line_endings(text)
    require(not ledger["bareCr"] and not ledger["otherBreak"], "unsupported-line-ending")
    lines = text.split("\n")
    require(line <= len(lines), "line-outside-source")
    base = sum(len(s) + 1 for s in lines[:line - 1])
    s = lines[line - 1]
    if s.endswith("\r"):
        s = s[:-1]
    units = 0
    for i, ch in enumerate(s):
        if units == column - 1:
            return base + i
        units += 2 if ord(ch) > 0xFFFF else 1
        require(units <= column - 1, "split-surrogate")
    require(units == column - 1, "column-outside-source")
    return base + len(s)


def _validate_rows(rows, split_rows, checksums, root: Path) -> list[dict]:
    """Validate structure then read only pinned expansion members."""
    require(isinstance(rows, list) and isinstance(split_rows, list), "invalid-manifest")
    allowed = {"id", "path", "repo", "commit", "blob", "sha256", "role", "license"}
    splits = {}
    for s in split_rows:
        require(type(s) is dict and set(s) == {"id", "repo", "sha256", "split"}
                and isinstance(s["id"], str) and ID.fullmatch(s["id"])
                and s["id"] not in splits and s["split"] in ("repair", "replication"),
                "invalid-split-row")
        splits[s["id"]] = s
    require(set(splits) == EXPECTED_IDS, "split-membership-mismatch")
    ids, paths, hashes, repos = set(), set(), set(), collections.defaultdict(set)
    manifests, used_licenses = [], set()
    for r in rows:
        require(type(r) is dict and set(r) == allowed and all(isinstance(v, str) for v in r.values()),
                "invalid-manifest-row")
        ident, path, repo = r["id"], r["path"], r["repo"]
        require(ID.fullmatch(ident) and ident not in ids, "duplicate-or-invalid-id")
        key = safe_name(path)
        require(key not in paths and r["sha256"] not in hashes, "duplicate-source-identity")
        require(repo in REPOSITORY_ROOTS, "unknown-repository")
        prefix = f"expansion/{REPOSITORY_ROOTS[repo]}/"
        lang = LANGUAGES.get(Path(path).suffix)
        require(path.startswith(prefix) and lang and
                r["role"] == ("declaration" if path.endswith(".d.ts") else "source"),
                "path-role-language-mismatch")
        require(r["license"] == prefix + "LICENSE" and r["license"] in checksums,
                "license-reference-mismatch")
        require(SHA1.fullmatch(r["commit"]) and SHA1.fullmatch(r["blob"]) and
                SHA256.fullmatch(r["sha256"]) and checksums.get(path) == r["sha256"],
                "source-provenance-invalid")
        require(splits[ident]["repo"] == repo and splits[ident]["sha256"] == r["sha256"],
                "split-provenance-mismatch")
        ids.add(ident); paths.add(key); hashes.add(r["sha256"]); repos[repo].add(r["commit"])
        used_licenses.add(r["license"])
        manifests.append((r, lang))
    require(ids == EXPECTED_IDS and all(len(v) == 1 for v in repos.values()) and
            set(repos) == set(REPOSITORY_ROOTS), "manifest-membership-mismatch")
    supplied = {name for name in checksums if name.startswith("expansion/")}
    require(supplied == {r["path"] for r, _ in manifests} | used_licenses,
            "unrecognized-expansion-input")
    licenses = {}
    for name in sorted(used_licenses):
        b = read_regular(root, name, 1024 * 1024)
        require(bool(b.strip()) and sha(b) == checksums[name], "license-content-mismatch")
        licenses[name] = sha(b)
    out = []
    for r, lang in manifests:
        b = read_regular(root, r["path"], 1024 * 1024)
        require(sha(b) == r["sha256"] and hashlib.sha1(
            b"blob " + str(len(b)).encode("ascii") + b"\0" + b).hexdigest() == r["blob"],
            "source-digest-or-blob-mismatch")
        text = b.decode("utf-8", errors="strict")
        out.append({**r, "split": splits[r["id"]]["split"], "language": lang,
                    "bytes": len(b), "codepoints": len(text), "lineEndings": line_endings(text),
                    "licenseSha256": licenses[r["license"]]})
    return sorted(out, key=lambda r: r["id"])


def validate_manifest(handoff: Path) -> list[dict]:
    root = Path(handoff)
    return _validate_rows(decode(pinned(root, "expansion.json")),
                          decode(pinned(root, "split.json")), checksum_index(root), root)


def verify_receipt_source(manifest, file_id, source_sha256, byte_count):
    """Verify one receipt's admission identity, independent of result counts."""
    lookup = {r["id"]: r for r in manifest}
    require(type(byte_count) is int and file_id in lookup and
            lookup[file_id]["sha256"] == source_sha256 and
            lookup[file_id]["bytes"] == byte_count, "stale-receipt-source")


def _jsonl(root, name):
    return [decode(line) for line in pinned(root, name).splitlines() if line]


def _counts(rows):
    tp = sum(bool(r["prediction"] and r["label"]) for r in rows)
    fp = sum(bool(r["prediction"] and not r["label"]) for r in rows)
    fn = sum(bool(r["label"] and not r["prediction"]) for r in rows)
    return {"tp": tp, "fp": fp, "fn": fn, "eligible": tp+fn,
            "recall": tp / (tp + fn) if tp + fn else None,
            "precision": tp / (tp + fp) if tp + fp and tp + fn else None}


def historical_recount(handoff: Path, manifest=None) -> dict:
    """Recompute historical receipt counts only; no claim of fresh scorer execution."""
    root = Path(handoff)
    manifest = validate_manifest(root) if manifest is None else manifest
    files = {r["id"]: r for r in manifest}
    labels = _jsonl(root, "history/detail-v3-labels.jsonl")
    statuses = _jsonl(root, "history/detail-v3-files.jsonl")
    pairs = _jsonl(root, "history/detail-jsproof-pairs.jsonl")
    reasons = _jsonl(root, "history/detail-jsproof-unmatched.jsonl")
    lookup = {}
    geoms = set()
    for r in labels:
        f = files[r["file"]]
        require(r["id"] not in lookup and r["inclusion"] in ("eligible", "unknown", "excluded"),
                "invalid-label-id-or-class")
        geom = (r["file"], r["start"], r["end"], r["operation"], r["role"], r["family"])
        require(geom not in geoms, "duplicate-label-geometry")
        geoms.add(geom)
        require(r["provenance"] == {k: f[k] for k in ("repo", "commit", "blob", "sha256")}
                and 0 <= r["start"] <= r["anchorStart"] < r["anchorEnd"] <= r["end"] <= f["codepoints"]
                and (f["role"] != "declaration" or r["inclusion"] == "excluded"), "label-identity-mismatch")
        lookup[r["id"]] = r
    st = {}
    for row in statuses:
        ident = row["id"]
        f = files[ident]
        require(ident not in st and all(row[k] == f[k] for k in
                ("path", "repo", "role", "sha256", "split", "language")) and
                row["length"] == f["codepoints"], "historical-file-identity-mismatch")
        st[ident] = row
    require(set(st) == set(files), "missing-historical-file")
    eligible = {k for k, v in lookup.items() if v["inclusion"] == "eligible"}
    groups = collections.defaultdict(list)
    for r in pairs:
        require(r["endpoint"] in ("strict", "canonical") and r["mode"] in ("isolated", "project")
                and r["phase"] in ("base", "final") and r["file"] in files
                and r["split"] == files[r["file"]]["split"] and bool(r["label"] or r["prediction"]),
                "historical-pair-mismatch")
        if r["label"]:
            require(r["label"] in eligible and lookup[r["label"]]["file"] == r["file"],
                    "historical-label-mismatch")
        groups[r["phase"], r["mode"], r["endpoint"]].append(r)
    rows_out = []
    reason_index = collections.defaultdict(dict)
    for reason in reasons:
        k = reason["phase"], reason["mode"]
        key = reason["file"], reason["prediction"]
        require(key not in reason_index[k] and reason["split"] == files[reason["file"]]["split"]
                and reason["semanticFalsePositive"] == "not-proven-by-matching-disagreement",
                "historical-disagreement-mismatch")
        reason_index[k][key] = reason["reason"]
    for (phase, mode, endpoint), rr in sorted(groups.items()):
        labs = [r["label"] for r in rr if r["label"]]
        preds = [(r["file"], r["prediction"]) for r in rr if r["prediction"]]
        require(len(labs) == len(set(labs)) and set(labs) == eligible and len(preds) == len(set(preds)),
                "historical-single-use-mismatch")
        dims = {}
        for dim in ("repo", "split", "language"):
            dims[dim] = {v: _counts([r for r in rr if files[r["file"]][dim] == v])
                         for v in sorted({f[dim] for f in files.values()})}
        status_groups = {status: _counts([r for r in rr if st[r["file"]][phase] == status])
                         for status in ("complete", "partial", "unavailable")}
        status_file_counts = {status: sum(r[phase] == status for r in st.values())
                              for status in status_groups}
        if endpoint == "strict":
            unmatched = {(r["file"], r["prediction"]) for r in rr if r["prediction"] and not r["label"]}
            require(unmatched == set(reason_index[phase, mode]), "historical-unmatched-coverage-mismatch")
        recalls = [v["recall"] for v in dims["repo"].values() if v["recall"] is not None]
        rows_out.append({"phase": phase, "mode": mode, "endpoint": endpoint,
                         "counts": _counts(rr), "dimensions": dims, "status": status_groups,
                         "statusFiles": status_file_counts,
                         "repositoryMacroRecall": {"value": sum(recalls)/len(recalls) if recalls else None,
                                                   "weight": "equal-per-repository-with-eligible-labels", "n": len(recalls)},
                         "unmatchedReasons": dict(sorted(collections.Counter(
                             reason_index[phase, mode].values()).items())) if endpoint == "strict" else None})
    return {"version": 1, "evidence": "historical-receipt-recount-not-fresh",
            "population": dict(collections.Counter(r["inclusion"] for r in labels)),
            "languagePopulation": {v: dict(collections.Counter(r["inclusion"] for r in labels
                if files[r["file"]]["language"] == v)) for v in sorted(LANGUAGES.values())},
            "rows": rows_out,
            "warnings": ["exposed-development-material", "not-human-confirmed-errors",
                         "only-historical-optional-inventory-projection-not-default-scan",
                         "partial-project-observation-even-when-parser-parsed"]}


def runtime_manifest(runtime: Path) -> dict:
    """Observe the scanner-owned dependency kit and host runtimes, not target packages."""
    import platform
    import shutil
    import subprocess
    runtime = Path(runtime).absolute()
    version = "unavailable"
    executable = shutil.which("node")
    if executable:
        env = {"PATH": os.defpath}
        if os.name == "nt" and "SystemRoot" in os.environ:
            env["SystemRoot"] = os.environ["SystemRoot"]
        try:
            child = subprocess.run([executable, "--version"], text=True, capture_output=True,
                                   timeout=10, check=True, env=env)
            version = child.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    require(version == "unavailable" or re.fullmatch(r"v\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?", version),
            "unrecognized-runtime-version")
    deps = {}
    for name in ("typescript", "ajv", "tsx", "next", "react"):
        relative = f"node_modules/{name}/package.json"
        try:
            b = read_regular(runtime, relative, 1024 * 1024)
        except FileNotFoundError:
            deps[name] = {"status": "not-present-in-explicit-runtime"}
            continue
        d = decode(b)
        require(d.get("name") == name and isinstance(d.get("version"), str) and
                re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?", d["version"]),
                "invalid-runtime-package")
        deps[name] = {"status": "manifest-observed", "version": d["version"], "manifestSha256": sha(b)}
    return {"version": 1, "node": version, "python": platform.python_version(),
            "os": platform.system(), "architecture": platform.machine(),
            "dependencies": deps, "kitArchiveSha256": PIN["parser-kit.zip"],
            "limitation": "manifest-version-observation-not-installed-framework-validation"}


# These exact source witnesses are portable static contract checks; they do not
# certify actual runtime coverage. A fresh receipt may separately establish
# observed behavior for a selected lane, but never upgrades another lane.
def _contract(cid, command, admission, languages, coordinates, collector,
              semantics, status, unavailable, relation, witnesses):
    return {"id": cid, "command": command, "admission": admission, "languages": languages,
            "coordinates": coordinates, "collector": collector, "evidenceSemantics": semantics,
            "fileStatus": status, "unavailableCase": unavailable, "siteComparison": relation,
            "verification": "contract-inspected", "witnesses": witnesses}


CONTRACTS = [
    _contract("scan-auto-text", "npm run scan -- <staged-root>", "recursive root with exclusions", ["python-regex", "javascript", "typescript", "other-regex"],
              "human-readable 1-based UTF-16 line/column; not structured", "scripts/cli.ts -> scanTextWithCoverage, annotateJavaScriptProject",
              "rule occurrences; text references are not invocations", "complete within reported scope or incomplete; exits 0/1/2",
              "omitted path/line, unsupported syntax, missing parser; text-only is not bound", "text-display-only",
              {"scripts/cli.ts": ['format: { type: "string", default: "text" }', 'const rendered = values.format === "json"']}),
    _contract("scan-auto-json", "npm run scan -- <staged-root> --format json", "recursive root with exclusions", ["python-regex", "javascript", "typescript", "other-regex"],
              "inventory 1.13 one-based UTF-16 line/column; selected dataFlow evidence", "scripts/cli.ts -> scanTextWithCoverage; identifyFindings",
              "rule occurrence with source/metadata evidence scope; not automatic proof of call or provider", "coverage skipped/longLines/errors; summary.incomplete; exits 0/1/2",
              "dist/dependencies excluded; no Python AST unless enabled; metadata-only scope cannot recover site", "selected comparable attributes only",
              {"package.json": ['"scan": "tsx scripts/cli.ts"'], "scripts/cli.ts": ['schemaVersion: "1.13"', 'Python files receive regex-only inventory unless --python-syntax is enabled.', 'sourceContext:item.sourceContext, dataFlow:item.dataFlow']}),
    _contract("scan-python-syntax", "npm run scan -- <staged-root> --format json --python-syntax <trusted-python>", "recursive root; explicit parser only", ["python", "javascript", "typescript"],
              "inventory point and optional finite binding evidence", "annotatePython / annotatePythonProject; regex inventory retained",
              "bounded source flow; interpreter parses source; not runtime import", "syntaxAnalysis.files and pythonProject status; incomplete on unsupported flow",
              "explicit parser missing or unavailable, fallback, project budget or line-break mismatch", "selected comparable attributes only",
              {"scripts/cli.ts": ['--python-syntax <exe>', 'await annotatePythonProject(', 'Python control-flow coverage is incomplete']}),
    _contract("scan-js-ts-project", "npm run scan -- <staged-root> --format json", "recursive admitted JS/TS set; automatic project binding", ["javascript", "typescript"],
              "inventory point and selected JS dataFlow", "annotateJavaScriptProject", "bounded Node API, helper/module evidence; no target execution",
              "64-file/4MiB aggregate and 1MiB per-file context caps; incomplete may still report regex",
              "project-size-limit, missing scope, declaration and unsupported API not equivalent to invocation", "selected comparable attributes only",
              {"scripts/cli.ts": ['javascriptSources.length>=64 || size>1024*1024 || javascriptBytes+size>4*1024*1024', 'const project=annotateJavaScriptProject(javascriptSources,javascriptLimit)']}),
    _contract("scan-explicit-exclusion", "npm run scan -- <staged-root> --format json --exclude <name-or-path>", "recursive but explicit additional name/path exclusion", ["recognized"],
              "same local inventory as scan", "scripts/cli.ts exclusion path", "excluded input is unobserved, not zero crypto", "coverage skipped plus summary; found-site counts do not cover excluded source",
              "no site coordinate for skipped source", "incomparable on omitted scope",
              {"scripts/cli.ts": ['--exclude <name-or-path>', 'defaultExclusions: [...EXCLUDED].sort()']}),
    _contract("scan-restricted", "npm run scan -- <staged-root> --format json --redact", "same scan admission; separate export", ["recognized"],
              "redacted 1.0 report-local ordinals, no source positions", "redactReport", "closed counts and review/assessment/action enums; no source identity",
              "retains coverage/exit semantics", "site/family provenance absent; cannot restore source positions", "structurally incompatible for site matching",
              {"scripts/cli.ts": ['values.redact ? redactReport(report) : report', '--redact requires JSON'],
               "docs/REPORTS_AND_ACTIONS.md": ['separate `quantumsafe-redacted` 1.0 format']}),
    _contract("scan-static-tls", "npm run scan -- <staged-root> --format json --source-tls [--python-syntax <trusted-python>]", "recursive bounded static TLS source input", ["python", "javascript", "typescript"],
              "bounded private/static TLS evidence coordinates", "analyzeJavaScriptTls and Python source TLS", "static configuration evidence; not TLS connection/probe",
              "sourceTls.coverage explicit partial/not-inspected reasons", "unsupported parser and graph admissions; no runtime protection claim", "not ordinary algorithm site endpoint",
              {"scripts/cli.ts": ['--source-tls            Bounded static TLS configuration (no connections)', 'if (tlsPythonEncountered && !values["python-syntax"]) pyReasons.add("parser-not-enabled")']}),
    _contract("scan-static-tls-project", "npm run scan -- <staged-root> --format json --source-tls --source-tls-project", "recursive admitted bounded TLS graph", ["python", "javascript", "typescript"],
              "bounded static source pair/provider site geometry", "TlsProjectGraph / sourceTls", "admitted supported local relationship only",
              "separate mode/project coverage", "graph budget or unresolved edges", "not ordinary algorithm site endpoint",
              {"scripts/cli.ts": ['--source-tls-project    Follow supported local imports', 'new TlsProjectGraph(']}),
    _contract("scan-runtime", "npm run scan -- <staged-root> --python <executable> --environment-id <label>", "explicit local interpreter runtime collection", ["python-runtime"],
              "runtime/dependency records, not source invocation geometry", "collectPython", "observed for labelled environment, deployed distinct",
              "runtimeError/snapshot errors", "not authorized in parity command; target environment unknown", "structurally incompatible",
              {"scripts/cli.ts": ['--python <executable>   Explicitly collect that local Python runtime', 'runtimeStatus: pythonRuntime ? "observed for labelled environment"']}),
    _contract("scan-live-tls", "npm run scan -- <staged-root> --tls <https-origin>", "explicit endpoint probe, excluded from offline parity", ["network-runtime"],
              "endpoint/time evidence, not source site", "probeTLS", "negotiated protection only for validated scope",
              "tls probes and TLS incomplete", "no network/probe authorized", "structurally incompatible",
              {"scripts/cli.ts": ['--tls <https-origin>    Probe this endpoint', 'verifiedHybridKeyExchange: isVerifiedHybridProbe']}),
    _contract("source-isolated", "npm run source-inventory -- --root <staged-root> --file <relative> [--python <trusted-python>] --mode isolated", "explicit files only", ["python", "javascript", "typescript"],
              "v1 zero-based half-open codepoint operation and selector", "collectRecoveryFacts",
              "source-only lexical fact, not installed/callable or executed; declarations execution-negative", "parsed/partial/rejected/unsupported/unavailable; exit 2 can carry facts",
              "missing Python/TypeScript, unsupported extension, opaque binding, rejected file", "operation/family/provider where explicit",
              {"package.json": ['"source-inventory": "node scripts/recovery-inventory.mjs"'],
               "scripts/recovery-inventory.mjs": ["mode:{type:'string',default:'isolated'}", "explicit-files-required", "report=await collectRecoveryFacts"],
               "src/lib/recovery-inventory.mjs": ["status:'parsed',reasons:['declaration-only-no-execution']"]}),
    _contract("source-project", "npm run source-inventory -- --root <staged-root> --file <relative> [--file <relative> ...] --mode project [--python <trusted-python>]", "explicit admitted file graph; no recursive discovery", ["python", "javascript", "typescript"],
              "v1 half-open codepoint spans", "collectRecoveryFacts", "bounded source facts, not authenticated cross-file authority",
              "parsed upgraded only to partial in project mode; exit 2", "unsupported/omitted edges remain partial", "operation/family/provider where explicit",
              {"scripts/recovery-inventory.mjs": ["multiple:true", "RECOVERY_LIMITS.files"],
               "src/lib/recovery-inventory.mjs": ["mode==='project'&&checked.status==='parsed'", "'project-cross-file-authority-bounded'"]}),
    _contract("source-precision", "npm run source-inventory -- --root <staged-root> --file <relative> --precision [--mode isolated|project]", "explicit source only", ["python", "javascript", "typescript"],
              "v2 codepoint, UTF-8 byte, UTF-16 codeunit, LF/CRLF coordinates", "collectPrecisionFacts",
              "separate lexical/canonical provider/family/operation; runtime ownership not established",
              "bounded file statuses; no authority by aliasing", "missing parser/canonical mapping remains unresolved", "v2 separate attribute endpoint",
              {"scripts/recovery-inventory.mjs": ["report=await collectPrecisionFacts"],
               "docs/source-precision-v2.md": ["runtimeOwnership:", "half-open codepoint offsets", "UTF-16-code-unit"]}),
    _contract("source-authority", "npm run source-inventory -- --root <staged-root> --file <relative> --authority [--authority-manifest <manifest>] [--mode isolated|project]", "explicit source only; optional byte enrollment", ["python", "javascript", "typescript"],
              "v3 precision coordinates plus proof fields", "collectAuthorityFacts -> precision",
              "lexical qualification or unresolved, authenticatedAuthority not-established", "precision file status, explicit qualification/invalidation",
              "opaque origin, unsupported binding, missing parser, invalid enrollment", "no authentication or invocation by projection alone",
              {"scripts/recovery-inventory.mjs": ["report=await collectAuthorityFacts"],
               "src/lib/recovery-authority.mjs": ["scope:'local-source-authority'", "authenticatedAuthority:'not-established'"]}),
    _contract("source-config-proof", "npm run source-inventory -- --root <staged-root> --file <relative> --config-proof [--config-manifest <manifest>] [--mode isolated|project]", "explicit JS/TS only; optional byte enrollment", ["javascript", "typescript"],
              "v1 operation/selector/configuration half-open codepoint intervals", "collectConfigurationProof",
              "finite category/operation/relation/basis/completeness; no literal value or enforcement", "parsed/partial/rejected/unavailable/unsupported",
              "Python unsupported; declaration-only facts absent; opaque configuration partial", "structurally incompatible as legacy finding totals",
              {"scripts/recovery-inventory.mjs": ["report=await collectConfigurationProof", "'exclusive-export-mode'"],
               "src/lib/configproof-report.mjs": ["scope:'local-configuration-proof'", "authenticatedAuthority:'not-established',runtime:'not-established'", "unsupported-language"]}),
    _contract("source-restricted-v1", "npm run source-inventory -- --root <staged-root> --file <relative> --redact", "same explicit v1 admission; redacted output", ["python", "javascript", "typescript"],
              "no paths/digests/IDs/positions; closed group counts", "restrictRecoveryReport", "finite closed source-only inventory groups", "file count and status histogram",
              "individual site unlocatable by design", "structurally incompatible for site matching",
              {"scripts/recovery-inventory.mjs": ["if(v.redact)report=restrictRecoveryReport(report)"], "src/lib/recovery-inventory.mjs": ["scope:'restricted-source-only'"]}),
    _contract("source-restricted-v2", "npm run source-inventory -- --root <staged-root> --file <relative> --precision --redact", "same precision admission", ["python", "javascript", "typescript"],
              "closed aggregate groups, no geometry", "restrictPrecisionReport", "lexical/canonical aggregate fields only", "status histogram",
              "no individual source identity by design", "structurally incompatible",
              {"scripts/recovery-inventory.mjs": ["if(v.redact)report=restrictPrecisionReport(report)"]}),
    _contract("source-restricted-v3", "npm run source-inventory -- --root <staged-root> --file <relative> --authority --redact", "same authority admission", ["python", "javascript", "typescript"],
              "closed aggregate proof groups, no geometry", "restrictAuthorityReport", "qualification/invalidation counts, no authenticated authority", "precision aggregates and qualification counts",
              "no individual source identity by design", "structurally incompatible",
              {"scripts/recovery-inventory.mjs": ["if(v.redact)report=restrictAuthorityReport(report)"], "src/lib/recovery-authority.mjs": ["scope:'restricted-source-authority'"]}),
    _contract("source-restricted-config", "npm run source-inventory -- --root <staged-root> --file <relative> --config-proof --redact", "same JS/TS configuration admission", ["javascript", "typescript"],
              "no geometry, finite category/roles groups", "restrictConfigurationProof", "aggregate syntax-only categories", "statuses histogram",
              "individual source not comparable", "structurally incompatible",
              {"scripts/recovery-inventory.mjs": ["if(v.redact)report=restrictConfigurationProof(report)"], "src/lib/configproof-report.mjs": ["scope:'restricted-configuration-proof'"]}),
    _contract("source-graph", "npm run source-inventory -- --root <staged-root> --file <relative> --graph", "explicit source, graph export", ["python", "javascript", "typescript"],
              "operation IDs and geometry in file-local graph", "makeRecoveryGraph", "source-only graph, not native-CBOM and no runtime edges", "file status follows v1",
              "unsupported relationships absent", "separate structure; not native CBOM or default inventory",
              {"scripts/recovery-inventory.mjs": ["else if(v.graph)report=makeRecoveryGraph(report)"], "src/lib/recovery-inventory.mjs": ["interop:'not-native-cbom'"]}),
    _contract("source-compare", "npm run source-inventory -- --compare <before-restricted> --compare <after-restricted>", "two canonical restricted v1 reports, no source", ["aggregate"],
              "no coordinates", "compareRecoveryReports", "count change only, no security direction", "comparable coverage only for complete matching file count",
              "different mode or incompatible report rejected", "not a site endpoint",
              {"scripts/recovery-inventory.mjs": ["report=compareRecoveryReports(...docs)"], "src/lib/recovery-inventory.mjs": ["direction:'not-a-security-assessment'", "before.mode!==after.mode"]}),
    _contract("web-paste", "POST /api (multipart text only)", "bounded multipart paste, no file parser", ["regex-text"],
              "one-based finding line/column, coverage input ordinal", "scanAdmittedUpload -> scanTextWithCoverage", "text rule occurrence only",
              "web coverage 1.0 mode regex-only, partial/no grade as needed", "line limit, malformed/oversize/resource admission rejection; framework execution unverified",
              "structurally different from source-only", {"src/app/api/route.ts": ["createUploadHandler(scanAdmittedUpload)"], "src/lib/web-upload-scan.ts": ['let mode: WebScanCoverageEntry["mode"] = "regex-only"']}),
    _contract("web-upload", "POST /api (multipart files)", "bounded multipart upload, per-input syntax where supported", ["javascript", "typescript", "other-regex"],
              "finding point; no CLI root-based site identity equivalence", "scanAdmittedUpload -> annotateSource",
              "per-file syntax or regex fallback; not project binding", "web coverage 1.0 per-input syntax/syntax-fallback/unscanned",
              "framework or syntax parser missing, unsupported language or admission limits", "structurally different from full CLI/project",
              {"src/lib/web-upload-scan.ts": ['if (input === "upload")', 'mode = "syntax-fallback"', "const annotated = annotateSource(content, fileName, findings)"]}),
    _contract("web-score", "completed web scan readiness via aggregateResults", "validated complete Web result; no separate npm scan score", ["aggregate"],
              "no source positions, weighted composite", "aggregateResults / quantum-score", "heuristic readiness on scored patterns; no PQC text mention credit",
              "partial coverage readiness null", "score not evaluable as accuracy; no installed framework assumption",
              "structurally incompatible for site matching", {"src/lib/web-upload-scan.ts": ['coverage.status === "complete"', "readiness: null, coverage"],
               "src/lib/quantum-score.ts": ["weighted composite", "never establish active use or earn credit"]}),
    _contract("web-cbom", "web UI CBOM export (current result)", "current web result passed to buildCbom", ["aggregate"],
              "CycloneDX 1.6 cryptographic asset groups; not invocation geometry", "src/lib/export-formats.ts buildCbom",
              "bundled recognized assets; no unbound source-inventory graph promotion", "inherits observed web result scope",
              "no source evidence authority or installed web stack", "structurally incompatible", {"src/lib/export-formats.ts": ["export function buildCbom", 'bomFormat: "CycloneDX"'],
               "src/app/page.tsx": ["scanSession.withCurrentResult(result, exportAsCBOM)"]}),
    _contract("scan-review-import", "npm run scan -- <staged-root> --reviews <file>", "explicit private decision file; scoped local project identity", ["recognized"],
              "finding ID/evidence hash, not provider or call span", "loadReviews / resolveFindingReview",
              "operator decisions can be stale/metadata-only, not runtime proof", "unmatched/stale retained; records not all authoritative",
              "stale evidence, project mismatch and metadata scope cannot transfer approval", "not label matching",
              {"scripts/cli.ts": ["const reviews = await loadReviews(reviewInput, projectIdentity)", "reviewRecords: { unmatched:"], "src/lib/cli-evidence.ts": ["export function resolveFindingReview", 'type EvidenceScope = "source-bound" | "metadata-only"']}),
    _contract("scan-review-export", "npm run scan -- <staged-root> --export-reviews <new-file>", "explicit private destination new file only", ["recognized"],
              "finding ID/evidence hash", "writePrivateArtifact", "unreviewed template and prior history",
              "new file only, restricted export incompatible", "existing output, redacted or aliased destination rejected", "not label matching",
              {"scripts/cli.ts": ['decision: "unreviewed"', 'writePrivateArtifact(reviewOutput', '{ policy: "create-only" }']}),
]


def contract_matrix(candidate: Path) -> list[dict]:
    result = []
    cache = {}
    for row in CONTRACTS:
        witnesses = []
        for filename, needles in row["witnesses"].items():
            if filename not in cache:
                b = read_regular(Path(candidate), filename, 8 * 1024**2)
                cache[filename] = b.decode("utf-8"), sha(b)
            text, digest = cache[filename]
            for needle in needles:
                require(needle in text, f"contract-witness-mismatch:{row['id']}:{filename}")
            witnesses.append({"path": filename, "sha256": digest,
                              "lines": [text.count("\n", 0, text.index(n)) + 1 for n in needles]})
        result.append({**row, "witnesses": witnesses})
    return result
