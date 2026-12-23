"""Run the tracked analyzer on inert Python source strings, never on Python imports of fixtures."""
import argparse
import ast
import base64
import csv
import hashlib
import json
from pathlib import Path
import re
import runpy

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = "scripts/fixtures/python-aes-cases.json"
CONTROL_COUNT = 18


def measure(analyzer, case):
    sources = dict(case["sources"])
    if "large_neutral_prefix_lines" in case:
        sources["fixture.py"] = "x = 0\n" * case["large_neutral_prefix_lines"] + sources["fixture.py"]
    if len(sources) > 1:
        result = analyzer["ProjectFlow"](sources).analyze()
    else:
        source = sources["fixture.py"]
        result = analyzer["analyze_flow"](ast.parse(source), source, "fixture.py")
    calls = [call for call in result["calls"]
             if "aes" in call or re.search(r"\bAES(?:-GCM)?\b", call.get("algorithm", ""))]
    structured = [call for call in calls if "aes" in call]
    entries = [call["aes"] for call in structured]
    operations = [entry for entry in entries if entry.get("role") in ("encrypt", "decrypt", "update")
                  and entry.get("direction") in ("encrypt", "decrypt")]
    diagnostics = result.get("skippedCalls", {})
    if isinstance(diagnostics, dict):
        diag_count = sum(value for value in diagnostics.values() if type(value) is int)
    else:
        diag_count = len(diagnostics)
    counts = {"legacy_aes": len(calls) - len(entries), "structured": len(entries), "operations": len(operations),
              "diagnostics": diag_count, "unresolved": result.get("unresolvedCalls", 0),
              "project_issues": len(result.get("issues", [])), "limit": bool(result.get("limitReached"))}
    return counts, entries, structured, operations


def check(case, counts, entries, structured, operations):
    """Check positive evidence independently from negative and unresolved expectations."""
    misses = []

    def require(condition, label):
        if not condition:
            misses.append(label)

    def has(**properties):
        return any(all(entry.get(key) == value for key, value in properties.items()) for entry in entries)

    def reason(code):
        return any(code in entry.get("reasons", []) for entry in entries)

    def direction(name):
        return sum(entry.get("direction") == name for entry in operations)

    cid = case["id"].removeprefix("AES-")
    for call in structured:
        offset = call.get("start", {})
        require(offset.get("line", 0) >= 1 and offset.get("column", -1) >= 0, "valid evidence coordinates")
    serialized = json.dumps(structured)
    for sentinel in ("FIXTURE_ONLY_KEY", "FIXTURE_IV!!", "C4N4RY_SECRETKEY", "C4N4RY_NONCE",
                     "C4N4RY_PLAINTEXT", "C4N4RY_AAD"):
        material = sentinel.encode("ascii")
        forbidden = (sentinel, material.hex(), base64.b64encode(material).decode("ascii"),
                     hashlib.sha256(material).hexdigest())
        require(not any(value in serialized for value in forbidden), "private fixture material absent")

    if cid in {"01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12",
               "13", "14", "15", "20", "21"}:
        modes = {**dict.fromkeys(("01", "02"), "ECB"), **dict.fromkeys(("03", "04", "05"), "CBC"),
                 **dict.fromkeys(("06", "07", "08"), "CTR"), "21": "unsupported"}
        mode = modes.get(cid, "GCM")
        classic = {"01", "03", "06", "09", "10", "11", "12", "20"}
        require(has(provider="cryptography" if cid in classic else "pycryptodome", mode=mode), "bound provider and mode")
    if cid in {"02", "07", "09", "13", "20", "X03", "X13", "X17", "X18"}:
        require(direction("encrypt") == 1, "one encryption payload operation")
    if cid in {"04", "10", "14", "15", "X09", "X16"}:
        require(direction("decrypt") == 1, "one decryption payload operation")
    if cid in {"01", "03", "05", "06", "08", "16", "17", "18", "19", "22", "X01", "X02", "X10"}:
        require(not operations, "no unjustified payload operation")
    if cid in {"17", "18", "19", "X01", "X02"}:
        require(not entries, "no trusted provider classification")
    if cid == "03":
        require(has(ivSource="random", ivBytes=16), "bound 16-byte RNG input")
    if cid == "05":
        require(has(ivArgument="omitted") and has(role="parameter-read"), "omitted CBC IV and parameter read distinguished")
    if cid == "08":
        require(has(counterKind="custom", counterSource="unknown"), "custom counter state unknown")
    if cid == "09":
        require(has(keySource="generated", keyBytes=32, nonceSource="random", nonceBytes=12,
                    authentication="appended-tag"), "generator sizes and appended-tag evidence")
    if cid == "10":
        require(has(role="decrypt", authentication="verify-attempt", tagFormat="appended"),
                "AESGCM combined tag and verification-attempt distinguished")
    if cid == "11":
        require(has(role="tag-verify", authentication="verify-attempt"), "same receiver finalize_with_tag attempt")
    if cid == "12":
        require(has(authentication="tag-supplied"), "construction tag stays supplied rather than verified")
    if cid == "13":
        require(has(nonceArgument="omitted") and has(role="parameter-read"), "omitted GCM nonce and parameter read distinguished")
        require(has(authentication="separate-tag-output", tagFormat="separate"), "separate generated tag evidence")
    if cid == "14":
        require(has(tagBytes=16), "configured tag size retained")
        require(has(authentication="verify-attempt") or has(authentication="same-context-verify-observed"),
                "same API verification attempt")
    if cid == "15":
        require(has(role="decrypt", authentication="unknown"), "escaped continuation not judged verified or missing")
    if cid == "16":
        require(not entries or has(mode="unknown"), "dynamic options do not resolve a mode")
    if cid == "20":
        require(has(keySource="literal", nonceSource="literal"), "literal provenance without values")
    if cid == "21":
        require(not has(mode="GCM"), "unsupported mode does not inherit GCM properties")
    if cid == "22":
        require(not entries or has(mode="unknown"), "mixed mode remains unknown")
    if cid == "X03":
        require(has(provider="pycryptodome", mode="GCM"), "Cryptodome direct bindings")
    if cid in {"X04", "X05", "X06", "X08", "X11", "X12"}:
        require(direction("encrypt") == 2, "two distinct encryption observations")
    if cid in {"X04", "X06", "X07", "X08", "X11"}:
        require(not reason("possible-reuse"), "no unjustified possible-reuse warning")
    if cid == "X05":
        require(reason("possible-reuse"), "possible reuse of captured RNG value with same key")
    if cid == "X07":
        require(direction("encrypt") == direction("decrypt") == 1, "different directions are distinct")
    if cid == "X09":
        require(not has(role="decrypt", authentication="same-context-verify-observed"),
                "different receiver cannot verify decryption")
    if cid == "X13":
        require(any(call.get("start", {}).get("line") == 2 and call.get("start", {}).get("column", 0) > 14
                    and call["aes"]["role"] == "encrypt" for call in structured), "Unicode/CRLF evidence position")
    if cid == "X14":
        require(direction("encrypt") == 1, "wrapper imported from a supplied local module")
    if cid == "X15":
        require(counts["limit"] and not operations, "bounded budget explicitly reports loss")
    if cid == "X16":
        require(has(role="tag-verify", authentication="verify-attempt"), "bound verify attempt")
    if cid == "X17":
        require(has(nonceSource="non-crypto-random"), "general RNG limited provenance")
    if cid == "X18":
        require(has(keySource="literal", keyBytes=16, ivSource="literal", ivBytes=16), "bounded repetition metadata")
    return list(dict.fromkeys(misses))


def compact(counts):
    return ";".join(f"{k}={int(v)}" for k, v in counts.items())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--analyzer-root", type=Path, default=ROOT,
                   help="Isolated scanner tree, never a directory of target code")
    p.add_argument("--observe-baseline", type=Path)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--report", type=Path)
    p.add_argument("--cli-after", choices=("pass", "fail", "skip"),
                   help="Observed result from the separately run real CLI evidence suite; not run by this script")
    opts = p.parse_args()
    fixtures = json.loads((ROOT / FIXTURES).read_text(encoding="utf-8"))
    assert len(fixtures) == len({case["id"] for case in fixtures}) == 22 + CONTROL_COUNT
    analyzer = runpy.run_path(str(opts.analyzer_root / "src/lib/python-flow.py"))
    before = json.loads(opts.baseline.read_text(encoding="utf-8")) if opts.baseline else {}
    measured, reports, failed = {}, [], 0
    safe_unknown = {"AES-05", "AES-08", "AES-13", "AES-15", "AES-16", "AES-19", "AES-22"}
    deferred_details = {
        "AES-11": "verification site detected; plaintext-consumption ordering not modeled",
        "AES-12": "tag-supplied and verification sites detected; plaintext-consumption ordering not modeled",
    }
    for case in fixtures:
        try:
            counts, entries, calls, operations = measure(analyzer, case)
        except Exception as exc:
            if opts.observe_baseline:
                raise
            # Keep independent cases visible after an analyzer crash; still exit nonzero.
            print(case["id"] + ": extractor error " + type(exc).__name__)
            failed += 1
            reports.append([case["id"], case["expected"],
                            compact(before[case["id"]]) if case["id"] in before else "not measured",
                            "extractor error " + type(exc).__name__, FIXTURES + "#" + case["id"], "deferred"])
            continue
        measured[case["id"]] = counts
        if opts.observe_baseline:
            continue
        misses = check(case, counts, entries, calls, operations)
        failed += bool(misses)
        if misses:
            print(case["id"] + ": " + "; ".join(misses))
        limits = misses or ([deferred_details[case["id"]]] if case["id"] in deferred_details else [])
        reports.append([case["id"], case["expected"],
                        compact(before[case["id"]]) if case["id"] in before else "not measured",
                        compact(counts) + ("; " + "; ".join(limits) if limits else ""),
                        FIXTURES + "#" + case["id"],
                        "deferred" if limits else "safely unknown" if case["id"] in safe_unknown else "implemented"])
    if opts.observe_baseline:
        opts.observe_baseline.write_text(json.dumps(measured, indent=2) + "\n", encoding="utf-8")
    if opts.report:
        cli_result = opts.cli_after or "skip"
        reports.append(["AES-X19", "Same location retains identity; review becomes stale after AES provenance changes",
                        "not measured by extractor",
                        {"pass": "verified by separate CLI test", "fail": "separate CLI test failed",
                         "skip": "separate CLI test not verified"}[cli_result],
                        "scripts/test-aes-cli.ts", "implemented" if cli_result == "pass" else "deferred"])
        with opts.report.open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle, lineterminator="\n").writerows(
                [["ID", "expected", "before", "after", "evidence path", "status"], *reports])
    verdict = "baseline measured" if opts.observe_baseline else f"{failed} unmet"
    print(f"Python AES: {len(fixtures)} cases; {verdict}; "
          + ", ".join(f"{key}={sum(row[key] for row in measured.values())}" for key in next(iter(measured.values()), {})))
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
