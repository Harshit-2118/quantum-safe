"""Offline development command parity report. No target code is executed."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
PIN_TOOL = "5ff9aca4b1fb0c34c42c1e0a623c5f5f277ab142d3c3a810416ddc6fa86874fe"
PIN_SUMS = "ffabfd4c0742278c391b32ed24f2843c0ec0fe3fcaad039cafd6a7be0e475eb0"
PIN_BASE = "c46511122f328a31b3750ce138fe65634150ed631aadd13d0172e0ec8c0c84e1"
PIN_MANIFEST = "871b15f6812ae4699bcef19489536fa9c26d73828bbaf2715508bea8a951674f"
PIN_SPLIT = "158f713fc5b8c7e6325ced27ac5c66ad2e2967be5200b8b7f347432ec9f450bf"
COMMANDS = ("default-scan", "default-python-syntax", "source-inventory")
MODES = ("isolated", "project")
MAX_RECEIPT = 24 * 1024 * 1024
HEX = re.compile(r"[a-f0-9]{64}\Z")
BASE_ID = "staged-b95ea82b3a43a178bb1767581dcefd734d763574"

def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)

def sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()

def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result

def reject_constant(_):
    raise ValueError("nonfinite JSON constant")

def decode(data: bytes):
    return json.loads(data, object_pairs_hook=unique, parse_constant=reject_constant)

def read_local(path: Path, limit: int = MAX_RECEIPT) -> bytes:
    require(no_symlink_chain(path.absolute()) and path.is_file() and not path.is_symlink() and path.stat().st_size <= limit, "not a bounded regular input")
    return path.read_bytes()

def identity(handoff: Path, source: Path = ROOT) -> dict:
    # The tool is the exact original handoff utility, not a returned script or target.
    for rel, expected in (
        ("tools/parity.py", PIN_TOOL), ("SHA256SUMS", PIN_SUMS), ("base.json", PIN_BASE),
        ("expansion.json", PIN_MANIFEST), ("split.json", PIN_SPLIT)
    ):
        require(sha(read_local(handoff / rel)) == expected, "handoff pin mismatch: " + rel)
    # This benchmark is tied to the original evaluated product bytes.
    # Additional benchmark-only files may change; no baseline source is rewritten.
    baseline = decode(read_local(handoff / "base.json"))
    require(baseline.get("commit") == BASE_ID, "unexpected baseline identity")
    for rel, expected in baseline["files"].items():
        file = source / rel
        # 20e0757 renames a non-React helper. Accept only this reviewed file variant.
        permitted = {expected}
        if rel == "src/lib/configproof-policy.mjs":
            permitted.add("48168f3e729d67ddf9591d237a72cbf17f158a478f0b34620d3220a2a813751c")
        # Windows-only replacement ordering, checked separately from detector changes.
        if rel == "src/lib/private-atomic-writer.mjs":
            permitted.add("7ac65c1527209a55a7a3ddb98ed574cdd832abb6036605d51512d57ac619bcdc")
        require(no_symlink_chain(file) and sha(read_local(file)) in permitted, "pinned product/source mismatch")
    p = subprocess.run([sys.executable, "-I", "-B", str(handoff / "tools/parity.py"), "tree", str(source)],
                       cwd=handoff, capture_output=True, timeout=90, check=False)
    tree = p.stdout.decode("ascii", errors="replace").strip()
    require(p.returncode == 0 and HEX.fullmatch(tree) is not None, "trusted scoped tree verification failed")
    return {"sourceTree": tree, "handoffBase": BASE_ID, "manifestDigest": PIN_MANIFEST,
            "splitDigest": PIN_SPLIT, "handoffDigest": PIN_SUMS}

def no_symlink_chain(path: Path) -> bool:
    return all(not q.is_symlink() for q in (path, *path.parents))

def separate_output(path: Path, handoff: Path, source: Path) -> Path:
    p = path.absolute()
    require(no_symlink_chain(p), "linked output path")
    p = p.resolve()
    for root in (handoff.resolve(), source.resolve()):
        require(p != root and p not in root.parents and root not in p.parents, "output must be outside handoff and source")
    require(p.parent.is_dir() and not p.exists(), "use a new output directory with existing parent")
    p.mkdir(mode=0o700)
    return p

def receipt_rows(data: bytes) -> list[dict]:
    require(0 < len(data) <= MAX_RECEIPT, "receipt size")
    rows = []
    for line in data.splitlines():
        require(bool(line.strip()), "blank receipt row")
        row = decode(line)
        require(isinstance(row, dict), "receipt must be an object")
        rows.append(row)
    require(len(rows) <= 150, "receipt count exceeds approved plan")
    return rows

def verify_seal(seal: dict, identity_fields: dict, digest: str, scan_modes: tuple[str, ...]) -> None:
    expected = {"schemaVersion": 1, **identity_fields, "receiptDigest": digest,
                "scanModes": list(scan_modes), "commands": list(COMMANDS)}
    require(seal == expected, "receipt seal/source/mode mismatch")

def atomic_new(path: Path, value: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(value)

def coverage_summary(rows: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for row in rows:
        groups[(row["command"], row["mode"])].append(row)
    results = []
    for (command, mode), group in sorted(groups.items()):
        files = [f for r in group for f in r["files"]]
        summary_rows = [r["summary"] for r in group]
        result = {"command":command,"mode":mode,"plannedFiles":len(files),
                  "plannedBytes":sum(f["bytes"] for f in files),
                  "fileStatus":dict(sorted(Counter(f["status"] for f in files).items())),
                  "perFileSeenBytesKnown":sum(f["seenBytes"] for f in files if f["seenBytes"] is not None),
                  "perFileSeenBytesUnknownFiles":sum(f["seenBytes"] is None for f in files)}
        for key in ("reportedFiles","reportedBytes","reportedFindings","unattributedPredictions"):
            known = [r[key] for r in summary_rows if r.get(key) is not None]
            result[key] = sum(known) if len(known)==len(summary_rows) else None
            result[key+"Known"] = sum(known)
            result[key+"UnknownInvocations"] = len(summary_rows)-len(known)
        results.append(result)
    return results

def render_report(report: dict) -> bytes:
    # HTML is entirely local; escaped evidence, no links outside this directory.
    from parity_matching import report_sections
    sections = report_sections(report["analysis"])
    def esc(x):
        return html.escape(str(x), quote=True)
    pieces = [
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        '<title>QuantumSafe development command parity</title>',
        '<style>body{max-width:1100px;margin:auto;padding:1.2rem;font:16px system-ui;color:#18273b;background:#f7f9fc}h1,h2,h3{color:#102d4a}table{border-collapse:collapse;width:100%;font-size:.9rem;background:white}td,th{padding:.5rem;border:1px solid #c7d2df;text-align:left;vertical-align:top;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#145b98}code{overflow-wrap:anywhere}.note{padding:.8rem;border-left:4px solid #b97917;background:#fff3dd}details{margin:1em 0}caption{text-align:left;font-weight:bold}summary{cursor:pointer}</style>',
        '<h1>Development command parity</h1><p class="note">Exposed development snapshots only. Historical strict agreement describes the optional source inventory, not default scanning. Static evidence is not runtime execution, a security diagnosis, or independent human validation. Partial analysis and unavailable capabilities are not successful zero findings.</p>',
        '<p><a href="report.json">Machine report</a> Â· <a href="receipts.jsonl">Redacted invocation receipts</a> Â· <a href="seal.json">Replay seal</a></p>',
        '<p>Source tree <code>' + esc(report["sourceTree"]) + '</code></p>',
    ]
    # The matching module returns compact display sections: heading, columns, rows.
    pieces.append("<h2>Admission and coverage</h2><p>Reported bytes are an invocation-level count, not proof every byte was semantically inspected. Per-file identity may be withheld even where reported byte totals are known.</p>")
    cols = ["Command","Mode","Planned files","Reported files","Planned bytes","Reported bytes","Known file bytes","Unknown file bytes (files)","Reported findings","Unattributed"]
    pieces.append("<table><thead><tr>" + "".join("<th scope='col'>"+esc(x)+"</th>" for x in cols) + "</tr></thead><tbody>")
    for r in report["coverage"]:
        values = [r["command"],r["mode"],r["plannedFiles"],r["reportedFiles"],r["plannedBytes"],r["reportedBytes"],r["perFileSeenBytesKnown"],r["perFileSeenBytesUnknownFiles"],r["reportedFindings"],r["unattributedPredictions"]]
        pieces.append("<tr>"+"".join("<td>"+esc(x if x is not None else "unknown")+"</td>" for x in values)+"</tr>")
    pieces.append("</tbody></table>")
    for sec in sections:
        pieces.append("<h2>" + esc(sec["title"]) + "</h2>")
        if sec.get("note"):
            pieces.append("<p>" + esc(sec["note"]) + "</p>")
        pieces.append("<table><thead><tr>" + "".join("<th scope='col'>" + esc(x) + "</th>" for x in sec["columns"]) + "</tr></thead><tbody>")
        for row in sec["rows"]:
            pieces.append("<tr>" + "".join("<td>" + esc(x if x is not None else "unavailable") + "</td>" for x in row) + "</tr>")
        pieces.append("</tbody></table>")
    pieces.append("<h2>Historical strict endpoint (not fresh default CLI)</h2><p>All 31 historical files were partial. The complete-only denominator is empty. Historical agreement is retained without reclassification; the new endpoint above is intentionally weaker.</p><table><thead><tr><th>Phase</th><th>Mode</th><th>TP</th><th>FP</th><th>FN</th></tr></thead><tbody>")
    for hist in report["analysis"]["history"]["runs"]:
        overall = next(x for x in hist["strata"] if x["dimension"] == "overall")
        pieces.append("<tr>"+"".join("<td>"+esc(x)+"</td>" for x in (hist["phase"],hist["mode"],overall["tp"],overall["fp"],overall["fn"]))+"</tr>")
    pieces.append("</tbody></table><h2>Command-specific differences in exact comparable sites</h2>")
    for cmp in report["analysis"]["comparison"]:
        name=cmp["defaultCommand"]+" vs "+cmp["optionalCommand"]+" / "+cmp["mode"]
        pieces.append("<h3>"+esc(name)+"</h3><p>Both: "+esc(len(cmp["both"]))+"; default only: "+esc(len(cmp["defaultOnly"]))+"; optional only: "+esc(len(cmp["optionalOnly"]))+"; neither: "+esc(len(cmp["neither"]))+". The following are observed contract differences, not confirmed mistakes or a detector-version comparison.</p>")
        for kind, cmd in (("defaultOnly",cmp["defaultCommand"]),("optionalOnly",cmp["optionalCommand"])):
            links = ['<a href="#'+esc(cmd+"-"+cmp["mode"]+"-site-"+x["site"])+'">'+esc(x["site"])+'</a>' for x in cmp[kind]]
            pieces.append("<details><summary>"+esc(kind)+" ("+esc(len(links))+")</summary><p>"+", ".join(links)+"</p></details>")
    pieces.append("<h2>Evidence lookup</h2><p>Expand a command/mode cohort to inspect exact labels, disagreements and prediction identifiers. Prediction rows link to the corresponding redacted invocation receipt. Coordinates are source geometry, not execution evidence.</p>")
    lookup = {}
    for inv in report["invocations"]:
        for f in inv.get("files", []):
            file_id = f if isinstance(f, str) else f.get("id", f.get("fileId"))
            lookup[(inv["command"], inv["mode"], file_id)] = inv["id"]
    for run in report["analysis"].get("runs", []):
        key = (run["command"], run["mode"])
        prefix = "-".join(key)
        pieces.append("<details><summary>" + esc(prefix) + " Â· site and prediction evidence</summary>")
        pieces.append("<table><thead><tr><th>Eligible site</th><th>File</th><th>Operation / family</th><th>State</th><th>Reason</th><th>Prediction</th></tr></thead><tbody>")
        for site in run["sites"]:
            pred = site.get("prediction")
            link = ('<a href="#' + esc(prefix+"-pred-"+pred) + '">' + esc(pred) + '</a>') if pred else "â€”"
            cells = [site["id"], site["file"], str(site["operation"]) + " / " + str(site["family"]),site["state"],site["reason"]]
            pieces.append('<tr id="' + esc(prefix+"-site-"+site["id"]) + '">' + "".join("<td>" + esc(x) + "</td>" for x in cells) + "<td>"+link+"</td></tr>")
        pieces.append("</tbody></table><h3>Predictions</h3><table><thead><tr><th>ID</th><th>File / receipt</th><th>Operation / family</th><th>Tier</th><th>State / reason</th></tr></thead><tbody>")
        for pred in run["predictions"]:
            rid = lookup.get((*key, pred["file"]))
            link = ('<a href="#' + esc(rid) + '">' + esc(pred["file"]) + '</a>') if rid else esc(pred["file"])
            cells = [str(pred["operation"]) + " / " + str(pred["family"]),pred["evidenceTier"],pred["state"]+" / "+pred["reason"]]
            pieces.append('<tr id="' + esc(prefix+"-pred-"+pred["id"]) + '"><td>' + esc(pred["id"]) + "</td><td>"+link+"</td>" + "".join("<td>" + esc(x) + "</td>" for x in cells) + "</tr>")
        pieces.append("</tbody></table></details>")
    for item in report["invocations"]:
        rid = item["id"]
        pieces.append('<details id="' + esc(rid) + '"><summary>' + esc(rid) + ' Â· ' + esc(item["command"]) + ' Â· ' + esc(item["mode"]) + '</summary><pre>' + esc(json.dumps(item, ensure_ascii=False, indent=2)) + '</pre></details>')
    pieces.append("<h2>Reviewer checklist</h2><ol><li>Check the source tree and receipt seal against the original handoff.</li><li>Keep default automatic, explicit Python and source-inventory modes distinct; adapter output is not installed tsx validation.</li><li>Inspect exact site IDs, unmatched and unavailable rows, and report coverage before interpreting a rate.</li><li>Replay this report and independently recount it; run fresh for acceptance.</li><li>Review disputes without changing detectors or frozen expectations.</li></ol>")
    return ("\n".join(pieces)+"\n").encode("utf-8")

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--handoff", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--mode", choices=("fresh", "replay"), default="fresh")
    p.add_argument("--scan-mode", choices=("both", *MODES), default="both")
    p.add_argument("--timeout", type=float, default=60)
    p.add_argument("--workers", type=int, choices=(1, 2), default=2)
    p.add_argument("--installed", action="store_true", help="use the installed tsx loader for default scans; require matching evidence on replay")
    p.add_argument("--runtime", type=Path, help="optional explicit parser-kit runtime root; defaults to candidate")
    p.add_argument("--receipts", type=Path, help="immutable receipts.jsonl from a prior fresh run")
    p.add_argument("--seal", type=Path, help="seal.json from the same fresh run")
    p.add_argument("--verify-report", type=Path, help="check supplied report bytes agree with deterministic reconstruction")
    args = p.parse_args(argv)
    try:
        require(sys.version_info >= (3, 11), "Python 3.11+ required")
        require(math.isfinite(args.timeout) and 1 <= args.timeout <= 300, "timeout must be within 1â€“300 seconds")
        require(no_symlink_chain(args.handoff.absolute()), "linked handoff")
        handoff = args.handoff.resolve(strict=True)
        identity_fields = identity(handoff)
        scan_modes = MODES if args.scan_mode == "both" else (args.scan_mode,)
        require((args.mode == "replay") == (args.receipts is not None and args.seal is not None),
                "replay requires both receipts and seal; fresh accepts neither")
        if args.mode == "fresh":
            require(args.receipts is None and args.seal is None, "unexpected replay input")
        require(not (args.installed and args.runtime), "installed mode uses checkout dependencies")
        if args.runtime is not None:
            require(no_symlink_chain(args.runtime.absolute()), "linked runtime path")
        output = separate_output(args.output, handoff, ROOT)
        if args.mode == "fresh":
            from parity_runner import run_fresh
            run_fresh(handoff, output / "receipts.jsonl", args.timeout, source_root=ROOT,
                      runtime_root=args.runtime.resolve(strict=True) if args.runtime else ROOT,
                      commands=COMMANDS, modes=scan_modes, tree=identity_fields["sourceTree"], workers=args.workers, installed=args.installed)
            data = read_local(output / "receipts.jsonl")
        else:
            data = read_local(args.receipts)
        digest = sha(data)
        seal = {"schemaVersion": 1, **identity_fields, "receiptDigest": digest, "scanModes": list(scan_modes),
                "commands": list(COMMANDS)}
        if args.mode == "replay":
            verify_seal(decode(read_local(args.seal)), identity_fields, digest, scan_modes)
        rows = receipt_rows(data)
        require(all(isinstance(r,dict) for r in rows), "invalid receipt")
        require(all((r.get("evidenceTier") == "installed-tsx") == args.installed
                    for r in rows if r.get("command") != "source-inventory"), "execution mode mismatch")
        # Validate complete run membership and source binding before matching.
        from parity_runner import summarize_invocation, validate_receipts
        validate_receipts(handoff, rows, tree=identity_fields["sourceTree"], commands=COMMANDS, modes=scan_modes)
        from parity_matching import build_report
        analysis = build_report(handoff, rows)
        invocations = [summarize_invocation(r) for r in rows]
        require(identity(handoff) == identity_fields, "source changed during benchmark")
        report = {"schemaVersion": 1, **identity_fields, "receiptDigest": digest,
                  "scanModes": list(scan_modes), "commands": list(COMMANDS),
                  "analysis": analysis, "invocations": invocations, "coverage": coverage_summary(rows)}
        raw = canonical(report) + b"\n"
        if args.verify_report is not None:
            require(canonical(decode(read_local(args.verify_report))) == canonical(report), "supplied report differs from replay")
        if args.mode == "replay":
            atomic_new(output / "receipts.jsonl", data)
        atomic_new(output / "seal.json", canonical(seal) + b"\n")
        atomic_new(output / "report.json", raw)
        atomic_new(output / "report.html", render_report(report))
        print("development-only parity report:", len(rows), "invocations;", "tree", identity_fields["sourceTree"])
        return 0
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, OverflowError, subprocess.SubprocessError) as exc:
        # Avoid reflecting paths, raw stderr, target snippets or provider options into receipts.
        print("parity failed:", type(exc).__name__, file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
