"""Compare static Python AES findings for new, inert development fixtures."""
import argparse
import ast
import csv
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parent.parent
CASE_PATH = "scripts/test-cross-python-aes.py"
P = "from Crypto.Cipher import AES\nfrom os import urandom as draw\nk = draw(16)\nv = draw(16)\n"
C = "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nfrom os import urandom as draw\nk = draw(16)\nv = draw(16)\n"
G = "from Crypto.Cipher import AES\nd = AES.new(key, AES.MODE_GCM, nonce=n)\n"
L = "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nd = Cipher(algorithms.AES(key), modes.GCM(n, tag)).decryptor()\n"
Q = L.replace("modes.GCM(n, tag)", "modes.GCM(n)")
CBC = "AES.new(k, AES.MODE_CBC, iv=v)"
CTR = "AES.new(k, AES.MODE_CTR, nonce=b'', initial_value=5)"
CBC_C = "Cipher(algorithms.AES(k), modes.CBC(v))"
CTR_C = "Cipher(algorithms.AES(k), modes.CTR(v))"


def source(a, b, direction="encrypt"):
    return "\n".join(f"{each}.{op}(data)" for each, op in [(a, "encrypt"), (b, direction)])


def stream(a, b, direction="encryptor"):
    return f"{a}.encryptor().update(data)\n{b}.{direction}().update(data)"


def case(identifier, expected, source_code, mode=None, count=None, reuse=None, ordering=None, extras=None):
    return dict(id=identifier, expected=expected, sources={"fixture.py": source_code, **(extras or {})},
                mode=mode, count=count, reuse=reuse, ordering=ordering)


CASES = [
    case("B01", "CBC repeated IV and key across initializers", P + source(CBC, CBC), "CBC", 2, True),
    case("B02", "CBC repeated IV through captured alias", P + "iv_alias = v\n" + source(CBC, CBC.replace("iv=v", "iv=iv_alias")), "CBC", 2, True),
    case("B03", "CBC separate independent IV draws", P + source(CBC, CBC.replace("iv=v", "iv=draw(16)")), "CBC", 2, False),
    case("B04", "CBC distinct captured keys", P + "k2 = draw(16)\n" + source(CBC, CBC.replace("new(k,", "new(k2,")), "CBC", 2, False),
    case("B05", "CBC same ciphertext input on decryption is not a new encryption", P + source(CBC, CBC, "decrypt"), "CBC", 2, False),
    case("B06", "CBC repeated encryption chunks on one receiver", P + f"c = {CBC}\nc.encrypt(first)\nc.encrypt(second)", "CBC", 2, False),
    case("B07", "CBC opposite branches are exclusive", P + f"if flag:\n    {CBC}.encrypt(first)\nelse:\n    {CBC}.encrypt(second)", "CBC", 2, False),
    case("B08", "CBC one branch and later common invocation may both run", P + f"if flag:\n    {CBC}.encrypt(first)\n{CBC}.encrypt(second)", "CBC", 2, True),
    case("B09", "CBC reused starting IV through two cryptography contexts", C + stream(CBC_C, CBC_C), "CBC", 2, True),
    case("B10", "CBC two cryptography chunks are not separate contexts", C + f"ctx = {CBC_C}.encryptor()\nctx.update(first)\nctx.update(second)", "CBC", 2, False),
    case("B11", "CBC cryptography decrypt direction cannot count for repeated encryption", C + stream(CBC_C, CBC_C, "decryptor"), "CBC", 2, False),
    case("B12", "CTR full-counter starting equality (cryptography)", C + stream(CTR_C, CTR_C), "CTR", 2, True),
    case("B13", "CTR full-counter distinct draws", C + stream(CTR_C, CTR_C.replace("CTR(v)", "CTR(draw(16))")), "CTR", 2, False),
    case("B14", "CTR separate PyCryptodome contexts with exact same explicit inputs", P + source(CTR, CTR), "CTR", 2, True),
    case("B15", "CTR different starts; no wider range claim", P + source(CTR, CTR.replace("value=5", "value=6")), "CTR", 2, False),
    case("B16", "CTR distinct prefixes with same explicit initial counters", P + source(CTR, CTR.replace("nonce=b''", "nonce=b'Q'")), "CTR", 2, False),
    case("B17", "CTR shared opaque custom counter must not imply equality", P + "counter = opaque()\n" + source(CTR.replace("nonce=b'', initial_value=5", "counter=counter"), CTR.replace("nonce=b'', initial_value=5", "counter=counter")), "CTR", 2, False),
    case("B18", "CTR omitted parameters do not establish equal starts", P + source("AES.new(k, AES.MODE_CTR)", "AES.new(k, AES.MODE_CTR)"), "CTR", 2, False),
    case("B19", "CBC and CTR shared values are different modes", C + stream(CBC_C, CTR_C), None, 2, False),
    case("B20", "Two CBC cipher resets with explicit matching IV", P + f"c = {CBC}\nc.encrypt(first)\nc = {CBC}\nc.encrypt(second)", "CBC", 2, True),
    case("B21", "CBC aliased opener in Cryptodome namespace", P.replace("Crypto.Cipher", "Cryptodome.Cipher") + "new = AES.new\n" + source(CBC.replace("AES.new", "new"), CBC.replace("AES.new", "new")), "CBC", 2, True),
    case("B22", "No inference through untrusted provider replacement", P + "AES = adapter\n" + source(CBC, CBC), None, 0, False),
    case("B23", "Mutation of a mode input loses equality rather than crediting stale bytes", P + f"v = bytearray(v)\n{CBC}.encrypt(first)\nv[0] = unknown\n{CBC}.encrypt(second)", "CBC", None, False),
    case("B24", "No second site invented for a same-site loop", P + f"for item in records:\n    {CBC}.encrypt(item)", "CBC", 1, False),
    case("B25", "Explicit and expanded arguments must not establish CTR equality", P + "opts = configuration()\n" + source("AES.new(k, AES.MODE_CTR, **opts)", CTR), None, None, False),
    case("B26", "CBC close-named project provider shadow is not trusted", P + source(CBC, CBC), None, 0, False,
         extras={"Crypto/__init__.py": "", "Crypto/Cipher.py": "AES = project_service"}),
    case("B27", "CBC equal inputs survive CRLF and non-BMP prefix", (P + "note = '🧪'\n" + source(CBC, CBC)).replace("\n", "\r\n"), "CBC", 2, True),
    case("B28", "GCM reuse existing positive remains stable across resets", P + source(CBC.replace("CBC, iv=v", "GCM, nonce=v"), CBC.replace("CBC, iv=v", "GCM, nonce=v")), "GCM", 2, True),
    case("B29", "GCM multiple encrypt calls on one PyCryptodome receiver", P + "d = AES.new(k, AES.MODE_GCM, nonce=v)\nd.encrypt(a)\nd.encrypt(b)", "GCM", 2, False),
    case("B30", "CBC known wrong IV byte length cannot support reuse", P + "v = b'Q' * 15\n" + source(CBC, CBC), "CBC", None, False),
    case("B31", "CTR full block of wrong length cannot support reuse", C + "v = b'Q' * 15\n" + stream(CTR_C, CTR_C), "CTR", None, False),
    case("B32", "CTR unsupported starting representation stays unknown", P + source(CTR.replace("value=5", "value=external"), CTR.replace("value=5", "value=external")), "CTR", None, False),
    case("B33", "CBC malformed encrypt call has no supported reuse evidence", P + f"{CBC}.encrypt()\n{CBC}.encrypt()", "CBC", None, False),
    case("B34", "CTR nonce prefix that cannot fit cannot support reuse", P + source(CTR.replace("nonce=b''", "nonce=b'Q'*16"), CTR.replace("nonce=b''", "nonce=b'Q'*16")), "CTR", None, False),
    case("C01", "PyCryptodome split decryption consumption before same-context verify", G + "out = d.decrypt(body)\nconsume(out)\nd.verify(tag)", "GCM", 1, ordering="before"),
    case("C02", "PyCryptodome split decryption buffered until same-context verify attempt", G + "out = d.decrypt(body)\nd.verify(tag)\nconsume(out)", "GCM", 1, ordering="after"),
    case("C03", "Consumer visible before verification even when no later check present", G + "consume(d.decrypt(body))", "GCM", 1, ordering="before"),
    case("C04", "Local buffer not consumed", G + "out = d.decrypt(body)", "GCM", 1, ordering="unknown"),
    case("C05", "Another receiver's verify must not authenticate plaintext", G + "b = AES.new(key, AES.MODE_GCM, nonce=m)\nout = d.decrypt(body)\nb.verify(tag)\nconsume(out)", "GCM", 1, ordering="before"),
    case("C06", "Verification only in unrelated branch does not establish all paths", G + "out = d.decrypt(body)\nif condition:\n    d.verify(tag)\nconsume(out)", "GCM", 1, ordering="unknown"),
    case("C07", "Swallowed verify errors do not establish checked output", G + "out = d.decrypt(body)\ntry:\n    d.verify(tag)\nexcept ValueError:\n    pass\nconsume(out)", "GCM", 1, ordering="unknown"),
    case("C08", "Return before subsequent verify", G.replace("d =", "def unpack():\n    d =") + "    out = d.decrypt(body)\n    return out\n    d.verify(tag)\nunpack()", "GCM", 1, ordering="before"),
    case("C09", "Replace plaintext variable; unrelated consumer", G + "out = d.decrypt(body)\nout = neutral\nconsume(out)", "GCM", 1, ordering="unknown"),
    case("C10", "Cryptography supplied tag and prior visible write", L + "out = d.update(body)\nstream.write(out)\nd.finalize()", "GCM", 1, ordering="before"),
    case("C11", "Cryptography finalize then consume known result", L + "out = d.update(body)\nd.finalize()\nconsume(out)", "GCM", 1, ordering="after"),
    case("C12", "Cryptography finalize_with_tag then consume known result", Q + "out = d.update(body)\nd.finalize_with_tag(tag)\nconsume(out)", "GCM", 1, ordering="after"),
    case("C13", "Finalize without configured tag is not verification", Q + "out = d.update(body)\nd.finalize()\nconsume(out)", "GCM", 1, ordering="before"),
    case("C14", "Combined PyCryptodome decrypt-and-verify is not pre-check split use", G + "out = d.decrypt_and_verify(body, tag)\nconsume(out)", "GCM", 1, ordering="combined"),
    case("C15", "Combined cryptography decrypt is not pre-check split use", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nconsume(AESGCM(key).decrypt(n, body, None))", "GCM", 1, ordering="combined"),
    case("C16", "Copied plaintext alias retains origin through a direct assignment", G + "a = d.decrypt(body)\nb = a\nconsume(b)\nd.verify(tag)", "GCM", 1, ordering="before"),
    case("C17", "Escape of receiver and plaintext to unsupported helper remains unknown", G + "out = d.decrypt(body)\nunknown_work(d, out)", "GCM", 1, ordering="unknown"),
    case("C18", "Cryptography split encryptor not eligible for decryption ordering", L.replace("decryptor", "encryptor") + "out = d.update(data)\nconsume(out)\nd.finalize()", "GCM", 1),
    case("C19", "Resetting receiver does not rebind earlier plaintext to new verification", G + "out = d.decrypt(body)\nd = AES.new(key, AES.MODE_GCM, nonce=m)\nd.verify(tag)\nconsume(out)", "GCM", 1, ordering="before"),
    case("C20", "CRLF/Unicode and literal material never disclosed by extractor", G.replace("\n", "\r\n") + "marker = '🧪'; out = d.decrypt(b'QS_CROSS_BODY_CANARY'); consume(out)", "GCM", 1, ordering="before"),
    case("C21", "Escape of receiver before later check makes ordering unknown", G + "out = d.decrypt(body)\nconfigure(d)\nd.verify(tag)\nconsume(out)", "GCM", 1, ordering="unknown"),
    case("C22", "Variadic forwarding is not a directly modeled consumer", G + "out = d.decrypt(body)\nconsume(*[out])\nd.verify(tag)", "GCM", 1, ordering="unknown"),
    case("C23", "Transformed buffer aliases do not establish output ordering", G + "out = d.decrypt(body)\ntransformed = out + suffix\nd.verify(tag)\nconsume(transformed)", "GCM", 1, ordering="unknown"),
    case("C24", "Omitted tag cannot establish an ordered check", G + "out = d.decrypt(body)\nd.verify()\nconsume(out)", "GCM", 1, ordering="before"),
    case("C25", "Explicit None tag cannot establish an ordered check", G + "out = d.decrypt(body)\nd.verify(None)\nconsume(out)", "GCM", 1, ordering="before"),
    case("C26", "Digest on a decrypt receiver is not a verification step", G + "out = d.decrypt(body)\nd.digest()\nconsume(out)", "GCM", 1, ordering="before"),
    case("C27", "Opaque expanded same-receiver check must remain unknown", G + "out = d.decrypt(body)\nd.verify(*maybe_tags)\nconsume(out)", "GCM", 1, ordering="unknown"),
    case("C28", "Already-checked receiver cannot authenticate a later decrypt", G + "d.verify(tag)\nout = d.decrypt(body)\nconsume(out)", "GCM", 1, ordering="unknown"),
    case("E01", "Analyzer budget short-circuit remains incomplete", P + "neutral = 0\n" * 20001 + CBC + ".encrypt(body)", None, 0, False),
]


def measure(analyzer, item):
    sources = item["sources"]
    if len(sources) > 1:
        result = analyzer["ProjectFlow"](sources).analyze()
    else:
        text = sources["fixture.py"]
        result = analyzer["analyze_flow"](ast.parse(text), text, "fixture.py")
    calls = [site for site in result["calls"] if "aes" in site]
    payload = [site for site in calls if site["aes"]["role"] in ("encrypt", "decrypt", "update")]
    mode_payload = [site for site in payload if not item["mode"] or site["aes"]["mode"] == item["mode"]]
    return result, calls, payload, mode_payload


def check(item, result, calls, payload, mode_payload):
    failures = []
    assertions = 0

    def expect(condition, label):
        nonlocal assertions
        assertions += 1
        if not condition:
            failures.append(label)

    if item["count"] is not None:
        expect(len(mode_payload) == item["count"], "payload site count")
        expect(len(mode_payload) == len(payload), "no unrequested mode")
    if item["reuse"] is not None:
        found = any("possible-reuse" in site["aes"]["reasons"] for site in payload)
        expect(found == item["reuse"], "reuse evidence")
    if item["ordering"] is not None:
        observed = {site["aes"].get("authenticationOrder", "unknown") for site in payload}
        expected = {"before": {"before-check"}, "after": {"after-check-attempt"},
                    "unknown": {"unknown", "buffered"}, "combined": {"unknown", "after-check-attempt", "buffered"}}[item["ordering"]]
        expect(bool(observed) and observed.issubset(expected), "authentication ordering")
        if item["ordering"] == "combined":
            expect(any(site["aes"].get("authentication") == "verify-attempt" for site in payload),
                   "combined API check attempt")
        elif item["ordering"] in ("before", "after"):
            expect(any(step.get("kind") == "aes-output-use" for site in payload for step in site["evidence"]),
                   "bounded visible use evidence coordinate")
    expect("QS_CROSS_BODY_CANARY" not in json.dumps(calls), "no fixture canary in evidence")
    expect(len({(c["path"], c["start"]["line"], c["start"]["column"], c["aes"]["role"]) for c in payload})
           == len(payload), "unique semantic payload sites")
    if item["id"] == "E01":
        expect(result["limitReached"], "budget limit visible")
    observed = {"sites": len(calls), "payload": len(payload), "mode_payload": len(mode_payload),
                "reuse": sum("possible-reuse" in c["aes"]["reasons"] for c in payload),
                "order": sorted(set(c["aes"].get("authenticationOrder", "unknown") for c in payload)),
                "diagnostics": result.get("skippedCalls", {}), "limit": result["limitReached"]}
    return assertions, failures, observed


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--analyzer-root", type=Path, default=ROOT)
    args.add_argument("--baseline", type=Path, help="Saved baseline from a prior --capture-baseline run")
    args.add_argument("--capture-baseline", type=Path)
    args.add_argument("--report", type=Path)
    args.add_argument("--case-prefix", default="", help="Optional focused cohort prefix")
    opts = args.parse_args()
    cases = [item for item in CASES if item["id"].startswith(opts.case_prefix)]
    assert len(CASES) == len({item["id"] for item in CASES})
    baseline = json.loads(opts.baseline.read_text()) if opts.baseline else {}
    analyzer = runpy.run_path(str(opts.analyzer_root / "src/lib/python-flow.py"))
    observations, rows = {}, []
    failed = assertions = payload_total = sites_total = 0
    for item in cases:
        result, calls, payload, mode_payload = measure(analyzer, item)
        count, failures, observed = check(item, result, calls, payload, mode_payload)
        assertions += count
        payload_total += len(payload)
        sites_total += len(calls)
        failed += bool(failures)
        observations[item["id"]] = observed
        if failures and not opts.capture_baseline:
            print(item["id"] + ": " + "; ".join(failures))
        display = json.dumps(observed, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        if item["id"] in baseline:
            previous = baseline[item["id"]]
            display = f"before: payload={previous['payload']},reuse={previous['reuse']},order={previous['order']}; after: " + display
        rows.append([item["id"], item["expected"], display, CASE_PATH + "#" + item["id"], "fail" if failures else "pass"])
    if opts.capture_baseline:
        opts.capture_baseline.write_text(json.dumps(observations, sort_keys=True, indent=2) + "\n")
    if opts.report:
        with opts.report.open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle, lineterminator="\n").writerows(
                [["ID", "expected", "observed", "source test reference", "status"], *rows])
    print(f"Python cross-language matrix: {len(cases)} cases, {assertions} assertions, {sites_total} semantic sites, "
          f"{payload_total} payload sites, {failed} unmet cases" + (" (baseline capture)" if opts.capture_baseline else ""))
    return bool(failed and not opts.capture_baseline)


if __name__ == "__main__":
    raise SystemExit(main())
