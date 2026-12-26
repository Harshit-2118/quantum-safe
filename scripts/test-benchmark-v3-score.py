#!/usr/bin/env python3
"""Synthetic controls for benchmark-v3-score; no scanner or approved sources."""
import copy
import hashlib
import importlib.util
import io
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("v3score", Path(__file__).with_name("benchmark-v3-score.py"))
score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score)


def file(ident="R01", repo="a", path="alpha.py", language="python", status="parsed"):
    return {"id": ident, "repo": repo, "path": path, "language": language, "split": "repair", "sha256": "a" * 64, "length": 80, "base": status, "final": status}


def row(ident, f="R01", start=10, end=18, anchor=12, anchor_end=14, **updates):
    data = {"id": ident, "file": f, "start": start, "end": end, "anchorStart": anchor, "anchorEnd": anchor_end,
            "operation": "sign", "provider": "test.provider", "family": "HMAC-SHA256", "role": "signing",
            "evidenceTier": "bound", "reachability": "possible", "purpose": "integrity", "context": "token",
            "parameters": {"algorithm": "SHA256", "iterations": "unknown"}, "consumer": "token", "inclusion": "eligible", "reason": ""}
    data.update(updates)
    return data


def point(ident, coord=10, **updates):
    return row(ident, start=coord, end=coord, anchor=coord, anchor_end=coord, locationKind="point", **updates)


class V3Controls(unittest.TestCase):
    def invalid(self, fs, ls, ps):
        with self.assertRaises((score.Invalid, TypeError)):
            score.score(fs, ls, ps, "base")

    def test_03_01_invalid_schema(self):
        fs = [file()]
        good = row("L")
        bad_cases = [
            dict(good, file="R02"), dict(good, start=True), dict(good, end=81),
            dict(good, anchorEnd=19), dict(good, operation="invented"), dict(good, evidenceTier="text"),
            dict(good, family="unknown"), dict(good, inclusion="unknown"), dict(good, schemaVersion=2),
            dict(good, sha256="b"*64), dict(good, repo="b"), dict(good, parameters=1),
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                self.invalid(fs, [bad], [])
        self.invalid(fs, [good, copy.deepcopy(good)], [])
        self.invalid(fs, [good, dict(good,id="L2")], [])
        self.invalid(fs, [good], [row("L")])
        self.invalid([dict(fs[0], path="../escape")], [good], [])
        self.invalid([dict(fs[0], sha256="notsha")], [good], [])
        self.invalid(fs, [], [])
        self.invalid([dict(fs[0], base="unavailable")], [good], [row("P")])
        declaration = dict(fs[0], path="alpha.d.ts", language="typescript")
        self.invalid([declaration], [good], [])
        declared = dict(good, role="declaration", evidenceTier="declaration")
        score.score([declaration], [declared], [], "base")
        self.invalid([declaration], [dict(declared, reachability="reachable")], [])
        for path in ("alpha.d.cts", "alpha.d.mts"):
            control = dict(declaration,path=path)
            self.invalid([control],[good],[])
            self.invalid([control],[declared],[row("P",inclusion="excluded",reason="asserted bound execution")])
        self.invalid([dict(fs[0],role="declaration")],[good],[])
        self.invalid(fs,[dict(good,recommendation={"status":"none","warranted":True})],[])
        # Lifecycle distinctions from pre-prediction source-only adjudication.
        for operation in ("encapsulate", "decapsulate", "public-key-derivation", "key-wrap", "key-unwrap", "mask", "mask-token", "unmask-token", "CRL-generate"):
            for role in ("sign-or-verify", "encapsulation", "decapsulation", "encrypt-or-decrypt", "masking"):
                score.score(fs, [dict(good,operation=operation,role=role)], [], "base")

    def test_03_01_json_input_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"bad.jsonl"
            for bad in ['{"id":"a","id":"b"}\n', '{"x":NaN}\n', '{"x":1e500}\n', '\n', '[]\n']:
                p.write_text(bad)
                with self.subTest(bad=bad), self.assertRaises(score.Invalid):
                    score.load_jsonl(p)

    def test_03_02_maximum_cardinality_order_invariant(self):
        fs = [file()]
        ls = [row("L1", end=20), row("L2")]
        ps = [point("P1"), row("P2", end=20), point("P3", family="SHA256")]
        expected = score.score(fs, ls, ps, "base")
        self.assertEqual((expected["strict"]["tp"], expected["strict"]["fp"], expected["strict"]["fn"]), (2,1,0))
        self.assertEqual({(r["label"], r["prediction"]) for r in expected["rows"]["strict"]}, {("L1","P2"),("L2","P1"),(None,"P3")})
        for lp in itertools.permutations(ls):
            for pp in itertools.permutations(ps):
                self.assertEqual(expected, score.score(fs, list(lp), list(pp), "base"))
        duplicated = score.score(fs, [row("L1")], [row("P1"),row("P2")], "base")
        self.assertEqual(duplicated["strict"]["tp"], 1)
        self.assertEqual(len(duplicated["waterfall"]["duplicatePredictions"]), 1)

    def test_03_03_exact_canonical_locations(self):
        fs = [file(), file("R02", "b",path="beta.py")]
        ls = [row("L1"), row("L2", "R02")]
        ps = [point("P1", 12), point("P2", 10, f="R02"), row("P3", start=11)]
        report = score.score(fs, ls, ps, "base")
        self.assertEqual(report["strict"]["tp"], 1)
        self.assertEqual(report["strict"]["fp"], 2)
        self.assertEqual(report["strict"]["fn"], 1)
        self.assertEqual(report["canonical"]["tp"], 1)
        self.assertEqual(report["waterfall"]["anchorOnlyPairs"], [("L1","P1")])
        self.assertEqual(report["waterfall"]["strictOnlyPairs"], [("L2","P2")])
        independent = dict(point("P1"), anchorStart=12, anchorEnd=12)
        separate = score.score([file()], [row("L1")], [independent], "base")
        self.assertEqual((separate["strict"]["tp"], separate["canonical"]["tp"]),(1,1))
        absent = dict(independent,anchorStart=None,anchorEnd=None)
        separate = score.score([file()], [row("L1")], [absent], "base")
        self.assertEqual((separate["strict"]["tp"], separate["canonical"]["tp"]),(1,0))
        raw_absent = dict(independent,start=None,end=None)
        separate = score.score([file()], [row("L1")], [raw_absent], "base")
        self.assertEqual((separate["strict"]["tp"], separate["canonical"]["tp"]),(0,1))
        self.assertEqual(separate["coverage"]["unlocatedEligiblePredictions"],1)
        # Another file with exact same location and identity is never a match.
        cross = score.score(fs, [row("L1"),row("L2","R02",start=30,end=38,anchor=32,anchor_end=34)], [row("P1","R02")], "base")
        self.assertEqual(cross["strict"]["tp"], 0)

    def test_03_03_unicode_raw_coordinate_validation(self):
        # UTF-8 BOM preserved, code points not bytes or UTF-16, CRLF preserved.
        fixture = "\ufeff\t𐐷x\r\nf()\r\n"
        data = fixture.encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"a").mkdir()
            p = root/"a"/"alpha.py"
            p.write_bytes(data)
            fs = [dict(file(path="a/alpha.py"), length=len(fixture), sha256=hashlib.sha256(data).hexdigest())]
            start = fixture.index("f")
            label = row("L", start=start, end=start+3, anchor=start, anchor_end=start+1)
            raw = {"coordinateSystem":"one-based-utf16","line":2,"column":1,"anchorLine":2,"anchorColumn":1}
            exact = point("P", start,raw=raw)
            report = score.score(fs, [label], [exact], "base", root)
            self.assertTrue(report["sourceVerified"])
            self.assertEqual(report["strict"]["tp"], 1)
            wrong = point("P", start+1)
            self.assertEqual(score.score(fs,[label],[wrong],"base",root)["strict"]["tp"],0)
            with self.assertRaises(score.Invalid):
                score.score(fs,[label],[dict(wrong,raw=raw)],"base",root)
            with self.assertRaises(score.Invalid):
                score.score(fs,[label],[dict(exact,anchorStart=start+1,anchorEnd=start+1)],"base",root)
            with self.assertRaises(score.Invalid):
                score.score(fs,[label],[dict(exact,start=None,end=None)],"base",root)
            self.assertEqual(score.utf16_point(fixture,1,3),2)
            self.assertIsNone(score.utf16_point(fixture,1,4))  # middle of astral UTF-16 surrogate pair
            self.assertEqual(score.utf16_point(fixture,1,6),4) # end before CRLF
            self.assertIsNone(score.utf16_point(fixture,1,7))
            self.assertIsNone(score.utf16_point("one\rtwo",1,1))
            unlocated = dict(exact,start=None,end=None,raw=dict(raw,line=1,column=4))
            result = score.score(fs,[label],[unlocated],"base",root)
            self.assertEqual((result["strict"]["tp"], result["canonical"]["tp"]),(0,1))
            no_anchor = dict(exact,anchorStart=None,anchorEnd=None,raw=dict(raw,anchorLine=None,anchorColumn=None))
            result = score.score(fs,[label],[no_anchor],"base",root)
            self.assertEqual((result["strict"]["tp"],result["canonical"]["tp"]),(1,0))
            p.write_bytes(data + b"x")
            with self.assertRaises(score.Invalid):
                score.score(fs,[label],[exact],"base",root)
            p.unlink()
            (root/"other").write_bytes(data)
            p.symlink_to(root/"other")
            with self.assertRaises(score.Invalid):
                score.score(fs,[label],[exact],"base",root)

    def test_03_04_semantic_evidence_and_recommendation(self):
        fs = [file()]
        l = row("L", recommendation={"status":"conditional","warranted":True})
        p = row("P", family="SHA256", role="verification", evidenceTier="source-only",
                recommendation={"status":"definite","runtimeAssumptionDisclosed":False}, purpose="unknown")
        report = score.score(fs, [l], [p], "base")
        self.assertEqual(report["strict"]["tp"], 0)
        self.assertEqual(report["semantic"]["family"]["correct"], 0)
        self.assertEqual(report["semantic"]["operation"]["correct"], 1)
        self.assertEqual(report["semantic"]["purpose"]["known"], 1)
        self.assertEqual(report["semantic"]["purpose"]["correct"], 0)
        self.assertEqual(report["recommendations"]["misleadingDefinite"], 1)
        p = row("P", recommendation={"status":"conditional","runtimeAssumptionDisclosed":True})
        report = score.score(fs,[l],[p],"base")
        self.assertEqual(report["strict"]["tp"], 1)
        self.assertEqual(report["recommendations"]["warranted"], 1)
        unknown = row("P",operation="unknown",evidenceTier="bound-static")
        uncertain = score.score(fs,[l],[unknown],"base")
        self.assertEqual((uncertain["strict"]["tp"],uncertain["strict"]["fp"]),(0,1))
        self.assertEqual(uncertain["coverage"]["unknownDefiniteClaims"],1)
        wrong = row("P",family="SHA256",recommendation={"status":"definite"})
        warranted_reference = dict(l,recommendation={"status":"definite","warranted":True})
        report = score.score(fs,[warranted_reference],[wrong],"base")
        self.assertEqual(report["recommendations"]["warranted"],0)
        self.assertEqual(report["recommendations"]["misleadingDefinite"],1)
        text = row("TEXT",inclusion="excluded",reason="name-only",evidenceTier="text",recommendation={"status":"definite"})
        report = score.score(fs,[warranted_reference],[text],"base")
        self.assertEqual(report["recommendations"]["warranted"],0)
        self.assertEqual(report["recommendations"]["misleadingDefinite"],1)
        self.assertEqual(report["strict"]["fp"],0)  # secondary recommendation gate, not primary FP
        ambiguity = score.score(fs,[row("L1"),row("L2",operation="verify")],
                                [row("P1",operation="verify"),row("P2")],"base")
        self.assertEqual(ambiguity["strict"]["tp"],2)
        self.assertEqual(ambiguity["semanticAmbiguities"],[{"file":"R01","anchorStart":12,"labelIds":["L1","L2"],"predictionIds":["P1","P2"],"possiblePairs":4}])
        p["role"] = "verification"
        report = score.score(fs,[l],[p],"base")
        self.assertEqual(report["strict"]["tp"],1)
        self.assertEqual(report["semantic"]["role"]["correct"],0)

    def test_03_05_groups_and_coverage(self):
        fs = [file(), file("R02","b",path="beta.js",language="javascript",status="unavailable"),dict(file("R03","c",path="gamma.py"),zeroEligibleReason="source-reviewed empty")]
        ls = [row("L1"),row("L2","R02"),row("L3","R02",inclusion="unknown",reason="unsupported dependency")]
        ps = [row("P1"),row("P2",inclusion="unknown",reason="unresolved",family="unknown"),
              row("P3","R02",inclusion="excluded",reason="text-only",evidenceTier="text")]
        r = score.score(fs,ls,ps,"base")
        self.assertEqual((r["strict"]["tp"],r["strict"]["fp"],r["strict"]["fn"]), (1,0,1))
        self.assertEqual(r["parsedPopulationStrict"]["recall"],1)
        self.assertEqual(r["strict"]["recall"],0.5)
        self.assertEqual(r["coverage"]["unavailableExpected"],1)
        self.assertEqual(r["coverage"]["abstentions"],1)
        self.assertEqual(r["coverage"]["textOnlyPredictions"],1)
        self.assertEqual(r["slices"]["language"]["javascript"]["unsupportedOperations"],1)
        self.assertEqual(r["slices"]["repo"]["c"]["precision"],None)
        self.assertEqual(r["macro"]["repo"]["recall"],0.5)
        self.assertEqual(r["leaveOneRepoOut"]["a"]["fn"],1)
        self.assertEqual(r["leaveOneRepoOut"]["b"]["fn"],0)
        excluded = row("L4",inclusion="excluded",reason="out-of-scope positive")
        exclusions = score.score(fs,ls+[excluded],ps,"base")
        self.assertEqual(exclusions["slices"]["repo"]["a"]["excludedReferences"],1)
        self.assertIsNone(exclusions["slices"]["repo"]["a"]["knownNegatives"])
        explicit = dict(excluded,id="L5",negativeControl=True,reason="source-reviewed negative control")
        negatives = score.score(fs,ls+[excluded,explicit],ps,"base")
        self.assertEqual(negatives["slices"]["repo"]["a"]["knownNegatives"],1)
        self.assertEqual(negatives["slices"]["repo"]["a"]["excludedReferences"],2)
        self.assertEqual(negatives["strict"],r["strict"])

    def test_03_06_cli_and_frozen_comparison(self):
        fs = [file()]
        ls = [row("L")]
        old = [row("Pold",family="SHA256")]
        new = [row("Pnew")]
        base = score.score(fs,ls,old,"base")
        final = score.score(fs,ls,new,"final")
        comparison = score.compare(base,final)
        self.assertEqual(comparison["relativeErrorReduction"], 1)
        self.assertEqual(comparison["recoveredLabels"],["L"])
        self.assertFalse(comparison["fileAdmissionChanged"])
        none = score.score(fs,ls,[],"base")
        claim_change = score.compare(none,final)
        self.assertTrue(claim_change["claimCoverageChanged"])
        self.assertFalse(claim_change["coverageChanged"])
        admission_files = [dict(fs[0],base="unavailable")]
        old_unavailable = score.score(admission_files,ls,[],"base")
        new_available = score.score(admission_files,ls,new,"final")
        admission_change = score.compare(old_unavailable,new_available)
        self.assertTrue(admission_change["fileAdmissionChanged"])
        self.assertEqual(admission_change["fileAdmissionTransitions"],{"R01":{"base":"unavailable","final":"parsed"}})
        with self.assertRaises(score.Invalid):
            score.compare(base, score.score(fs,[row("L",purpose="changed")],new,"final"))
        # Independent arithmetic from compact row endpoints (no production tally).
        for result in (base, final):
            counts = [0,0,0]
            for rec in result["rows"]["strict"]:
                counts[0 if rec["label"] and rec["prediction"] else 1 if rec["prediction"] else 2]+=1
            self.assertEqual(tuple(counts),tuple(result["strict"][k] for k in ("tp","fp","fn")))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, rows in (("fs",fs),("ls",ls),("ps",new)):
                (root/name).write_text("".join(json.dumps(r)+"\n" for r in rows))
            out = root/"result"
            proc = subprocess.run([sys.executable,"-I","-B",str(Path(__file__).with_name("benchmark-v3-score.py")), "score",
                                   "--manifest",str(root/"fs"),"--labels",str(root/"ls"),"--predictions",str(root/"ps"), "--phase","final","--out",str(out)], capture_output=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            output = json.loads(out.read_bytes())
            self.assertEqual(output["strict"]["tp"],1)
            self.assertEqual(output["rawInputSha256"]["labels"],hashlib.sha256((root/"ls").read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
