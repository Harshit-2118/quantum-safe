"""Replay native frontends on sealed development sources. Never build fixtures."""
import ast
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PLAN = HERE / "depth-controls/depth-plan.json"
DIGEST = "8442c7b51d6db453a85240350daaceae17c53570b75554ac38cdd33dc649a65c"


def profile(files):
    """Only the explicitly selected synthetic JSON profile, with no ambient settings."""
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate-key")
        return dict(pairs)
    try:
        config, = [json.loads(f["source"], object_pairs_hook=unique)
                   for f in files if f["path"].endswith(".json")]
        code, = [f for f in files if f["path"].endswith(".py")]
    except ValueError:
        return {"status": "rejected", "facts": []}
    facts = []
    if isinstance(config, dict) and isinstance(config.get("digest"), str):
        family = {"sha256": "SHA-256", "sha512": "SHA-512"}.get(config["digest"].lower())
        # Deliberately narrow grammar. Reject rebinding, dynamic selectors and wrappers.
        body = ast.parse(code["source"]).body
        if family and len(body) == 2 and isinstance(body[0], ast.Import) and len(body[0].names) == 1:
            name = body[0].names[0]
            alias = name.asname or name.name
            call = body[1].value if isinstance(body[1], ast.Expr) else None
            if (name.name == "hashlib" and alias != "settings" and isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute) and call.func.attr == "new"
                    and isinstance(call.func.value, ast.Name) and call.func.value.id == alias
                    and len(call.args) in (1, 2) and not call.keywords
                    and isinstance(call.args[0], ast.Subscript)
                    and isinstance(call.args[0].value, ast.Name) and call.args[0].value.id == "settings"
                    and isinstance(call.args[0].slice, ast.Constant) and call.args[0].slice.value == "digest"):
                facts.append(dict(path=code["path"], line=call.lineno, provider="hashlib",
                                  family=family, role="digest", evidence="bound-static"))
    return {"status": "selected", "facts": facts}


def build_go(tmp):
    go = shutil.which("go")
    if not go:
        return None
    exe = tmp / ("parser.exe" if os.name == "nt" else "parser")
    env = {k: os.environ[k] for k in ("SystemRoot", "PATH", "GOROOT") if k in os.environ}
    env.update(GOENV="off", GO111MODULE="off", GOTOOLCHAIN="local", GOPROXY="off",
               GOWORK="off", CGO_ENABLED="0", GOCACHE=str(tmp/"cache"), GOPATH=str(tmp/"gopath"),
               TEMP=str(tmp), TMP=str(tmp), HOME=str(tmp))
    subprocess.run([go, "build", "-trimpath", "-buildvcs=false", "-o", str(exe),
                    str(HERE/"go-source-worker.go")], cwd=tmp, env=env, check=True, timeout=120)
    return exe


def contexts(files):
    # Lexical surroundings only. No framework authority or execution inference.
    rows = []
    def walk(node, scope):
        if isinstance(node, ast.Call) and scope:
            prefix = lines[node.lineno-1].encode()[:node.col_offset].decode()
            rows.append([file["path"], node.lineno, len(prefix.encode("utf-16-le"))//2+1, scope])
        if isinstance(node, ast.ExceptHandler):
            scope = "exception-only"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = "declared-body"
            for dec in node.decorator_list:
                if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr in ("get", "post", "route") and dec.args
                        and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str)
                        and dec.args[0].value.startswith("/")):
                    scope = "route-body"
            for stmt in node.body:
                walk(stmt, scope)
            return
        if isinstance(node, ast.With) and any(isinstance(i.context_expr, ast.Call)
                and ast.unparse(i.context_expr.func) == "pytest.raises" for i in node.items):
            scope = "expected-exception"
        for child in ast.iter_child_nodes(node):
            walk(child, scope)
    for file in files:
        if file["path"].endswith(".py"):
            lines = file["source"].splitlines()
            try:
                walk(ast.parse(file["source"]), None)
            except SyntaxError:
                continue
    return rows


def replay():
    raw = PLAN.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("development scope changed")
    java = runpy.run_path(str(HERE/"java-depth-scan.py"))
    go = runpy.run_path(str(HERE/"go-depth-scan.py"))
    frameworks = (HERE/"depth-controls/framework-triples-plan.json").read_bytes()
    if hashlib.sha256(frameworks).hexdigest() != "7703aa6e32e9717adfaf75be96a33d447a1f9c4bd23186f3556ff80d5061d8a0":
        raise ValueError("framework inputs changed")
    out = {"contexts": {case["id"]: contexts(case["files"])
                        for case in json.loads(raw)["cases"] + json.loads(frameworks)["fixtures"]}}
    with tempfile.TemporaryDirectory() as temp:
        exe = build_go(Path(temp))
        if exe:
            # A digest qualifier needs an unshadowed imported factory, not its spelling.
            for binding, expected in (("", {"digest": "SHA-256"}), ("s:=other;", {})):
                code = ('package example\nimport ("crypto/hmac"; s "crypto/sha256")\n'
                        'func test(){' + binding + '_=hmac.New(s.New,key)}')
                files = [(hashlib.sha256(code.encode()).hexdigest(), code.encode(), code)]
                probe = subprocess.run([str(exe)], cwd=temp, input=go["encode"](files),
                                       capture_output=True, timeout=15, check=True)
                row = go["validate"](go["decode"](probe.stdout), files)["files"][0]
                if [fact["configuration"] for fact in row["observations"]] != [expected]:
                    raise ValueError("Go digest provenance control failed")
        jvm = shutil.which("java")
        for case in json.loads(raw)["cases"]:
            key, lang = case["id"], case["language"]
            if "explicit-synthetic-profile-selected" in case["requirements"]:
                out[key] = profile(case["files"])
            if lang not in ("go", "java"):
                continue
            files = [(f["sha256"], f["source"].encode(), f["source"]) for f in case["files"]]
            if lang == "go" and exe:
                child = subprocess.run([str(exe)], cwd=temp, input=go["encode"](files),
                                       capture_output=True, timeout=15, check=True)
                out[key] = go["validate"](go["decode"](child.stdout), files)
            elif lang == "java" and jvm:
                out[key] = java["scan"](files, [], {}, jvm, recover=True)
            else:
                out[key] = {"status": "parser-unavailable"}
    return out


if __name__ == "__main__":
    print(json.dumps(replay()))
