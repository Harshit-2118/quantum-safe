"""Versioned TLS worker wrapper: add conservative AST-backed coverage reasons."""
import ast
import json
from pathlib import Path
import runpy
import sys

root = Path(__file__).resolve().parents[2]
worker = runpy.run_path(str(root / "src/lib/python-tls-flow.py"))
raw = sys.stdin.buffer.read(8 * 1024 * 1024 + 1)
if len(raw) > 8 * 1024 * 1024:
    print(json.dumps({"wire": {"status": "rejected"}, "unsupported": []}))
    raise SystemExit(2)
result = worker["versioned_batch"](raw)
rows = []
if result.get("status") in ("ok", "partial"):
    request = json.loads(raw)
    for i, item in enumerate(request["inputs"]):
        source = item["source"]
        if result["results"][i]["limited"] or not ("aiohttp" in source or "httpx" in source and "async" in source):
            continue
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            continue
        imports = set()
        async_seen = False
        await_seen = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                imports.add(node.module.split(".")[0])
            elif isinstance(node, ast.AsyncFunctionDef):
                async_seen = True
            elif isinstance(node, ast.Await):
                await_seen = True
        # These are conservative coverage signals only; neither a provider
        # operation nor runtime behavior is inferred from declarations.
        if "aiohttp" in imports:
            rows.append({"index": i, "reason": "unsupported-provider"})
        elif "httpx" in imports and async_seen and await_seen:
            rows.append({"index": i, "reason": "unsupported-form"})
print(json.dumps({"wire": result, "unsupported": rows}, sort_keys=True, separators=(",", ":")))
