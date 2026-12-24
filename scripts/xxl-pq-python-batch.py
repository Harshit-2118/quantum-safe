"""Run isolated inert source cases through the trusted parser worker, not target code."""
import json
import runpy
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
worker = runpy.run_path(str(root / "src/lib/python-pq-inventory.py"))
cases = json.load(sys.stdin)
if not isinstance(cases, list) or len(cases) > 256:
    raise ValueError("bounded list required")
print(json.dumps([worker["scan"](c) for c in cases], sort_keys=True, separators=(",", ":")))
