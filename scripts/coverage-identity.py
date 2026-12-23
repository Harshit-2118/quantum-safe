"""Hashes a closed scanner-owned execution scope; does not imply signed provenance."""
import hashlib
import json
from pathlib import Path
import re

ALLOWLIST = "scripts/fixtures/coverage-execution-scope.txt"
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*\Z")
MAX_BYTES = 8 * 1024 * 1024

def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()

def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")

def safe(root, name):
    parts = name.split("/")
    if ((not TOKEN.fullmatch(name) and name!=".github/workflows/linux.yml") or any(x in {"", ".", ".."} for x in parts) or
        any(x in name.casefold() for x in ("holdout", "reserved", "reviewer-draft", "private-project",
                                          "frozen-evaluation", "node_modules", "__pycache__"))):
        raise ValueError("invalid execution path")
    path = root
    for part in parts:
        path /= part
        junction = getattr(path, "is_junction", lambda: False)
        if path.is_symlink() or junction() or not path.resolve().is_relative_to(root):
            raise ValueError("linked or external execution path")
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError("missing or oversize execution input")
    return path

def scoped_tree(root):
    root = Path(root).resolve()
    paths = safe(root, ALLOWLIST).read_bytes().decode("ascii").splitlines()
    if not paths or paths != sorted(set(paths)) or ALLOWLIST not in paths:
        raise ValueError("execution scope is not a sorted unique allowlist")
    files = {name:sha_bytes(safe(root,name).read_bytes()) for name in paths}
    return {"files":files,"contentSha256":sha_bytes(canonical(files))}

def request(tree, lanes, artifacts=None):
    body={"protocol":"coverage-evidence-2","contentSha256":tree["contentSha256"],
          "lanes":lanes,"artifacts":artifacts}
    return {**body,"runSha256":sha_bytes(canonical(body))}

def bound_artifacts(root, baseline_patch, baseline_manifest, delta_patch, delivery_manifest, reader):
    # Authenticate hashes against supplied bytes and verify every affected current
    # file against final hashes. This is not authentication of the human author.
    base=reader(baseline_manifest)
    final=reader(delivery_manifest)
    base_sha=sha_bytes(baseline_patch.read_bytes())
    delta_sha=sha_bytes(delta_patch.read_bytes())
    pinned="749c68003d97f42256fb91e54ab37416243e8936"
    if (base.get("baseSha")!=pinned or final.get("baseSha")!=pinned
        or base.get("patchSha256")!=base_sha or final.get("baselinePatchSha256")!=base_sha
        or final.get("deltaSha256")!=delta_sha):
        raise ValueError("artifact digest mismatch")
    def changed(data):
        text=data.decode("utf-8","strict")
        return re.findall(r"^diff --git a/(\S+) b/\1$",text,re.M)
    baseline_paths=changed(baseline_patch.read_bytes())
    delta_paths=changed(delta_patch.read_bytes())
    originals=base["files"]
    final_rows=final["files"]
    if (len(set(baseline_paths))!=len(baseline_paths) or len(set(delta_paths))!=len(delta_paths)
        or set(baseline_paths)!=originals.keys()
        or len(delta_paths)!=len(final_rows) or set(delta_paths)!={r["path"] for r in final_rows}):
        raise ValueError("patch headers disagree with target hash table")
    targets=dict(originals)
    for rec in final_rows:
        name=rec["path"]
        if name in originals and originals[name]!=rec["beforeSha256"]:
            raise ValueError("delta baseline hash disagreement")
        targets[name]=rec["afterSha256"]
    for name,value in targets.items():
        if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}",value):
            raise ValueError("invalid reconstructed digest")
        if sha_bytes(safe(Path(root).resolve(),name).read_bytes())!=value:
            raise ValueError("reconstructed content does not match artifact manifest")
    return {"baseSha":pinned,"baselinePatchSha256":base_sha,"deltaSha256":delta_sha}
