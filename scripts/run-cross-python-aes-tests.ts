import { spawnSync } from "node:child_process";
import path from "node:path";

const python = process.env.QS_TEST_PYTHON || (process.platform === "win32" ? "python" : "python3");
const run = spawnSync(python, ["-I", "-S", path.resolve("scripts/test-cross-python-aes.py")], { stdio: "inherit" });
if (run.error) console.error(run.error.message);
process.exitCode = run.status ?? 1;
