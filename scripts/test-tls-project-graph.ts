/** Closed resolver tests. Virtual filenames are inert and need not exist on disk. */
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { canonicalTlsPath, TlsProjectGraph, TLS_PROJECT_GRAPH_LIMITS } from "../src/lib/tls-project-graph";

const make = (...files: string[]) => new TlsProjectGraph(["main.ts", ...files]);
const row = (id: string, expected: string, run: () => void) => ({ id, expected, run });
const cases = [
  row("G01", "Use the exact admitted local source", () => {
    assert.deepEqual(make("helper.ts").resolveNode("main.ts", "./helper.ts"), { status: "resolved", path: "helper.ts" });
  }),
  row("G02", "Resolve an admitted in-root parent and dot segment", () => {
    assert.deepEqual(new TlsProjectGraph(["a/main.ts", "share/x.ts"]).resolveNode("a/main.ts", "../share/./x"),
      { status: "resolved", path: "share/x.ts" });
  }),
  row("G03", "Normalize virtual platform selectors without a real filesystem", () => {
    assert.deepEqual(new TlsProjectGraph(["a\\main.ts", "a\\helper.ts"]).resolveNode("a\\main.ts", ".\\helper.ts"),
      { status: "resolved", path: "a/helper.ts" });
  }),
  row("G04", "Malformed caller filenames never create a virtual root", () => {
    for (const from of ["/outside.ts", "\\\\server\\share\\a.ts", "C:\\inside.ts", "a\u0000.ts", "folder/"]) {
      assert.equal(canonicalTlsPath(from), undefined);
      assert.equal(make("helper.ts").resolveNode(from, "./helper.ts").status, "unsupported");
    }
  }),
  row("G05", "Reject a temporary root escape even if the final lexical path could re-enter", () => {
    assert.equal(make("helper.ts").resolveNode("main.ts", "../unused/../helper.ts").status, "unsupported");
  }),
  row("G06", "Reject absolute, drive, UNC, remote and encoded path spellings", () => {
    const graph = make("helper.ts");
    for (const specifier of ["/helper.ts", "C:helper.ts", "\\\\server\\helper.ts", "https://host/x.ts", "file:///helper.ts",
      "./helper.ts?flavor=node", "./helper.ts#part", "./%68elper.ts"]) assert.equal(graph.resolveNode("main.ts", specifier).status, "unsupported");
  }),
  row("G07", "Resolve a single extensionless candidate; detect extension competition", () => {
    assert.equal(make("helper.ts").resolveNode("main.ts", "./helper").status, "resolved");
    assert.equal(make("helper.ts", "helper.js").resolveNode("main.ts", "./helper").status, "ambiguous");
  }),
  row("G08", "Resolve directory index only when a directory spelling requests it", () => {
    const graph = make("pkg.ts", "pkg/index.ts");
    assert.equal(graph.resolveNode("main.ts", "./pkg").status, "ambiguous");
    assert.deepEqual(graph.resolveNode("main.ts", "./pkg/"), { status: "resolved", path: "pkg/index.ts" });
  }),
  row("G09", "An explicit source extension wins without consulting emitted fallbacks", () => {
    assert.deepEqual(make("helper.js", "helper.ts", "helper.tsx").resolveNode("main.ts", "./helper.js"),
      { status: "resolved", path: "helper.js" });
  }),
  row("G10", "Unambiguous explicit emitted JavaScript suffix maps to the admitted TypeScript form", () => {
    const graph = make("helper.ts", "esm.mts", "cjs.cts");
    for (const [spec, file] of [["./helper.js","helper.ts"],["./esm.mjs","esm.mts"],["./cjs.cjs","cjs.cts"]]) {
      assert.deepEqual(graph.resolveNode("main.ts", spec), { status: "resolved", path: file });
    }
  }),
  row("G11", "Competing emitted-JavaScript source fallbacks remain ambiguous", () => {
    assert.equal(make("helper.ts", "helper.tsx").resolveNode("main.ts", "./helper.js").status, "ambiguous");
  }),
  row("G12", "Non-source and declaration-only paths do not supply runtime bindings", () => {
    const graph = make("schema.json", "typed.d.ts", "helper.ts");
    for (const spec of ["./schema.json", "./typed.d.ts"]) assert.equal(graph.resolveNode("main.ts", spec).status, "unsupported");
    assert.equal(graph.resolveNode("main.ts", "./helper.jsx").status, "missing");
  }),
  row("G13", "Opaque packages do not resolve to an admitted local lookalike", () => {
    const graph = make("https.ts", "node_modules/a/index.ts");
    assert.equal(graph.resolveNode("main.ts", "https").status, "external");
    assert.equal(graph.resolveNode("main.ts", "node:https").status, "external");
    assert.equal(graph.resolveNode("main.ts", "@scope/package/subpath").status, "external");
    assert.equal(graph.resolveNode("main.ts", "a").status, "external");
    assert.deepEqual(graph.resolveNode("main.ts", "./https"), { status: "resolved", path: "https.ts" });
  }),
  row("G14", "Build-tool and package-import aliases are unsupported, not external providers", () => {
    const graph = make("x.ts");
    for (const spec of ["@/x", "~/x", "#configured"]) assert.equal(graph.resolveNode("main.ts", spec).status, "unsupported");
  }),
  row("G15", "Excluded or unadmitted files and callers are not consulted", () => {
    const graph = make("present.ts");
    assert.equal(graph.resolveNode("main.ts", "./excluded").status, "missing");
    assert.equal(graph.resolveNode("excluded.ts", "./present").status, "missing");
    assert.equal(graph.resolveNode("excluded.ts", "node:https").status, "missing");
  }),
  row("G16", "Duplicate admitted paths and normalized aliases are quarantined", () => {
    const graph = make("a.ts", "a.ts", "pkg/b.ts", "pkg//./b.ts", "untouched.ts");
    assert.equal(graph.metrics().ambiguousPaths, 2);
    assert.equal(graph.resolveNode("main.ts", "./a.ts").status, "ambiguous");
    assert.equal(graph.resolveNode("main.ts", "./pkg/b").status, "ambiguous");
    assert.equal(graph.resolveNode("pkg/b.ts", "node:https").status, "ambiguous");
    assert.equal(graph.resolveNode("main.ts", "./untouched").status, "resolved");
  }),
  row("G17", "Case-distinct modules stay distinct without case-insensitive guessing", () => {
    const graph = make("Foo.ts", "foo.ts");
    assert.deepEqual(graph.resolveNode("main.ts", "./Foo"), { status: "resolved", path: "Foo.ts" });
    assert.deepEqual(graph.resolveNode("main.ts", "./foo"), { status: "resolved", path: "foo.ts" });
    assert.equal(graph.resolveNode("main.ts", "./FOO").status, "missing");
  }),
  row("G18", "Unicode identity uses exact spelling, not locale or normalization", () => {
    const graph = make("🧪/café.ts", "🧪/cafe\u0301.ts");
    for (const stem of ["🧪/café", "🧪/cafe\u0301"]) {
      assert.deepEqual(graph.resolveNode("main.ts", "./" + stem), { status: "resolved", path: stem + ".ts" });
    }
  }),
  row("G19", "Admission order cannot change a unique or ambiguous lookup", () => {
    const paths = ["main.ts", "one.ts", "dupe.ts", "dupe/index.ts", "same/x.ts", "same\\x.ts"];
    const forward = new TlsProjectGraph(paths), reverse = new TlsProjectGraph([...paths].reverse());
    for (const spec of ["./one", "./dupe", "./same/x", "./absent"]) {
      assert.deepEqual(forward.resolveNode("main.ts", spec), reverse.resolveNode("main.ts", spec));
    }
    assert.deepEqual(forward.metrics(), reverse.metrics());
  }),
  row("G20", "Parallel projects and rescans do not share prior resolution", () => {
    const first = make("x.ts"), second = make("x.js"), edited = make();
    assert.equal(first.resolveNode("main.ts", "./x").path, "x.ts");
    assert.equal(second.resolveNode("main.ts", "./x").path, "x.js");
    assert.equal(edited.resolveNode("main.ts", "./x").status, "missing");
    assert.equal(first.resolveNode("main.ts", "./x").path, "x.ts");
  }),
  row("G21", "Oversize admission blocks conservatively instead of depending on caller order", () => {
    const files = Array.from({ length: TLS_PROJECT_GRAPH_LIMITS.paths }, (_, i) => `input${i}.ts`);
    const exact = new TlsProjectGraph(files);
    assert.equal(exact.resolveNode("input0.ts", "./input1").status, "resolved");
    const capped = new TlsProjectGraph([...files, "one-too-many.ts"]);
    assert.equal(capped.resolveNode("input0.ts", "./input1").status, "budget");
    assert.equal(capped.metrics().fileLimitReached, true);
    assert.equal(capped.metrics().admittedPaths, 0);
  }),
  row("G22", "Bound unique lookups; cached results remain available and appear as scoped budget", () => {
    const graph = make("x.ts");
    assert.equal(graph.resolveNode("main.ts", "./x").status, "resolved");
    for (let i = 1; i < TLS_PROJECT_GRAPH_LIMITS.resolutions; i++) {
      assert.equal(graph.resolveNode("main.ts", "./absent" + i).status, "missing");
    }
    assert.equal(graph.resolveNode("main.ts", "./over-budget").status, "budget");
    assert.equal(graph.resolveNode("main.ts", "./x").status, "resolved");
    assert.equal(graph.metrics().resolutions, TLS_PROJECT_GRAPH_LIMITS.resolutions);
    assert.equal(graph.metrics().resolutionLimitReached, true);
  }),
  row("G23", "Equivalent virtual path spellings share a single lookup key", () => {
    const graph = make("pkg/x.ts");
    for (const spec of ["./pkg/x", "./pkg/./x", ".\\pkg\\x"]) assert.equal(graph.resolveNode("main.ts", spec).status, "resolved");
    assert.equal(graph.metrics().resolutions, 1);
  }),
  row("G24", "Root directory index is available without creating a real path", () => {
    assert.deepEqual(new TlsProjectGraph(["pkg/main.ts", "index.ts"]).resolveNode("pkg/main.ts", "../"),
      { status: "resolved", path: "index.ts" });
  }),
  row("G25", "Unbounded lexical depth and oversized components fail closed", () => {
    assert.equal(canonicalTlsPath("a/".repeat(49) + "x.ts"), undefined);
    assert.equal(canonicalTlsPath("a".repeat(256) + ".ts"), undefined);
    assert.equal(make().resolveNode("main.ts", "./" + "q".repeat(513)).status, "unsupported");
  }),
  row("G26", "A path lookup is not traversal or proof of import execution", () => {
    const graph = new TlsProjectGraph(["a.ts", "b.ts"]);
    assert.equal(graph.resolveNode("a.ts", "./b").path, "b.ts");
    assert.equal(graph.resolveNode("b.ts", "./a").path, "a.ts");
    assert.equal(graph.metrics().resolutions, 2);
  }),
  row("G27", "Malformed admissions are isolated and metrics contain no filenames", () => {
    const graph = make("SYNTHETIC_PRIVATE/input.ts", "../outside.ts", "");
    assert.equal(graph.metrics().rejectedPaths, 2);
    assert.equal(graph.metrics().admittedPaths, 2);
    assert(!JSON.stringify(graph.metrics()).includes("SYNTHETIC_PRIVATE"));
  }),
  row("G28", "Returned results cannot be altered to poison cached evidence", () => {
    const graph = make("x.ts");
    const resolved = graph.resolveNode("main.ts", "./x");
    assert.equal(Reflect.set(resolved, "path", "different.ts"), false);
    assert.equal(graph.resolveNode("main.ts", "./x").path, "x.ts");
  }),
];

for (const test of cases) test.run();
const output = process.argv.indexOf("--report");
if (output >= 0) {
  const rows = cases.map(test => [
    test.id, "shared-graph", "resolver", test.expected, "no shared TLS resolver", "verified native lookup",
    "pass", `scripts/test-tls-project-graph.ts#${test.id}`,
  ]);
  writeFileSync(process.argv[output + 1], [["ID","language","category","expected","baseline","candidate","status","test reference"], ...rows]
    .map(fields => fields.map(text => `"${text.replace(/"/g, '""')}"`).join(",")).join("\n") + "\n", "utf8");
}
console.log(`TLS virtual Node path resolver: ${cases.length} cases passed (no AST, filesystem lookup, or target execution).`);
