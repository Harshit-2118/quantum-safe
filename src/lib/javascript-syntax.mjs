// TypeScript parses some TS-only constructs into a JavaScript AST without a
// parse error. Its syntactic diagnostics perform the extra JS grammar pass.
// An empty in-memory program needs no target files, libraries or resolution.
const programs = new WeakMap();

export function invalidSyntax(t, source) {
  let program = programs.get(t);
  if (!program) {
    const host = {
      getSourceFile: () => undefined, getDefaultLibFileName: () => "",
      writeFile: () => { throw new Error("read-only syntax host"); },
      getCurrentDirectory: () => "/", getDirectories: () => [],
      fileExists: () => false, readFile: () => undefined,
      getCanonicalFileName: name => name, useCaseSensitiveFileNames: () => true,
      getNewLine: () => "\n",
    };
    program = t.createProgram([], { allowJs: true, noLib: true, noResolve: true, types: [] }, host);
    programs.set(t, program);
  }
  return program.getSyntacticDiagnostics(source).length !== 0;
}
