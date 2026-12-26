// Parse only approved source bytes supplied by the Python manifest validator.
// Never load source as a module: the parser builds syntax trees only.
import ts from 'typescript';
import { readFileSync } from 'node:fs';
const source = readFileSync(0, 'utf8');
const file = ts.createSourceFile(process.argv[2], source, ts.ScriptTarget.Latest, true);
function point(offset) {
  const {line, character} = file.getLineAndCharacterOfPosition(offset);
  return [line + 1, character + 1];
}
const calls = [];
function walk(node) {
  if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
    calls.push({anchor: point(node.getStart(file)), end: point(node.getEnd()), callee: ts.isIdentifier(node.expression) ? node.expression.text : ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : 'dynamic', kind: ts.isNewExpression(node) ? 'new' : 'call'});
  }
  ts.forEachChild(node, walk);
}
walk(file);
console.log(JSON.stringify({diagnostics: file.parseDiagnostics.length, calls}));
