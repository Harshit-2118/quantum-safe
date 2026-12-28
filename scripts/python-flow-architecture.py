"""AST/symtable-only inventory of scanner-owned Python flow implementation.

Does not import the scanner or target code. Call edges are lexical name
references and literal self-method calls, not a runtime call graph. Captured
mutable writes are conservative syntactic witnesses, not alias analysis.
"""
from __future__ import annotations

import argparse
import ast
import collections
import hashlib
import json
from pathlib import Path
import symtable


FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPES = FUNCTIONS + (ast.ClassDef, ast.Lambda, ast.ListComp, ast.SetComp,
                     ast.DictComp, ast.GeneratorExp)
MUTATORS = frozenset(("add", "append", "clear", "difference_update", "discard",
                      "extend", "insert", "intersection_update", "pop", "popitem",
                      "remove", "reverse", "setdefault", "sort", "update"))
DECISIONS = (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
             ast.Match, ast.Assert)


def table_type(table):
    return str(table.get_type().value) if hasattr(table.get_type(), "value") else table.get_type()


def inspect_source(path):
    data = path.read_bytes()
    text = data.decode("utf-8")
    tree = ast.parse(text, filename="python-flow.py")
    parent_table = symtable.symtable(text, "python-flow.py", "exec")
    children = {}
    # CPython assigns comprehensions, lambdas, defaults, etc. independent
    # lexical tables. Keep duplicate names by line, scope kind and order.
    def tables(t, parent):
        children[t.get_id()] = (t, parent)
        for c in t.get_children():
            tables(c, t)
    tables(parent_table, None)
    by_signature = collections.defaultdict(list)
    for t, _ in children.values():
        by_signature[t.get_name(), t.get_lineno(), table_type(t)].append(t)
    ast_scopes = {}
    records = {}
    function_asts = {}
    scope_asts = {}
    # Function bodies use their own scopes. Definition-time decorators,
    # annotations and defaults execute in the enclosing scope; avoid
    # incorrectly attributing those AST nodes to callee body.
    def visit_scope(node, owner, names):
        if isinstance(node, FUNCTIONS + (ast.ClassDef,)):
            kind = "class" if isinstance(node, ast.ClassDef) else "function"
            match = by_signature[node.name, node.lineno, kind]
            if len(match) != 1:
                raise ValueError("ambiguous scope table")
            t = match[0]
            qual = ".".join(names + [node.name])
            if qual in scope_asts:
                qual += "%" + str(node.lineno)
            ast_scopes[t.get_id()] = qual
            scope_asts[qual] = (node, t, owner)
            if isinstance(node, FUNCTIONS):
                function_asts[qual] = (node, t, owner)
            for statement in node.body:
                visit_scope(statement, qual, names + [node.name])
            return
        for child in ast.iter_child_nodes(node):
            visit_scope(child, owner, names)
    visit_scope(tree, "", [])
    # Python symtable gives full free symbol sets, including child-required
    # cells. Derive owner by walking table ancestry to a nonclass binding.
    def owner_of(t, name):
        _, par = children[t.get_id()]
        while par is not None:
            table_kind = table_type(par)
            try:
                sym = par.lookup(name)
            except KeyError:
                sym = None
            if table_kind != "class" and sym is not None and sym.is_local():
                return par
            _, par = children[par.get_id()]
        return None

    closure_cells = collections.defaultdict(set)
    for t, _ in children.values():
        for sym in t.get_symbols():
            if sym.is_free():
                par = owner_of(t, sym.get_name())
                if par is not None:
                    closure_cells[par.get_id()].add(sym.get_name())

    def body_nodes(node):
        def scan(n):
            if isinstance(n, SCOPES):
                return
            yield n
            for c in ast.iter_child_nodes(n):
                yield from scan(c)
        for n in node.body:
            yield from scan(n)

    def names_for_default(expr):
        return sorted({n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)})

    def root_of(expr):
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute):
            root = root_of(expr.value)
            return root + "." + expr.attr if root == "self" else root
        if isinstance(expr, ast.Subscript):
            return root_of(expr.value)
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            return root_of(expr.func.value)
        return None

    def argument_names(args):
        names = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
        if args.vararg is not None:
            names.append("*" + args.vararg.arg)
        if args.kwarg is not None:
            names.append("**" + args.kwarg.arg)
        return names

    def lexical_callee(t, owner, expr):
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id == "self":
            # Only literal self.member calls in classes; not virtual dispatch proof.
            class_owner = owner
            if class_owner in scope_asts and isinstance(scope_asts[class_owner][0], ast.ClassDef):
                target = class_owner + "." + expr.attr
                if target in function_asts:
                    return target
        if not isinstance(expr, ast.Name):
            return None
        try:
            s = t.lookup(expr.id)
        except KeyError:
            return None
        if s.is_local():
            scope = t
        elif s.is_free():
            scope = owner_of(t, expr.id)
        elif s.is_global():
            scope = parent_table
        else:
            return None
        if scope is None:
            return None
        q = ast_scopes.get(scope.get_id(), "")
        target = (q + "." if q else "") + expr.id
        return target if target in function_asts else None

    def nesting(node):
        # Maximum control nesting excluding nested callable scopes.
        controls = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With,
                    ast.AsyncWith, ast.Try, ast.TryStar, ast.ExceptHandler,
                    ast.Match, ast.match_case, ast.IfExp)
        def walk(n, depth):
            if isinstance(n, SCOPES):
                return depth
            depth += int(isinstance(n, controls))
            return max([depth] + [walk(c, depth) for c in ast.iter_child_nodes(n)])
        return max([0] + [walk(n, 0) for n in node.body])

    for qual, (node, t, owner) in function_asts.items():
        nodes = list(body_nodes(node))
        free = {s.get_name() for s in t.get_symbols() if s.is_free()}
        reads = {n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        nonlocals = sorted({s.get_name() for s in t.get_symbols() if s.is_nonlocal()})
        capture_edges = sorted(
            {(ast_scopes.get(par.get_id(), par.get_name()), name) for name in free
             if (par := owner_of(t, name)) is not None}
        )
        writes = set()
        escapes = set()
        aliases = []
        calls = []
        finallys = []
        for n in nodes:
            targets = []
            if isinstance(n, ast.Assign):
                targets = n.targets
                def pair_alias(target, source):
                    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(source, (ast.Tuple, ast.List)) and len(target.elts) == len(source.elts):
                        for item, value in zip(target.elts, source.elts):
                            pair_alias(item, value)
                    elif root_of(target) and root_of(source):
                        aliases.append((root_of(target), root_of(source), n.lineno))
                for target in targets:
                    pair_alias(target, n.value)
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                targets = [n.target]
            elif isinstance(n, ast.Delete):
                targets = n.targets
            for target in targets:
                for part in ast.walk(target):
                    if isinstance(part, (ast.Subscript, ast.Attribute, ast.Name)) and isinstance(part.ctx, (ast.Store, ast.Del)):
                        name = root_of(part)
                        if name in free or name and name.startswith("self."):
                            writes.add((name, type(n).__name__, n.lineno))
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Attribute):
                    name = root_of(n.func.value)
                    if (name in free or name and name.startswith("self.")) and n.func.attr in MUTATORS:
                        writes.add((name, n.func.attr, n.lineno))
                callee = lexical_callee(t, owner, n.func)
                if callee:
                    calls.append((n.lineno, n.col_offset, callee))
                for arg in [*n.args, *(kw.value for kw in n.keywords)]:
                    if isinstance(arg, (ast.Name, ast.Subscript, ast.Attribute)):
                        name = root_of(arg)
                        if name in free or name and name.startswith("self."):
                            escapes.add((name, n.lineno))
            if isinstance(n, (ast.Try, ast.TryStar)) and n.finalbody:
                finallys.append((n.lineno, n.finalbody[0].lineno, n.finalbody[-1].end_lineno))
        args = node.args
        pos = args.posonlyargs + args.args
        defaults = [(a.arg, names_for_default(expr)) for a, expr in zip(pos[len(pos)-len(args.defaults):], args.defaults)]
        defaults.extend((a.arg, names_for_default(expr)) for a,expr in zip(args.kwonlyargs,args.kw_defaults) if expr is not None)
        decisions = sum(isinstance(n, DECISIONS) for n in nodes) + sum(
            len(n.values)-1 for n in nodes if isinstance(n, ast.BoolOp))
        records[qual] = {
            "line":node.lineno, "endLine":node.end_lineno, "span":node.end_lineno-node.lineno+1,
            "parent":owner, "arguments":argument_names(args), "defaultReads":defaults,
            "free":sorted(free), "directFreeReads":sorted(free & reads), "cells":sorted(closure_cells[t.get_id()]),
            "nonlocals":nonlocals, "closureOwners":capture_edges, "mutationWitnesses":sorted(writes),
            "escapeWitnesses":sorted(escapes), "aliasWitnesses":sorted(aliases, key=lambda x:x[2]),
            "directCalls":sorted(calls), "finallyPaths":sorted(finallys), "decisionSites":decisions,
            "maxOwnControlNesting":nesting(node),
        }
    # Static strongly connected components; iterative graph traversal not
    # needed for this small scanner code, never applied to target modules.
    graph = {k:{row[2] for row in v["directCalls"]} for k,v in records.items()}
    def reachable(start):
        seen = set()
        pending = list(graph[start])
        while pending:
            n = pending.pop()
            if n not in seen:
                seen.add(n)
                pending.extend(graph[n]-seen)
        return seen
    reach = {k:reachable(k) for k in graph}
    left = set(graph)
    recursive = []
    while left:
        root = min(left)
        component = {n for n in left if n == root or n in reach[root] and root in reach[n]}
        if len(component) > 1 or root in reach[root]:
            recursive.append(sorted(component))
        left -= component
    analyzer = records["analyze_flow"]
    nested = [v for k,v in records.items() if k.startswith("analyze_flow.")]
    analyzer_funcs = [analyzer,*nested]
    return {
        "sha256":hashlib.sha256(data).hexdigest(),
        "lines":len(text.splitlines()),
        "summary":{
            "analyzerSpan":analyzer["span"], "analyzerStart":analyzer["line"],
            "analyzerEnd":analyzer["endLine"], "nestedDefinitions":len(nested),
            "closureCellCount":len(analyzer["cells"]),
            "freeSymbolOccurrences":sum(len(n["free"]) for n in nested),
            "nonlocalOccurrences":sum(len(n["nonlocals"]) for n in nested),
            "capturedMutationSymbols":sorted({w[0] for n in nested for w in n["mutationWitnesses"]}),
            "capturedMutationWitnessCount":sum(len(n["mutationWitnesses"]) for n in nested),
            "maxNestedFunctionOwnControlNesting":max(n["maxOwnControlNesting"] for n in analyzer_funcs),
            "nestedDecisionSites":sum(n["decisionSites"] for n in analyzer_funcs),
            "largestFunctions":[[k,v["span"]] for k,v in sorted(records.items(),key=lambda x:(-x[1]["span"], x[0]))[:8]],
        },
        "recursiveComponents":recursive,
        "functions":records,
    }


def comparison(base, candidate):
    old, current = base["functions"], candidate["functions"]
    new_names = set(current) - set(old)
    new_interfaces = [(k,len(current[k]["arguments"]), current[k]["arguments"]) for k in new_names]
    return {"baseline":base["summary"], "candidate":candidate["summary"],
            "widestNewInterfaces":sorted(new_interfaces,key=lambda x:(-x[1],x[0]))[:5],
            "removedQualifiedFunctions":sorted(set(old)-set(current)),
            "newQualifiedFunctions":sorted(new_names)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path, required=True)
    p.add_argument("--candidate",type=Path)
    p.add_argument("--summary",action="store_true")
    p.add_argument("--output",type=Path)
    args = p.parse_args()
    b = inspect_source(args.baseline / "src/lib/python-flow.py")
    if args.candidate is None:
        result = b["summary"] if args.summary else b
    else:
        c = inspect_source(args.candidate / "src/lib/python-flow.py")
        result = comparison(b,c)
        if not args.summary:
            result.update({"baselineInventory":b,"candidateInventory":c})
    encoded = json.dumps(result,ensure_ascii=True,sort_keys=True,separators=(",",":"))+"\n"
    if args.output:
        with args.output.open("x",encoding="utf-8") as f:
            f.write(encoded)
    else:
        print(encoded,end="")


if __name__ == "__main__":
    main()
