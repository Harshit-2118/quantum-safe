"""Narrow lexical test-context evidence. No filename, detector-label or runtime authority."""
import ast

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
BOUNDARIES = FUNCTIONS + (ast.ClassDef, ast.Lambda)
PROVIDER = "pytest"
MAX_NODES = 100000
MAX_SOURCE_BYTES = 2_000_000
MAX_DEPTH = 64


def _resolve(node, env):
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve(node.value, env)
        return base + "." + node.attr if base and base.startswith(PROVIDER) else None
    return None


def _stores(nodes):
    """Names bound in this lexical scope, excluding child definitions/comprehension scopes."""
    result = set()
    def visit(n):
        if isinstance(n, FUNCTIONS + (ast.ClassDef,)):
            result.add(n.name)
            return
        if isinstance(n, ast.Lambda):
            return
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # A walrus in a comprehension may bind in the enclosing function.
            for x in ast.walk(n):
                if isinstance(x, ast.NamedExpr) and isinstance(x.target, ast.Name):
                    result.add(x.target.id)
            return
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            result.add(n.id)
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            result.update(a.asname or a.name.split(".")[0] for a in n.names)
        if isinstance(n, ast.ExceptHandler) and n.name:
            result.add(n.name)
        if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            result.add(n.name)
        if isinstance(n, ast.MatchMapping) and n.rest:
            result.add(n.rest)
        for c in ast.iter_child_nodes(n):
            visit(c)
    for n in nodes:
        visit(n)
    return result


def _literal_truth(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, (bool, int, float, str, bytes, type(None))):
        return bool(n.value)
    return None


def _mutations(nodes):
    """Potential provider object/namespace mutations; no target execution."""
    roots = set()
    dynamic = False
    def root(n):
        while isinstance(n, (ast.Attribute, ast.Subscript)):
            n = n.value
        return n.id if isinstance(n, ast.Name) else None
    def visit(n):
        nonlocal dynamic
        if isinstance(n, FUNCTIONS):
            for x in [*n.decorator_list,*n.args.defaults,*n.args.kw_defaults]:
                if x is not None:visit(x)
            return
        if isinstance(n, ast.Lambda):
            return
        if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx,(ast.Store,ast.Del)):
            k=root(n)
            if k:roots.add(k)
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name) and n.func.id in {"exec","eval","globals","locals"}:
                dynamic=True
            for value in [*n.args,*(kw.value for kw in n.keywords)]:
                k=root(value)
                if k:roots.add(k)
        for child in ast.iter_child_nodes(n):
            visit(child)
    for n in nodes:
        visit(n)
    return roots,dynamic


def _own_assert(fn):
    def block(nodes):
        for n in nodes:
            if visit(n):
                return True
            if isinstance(n,(ast.Return,ast.Raise,ast.Break,ast.Continue)):
                break
        return False
    def visit(n):
        if isinstance(n, BOUNDARIES):
            return False
        if isinstance(n, ast.Assert):
            return True
        if isinstance(n, ast.If):
            cond=_literal_truth(n.test)
            if cond is not None:return block(n.body if cond else n.orelse)
            return block(n.body) or block(n.orelse)
        if isinstance(n,ast.While) and _literal_truth(n.test) is False:
            return block(n.orelse)
        # Skip nested statements after direct terminal statements in blocks.
        for attr in ("body","orelse","finalbody"):
            child=getattr(n,attr,None)
            if isinstance(child,list) and block(child):return True
        return any(visit(x) for x in ast.iter_child_nodes(n) if not isinstance(x,ast.stmt))
    return block(fn.body)


def _result(kind, reason, source_context=None):
    return {"context": kind, "reason": reason, "sourceContext": source_context or kind}


class ContextIndex:
    def __init__(self, source):
        if not isinstance(source,str) or len(source.encode("utf-8"))>MAX_SOURCE_BYTES:
            raise ValueError("context-source-limit")
        self.source=source
        self.lines=source.replace("\r\n","\n").split("\n")
        try:self.tree=ast.parse(source)
        except RecursionError:raise ValueError("context-depth-limit") from None
        self.parents = {c: n for n in ast.walk(self.tree) for c in ast.iter_child_nodes(n)}
        if len(self.parents) > MAX_NODES:
            raise ValueError("context-node-limit")
        self.nodes = {}
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call):
                self.nodes.setdefault((n.lineno, n.col_offset), []).append(n)
        self.visited = set()
        self.raises = {}
        self.functions = {}
        self.setup_calls = set()
        try:self._walk(self.tree.body, {}, depth=0)
        except RecursionError:raise ValueError("context-depth-limit") from None
        self.exports=set();self.benchmarks=set();self.main_guards=set()
        self._explicit_contexts()

    def _explicit_contexts(self):
        # These are lexical source contexts, not evidence that a command,
        # export or benchmark was actually invoked. No filename heuristic.
        nodes=list(self.parents)
        if any(isinstance(n,ast.Name) and n.id in {"exec","eval","globals","locals","vars"}
               or isinstance(n,ast.Attribute) and n.attr in {"__dict__","__globals__"} for n in nodes):
            return
        def stable_name(name,definition=None,allowed_reference=None):
            for n in nodes:
                if n is definition:continue
                if isinstance(n,ast.Name) and n.id==name:
                    if not isinstance(n.ctx,ast.Load) or allowed_reference is not None and not allowed_reference(n):
                        return False
                elif isinstance(n,BOUNDARIES+(ast.ExceptHandler,ast.MatchAs,ast.MatchStar)) and getattr(n,"name",None)==name:return False
                elif isinstance(n,ast.MatchMapping) and n.rest==name:return False
                elif isinstance(n,ast.arg) and n.arg==name:return False
                elif isinstance(n,(ast.Global,ast.Nonlocal)) and name in n.names:return False
                elif isinstance(n,(ast.Import,ast.ImportFrom)) and any((a.asname or a.name.split(".")[0])==name for a in n.names):return False
            return True
        if stable_name("__name__"):
            for stmt in self.tree.body:
                if not isinstance(stmt,ast.If):continue
                test=stmt.test
                if (isinstance(test,ast.Compare) and len(test.ops)==1 and isinstance(test.ops[0],ast.Eq)
                     and len(test.comparators)==1):
                    lhs,rhs=test.left,test.comparators[0]
                    if isinstance(rhs,ast.Name):lhs,rhs=rhs,lhs
                    if isinstance(lhs,ast.Name) and lhs.id=="__name__" and isinstance(rhs,ast.Constant) and rhs.value=="__main__":
                        self.main_guards.add(stmt)
        functions={f.name:f for f in self.tree.body if isinstance(f,ast.FunctionDef) and not f.decorator_list}
        exports=[stmt for stmt in self.tree.body if isinstance(stmt,ast.Assign) and len(stmt.targets)==1
                 and isinstance(stmt.targets[0],ast.Name) and stmt.targets[0].id=="__all__"]
        if len(exports)==1:
            declaration=exports[0];target=declaration.targets[0]
            names=declaration.value
            if (isinstance(names,(ast.List,ast.Tuple)) and len(names.elts)<=128
                    and all(isinstance(n,ast.Constant) and type(n.value) is str for n in names.elts)
                    and stable_name("__all__",target,lambda _:False)):
                self.exports={functions[n.value] for n in names.elts if n.value in functions and stable_name(n.value,functions[n.value])}
        imports=[]
        for stmt in self.tree.body:
            if isinstance(stmt,ast.ImportFrom) and stmt.level==0 and stmt.module=="timeit":
                imports.extend((a.asname or a.name,stmt) for a in stmt.names if a.name=="timeit")
        if len(imports)==1:
            alias,decl=imports[0]
            invocations=[]
            for stmt in self.tree.body:
                if isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Call):
                    call=stmt.value
                    if (isinstance(call.func,ast.Name) and call.func.id==alias and len(call.args)==1 and not call.keywords
                        and isinstance(call.args[0],ast.Name) and call.args[0].id in functions):
                        invocations.append((call,functions[call.args[0].id]))
            if len(decl.names)==1 and invocations and stable_name(alias,decl,lambda n:any(c.func is n for c,f in invocations)):
                for call,fn in invocations:
                    if self.tree.body.index(decl)<self.tree.body.index(self.parents[call]) and self.tree.body.index(fn)<self.tree.body.index(self.parents[call]) and stable_name(fn.name,fn,lambda n:n is call.args[0]):
                        self.benchmarks.add(fn)

    def _mark_expr(self, node):
        if node is None or isinstance(node, ast.Lambda):
            return
        if isinstance(node, ast.Call):
            self.visited.add(node)
        for child in ast.iter_child_nodes(node):
            self._mark_expr(child)

    def _invalidate_provider(self, env, node):
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        bound = _resolve(node, env)
        if bound:
            # Attribute mutation could replace provider subobjects. Explicit aliases
            # already captured might survive, but conservative invalidation is safe.
            for k, v in list(env.items()):
                if v == bound or v.startswith(bound + ".") or bound.startswith(v + "."):
                    env.pop(k, None)

    def _effects(self, node, env):
        """Only explicit source mutation signals, not arbitrary dynamic resolution."""
        if node is None or isinstance(node, BOUNDARIES):
            return
        if isinstance(node,ast.NamedExpr):
            self._assign(node.target,None,env)
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in {"exec", "eval", "globals", "locals"}:
                env.clear()
            if isinstance(func, ast.Name) and func.id in {"setattr", "delattr"} and node.args:
                self._invalidate_provider(env, node.args[0])
            # An unmodeled callable accepting a provider object can mutate it.
            name = _resolve(func, env)
            if not name:
                for arg in node.args:
                    if _resolve(arg, env):
                        self._invalidate_provider(env, arg)
                for kw in node.keywords:
                    if _resolve(kw.value, env):
                        self._invalidate_provider(env, kw.value)
        for child in ast.iter_child_nodes(node):
            self._effects(child, env)

    def _assign(self, target, val, env):
        if isinstance(target, ast.Name):
            if val:
                env[target.id] = val
            else:
                env.pop(target.id, None)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            self._invalidate_provider(env, target)
        else:
            for name in _stores([target]):
                env.pop(name, None)

    def _decorator(self, node, env):
        expr = node.func if isinstance(node, ast.Call) else node
        binding = _resolve(expr, env)
        if binding == "pytest.fixture":
            return "fixture"
        if binding and binding.startswith("pytest.mark.") and binding.count(".") == 2:
            # Explicit MarkGenerator member is a source mark declaration, not
            # a claim that a third-party/custom mark implements collection.
            return "mark"
        return "unknown"

    def _join(self, dst, branches):
        keys = set.intersection(*(set(x) for x in branches)) if branches else set()
        dst.clear()
        dst.update({k: branches[0][k] for k in keys if all(x[k] == branches[0][k] for x in branches)})

    def _record_setup(self, fn):
        # A test name alone is not context proof. A direct, reachable
        # recognized pytest.raises body can establish the test purpose of
        # preceding straight-line assignments whose values it actually uses.
        # Do not cross nested/delayed or branch expressions. This is source
        # test-body context, never a proof a particular setup call raises.
        parent = self.parents.get(fn)
        if not (isinstance(parent, ast.Module) or isinstance(parent, ast.ClassDef) and
                isinstance(self.parents.get(parent), ast.Module)):
            return
        barriers = BOUNDARIES + (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                                 ast.BoolOp, ast.IfExp, ast.NamedExpr)
        def expression_nodes(node):
            if node is None or isinstance(node, barriers):
                return
            yield node
            for child in ast.iter_child_nodes(node):
                yield from expression_nodes(child)
        def load_names(node):
            return {item.id for item in expression_nodes(node)
                    if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)}
        def assignment(node):
            if isinstance(node, ast.Assign) and all(isinstance(target,ast.Name) for target in node.targets):
                return {target.id for target in node.targets}, node.value
            if isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.value is not None:
                return {node.target.id}, node.value
            return None
        for index, manager in enumerate(fn.body):
            if (not isinstance(manager,ast.With) or len(manager.items)!=1 or not self.raises.get(manager,False)):
                continue
            needed=set()
            written=_stores([item.optional_vars for item in manager.items if item.optional_vars is not None])
            for stmt in manager.body:
                if not isinstance(stmt,(ast.Expr,ast.Assign,ast.AnnAssign,ast.AugAssign,ast.Delete,
                                        ast.Assert,ast.Return,ast.Raise,ast.Pass)):
                    # A nested branch/loop/handler may replace a setup
                    # value before its later use. Do not guess a reaching
                    # definition through that compound.
                    break
                for call in expression_nodes(stmt):
                    if isinstance(call,ast.Call) and call in self.visited:
                        needed.update(load_names(call)-written)
                written.update(_stores([stmt]))
                if isinstance(stmt,(ast.Return,ast.Raise)):
                    break
            for stmt in reversed(fn.body[:index]):
                binding=assignment(stmt)
                if binding is None:
                    break
                names, expr=binding
                if not needed.intersection(names):
                    continue
                needed.difference_update(names)
                needed.update(load_names(expr))
                self.setup_calls.update(call for call in expression_nodes(expr)
                                        if isinstance(call,ast.Call) and call in self.visited)

    def _walk(self, body, env, depth, lexical=None, inherited_future=None, inherited_dynamic=False, opaque=False):
        """Sequential bounded bindings; lexical overrides for methods inside a class."""
        if depth > MAX_DEPTH:
            raise ValueError("context-depth-limit")
        inherited_future = inherited_future or set()
        # Precompute lexical write and possible receiver mutation indices once
        # per block, not a repeated suffix AST walk for every function.
        last_write={};last_mutation={};last_dynamic=-1
        for i,st in enumerate(body):
            for k in _stores([st]):last_write[k]=i
            roots,dyn=_mutations([st])
            for k in roots:last_mutation[k]=i
            if dyn:last_dynamic=i
        for i, st in enumerate(body):
            if isinstance(st, ast.Import):
                for a in st.names:
                    name = a.asname or a.name.split(".")[0]
                    if a.name == PROVIDER:
                        env[name] = PROVIDER
                    else:
                        env.pop(name, None)
            elif isinstance(st, ast.ImportFrom):
                for a in st.names:
                    if a.name == "*":
                        env.clear()
                        continue
                    name = a.asname or a.name
                    if st.level == 0 and st.module == PROVIDER and a.name in {"raises", "fixture", "mark"}:
                        env[name] = PROVIDER + "." + a.name
                    else:
                        env.pop(name, None)
            elif isinstance(st, (ast.Assign, ast.AnnAssign)):
                if st.value is None:
                    continue
                self._mark_expr(st.value)
                val = _resolve(st.value, env)
                self._effects(st.value, env)
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                for target in targets:
                    self._assign(target, val, env)
            elif isinstance(st, ast.AugAssign):
                self._mark_expr(st.value)
                self._effects(st.value, env)
                self._assign(st.target, None, env)
            elif isinstance(st, ast.Delete):
                for target in st.targets:
                    self._assign(target, None, env)
            elif isinstance(st, FUNCTIONS):
                # Decorators/defaults evaluate in the enclosing lexical scope;
                # function parameters do not shadow those expressions.
                marks = [self._decorator(d, env) for d in st.decorator_list]
                for d in st.decorator_list:
                    self._mark_expr(d)
                    self._effects(d, env)
                for expr in [*st.args.defaults, *st.args.kw_defaults, st.returns]:
                    self._mark_expr(expr)
                    self._effects(expr, env)
                all_args = [*st.args.posonlyargs, *st.args.args, *st.args.kwonlyargs]
                if st.args.vararg:
                    all_args.append(st.args.vararg)
                if st.args.kwarg:
                    all_args.append(st.args.kwarg)
                for arg in all_args:
                    self._mark_expr(arg.annotation)
                    self._effects(arg.annotation, env)
                known_decorators = not opaque and "unknown" not in marks
                assertion = _own_assert(st) and st.name.startswith("test_") and known_decorators
                mark = "mark" in marks and st.name.startswith("test_") and known_decorators
                fixture = "fixture" in marks and known_decorators
                self.functions[st] = (assertion, mark, fixture)
                inner = (lexical if lexical is not None else env).copy()
                if last_dynamic>i or inherited_dynamic:
                    inner.clear()
                for name in tuple(inner):
                    if last_mutation.get(name,-1)>i:
                        self._invalidate_provider(inner,ast.Name(id=name))
                late={k for k in inner if last_write.get(k,-1)>i} | inherited_future
                for k in late | _stores(st.body) | {a.arg for a in all_args}:
                    inner.pop(k, None)
                for n in ast.walk(st):
                    if isinstance(n, (ast.Global, ast.Nonlocal)):
                        for x in n.names:
                            inner.pop(x, None)
                self._walk(st.body, inner, depth+1, opaque=not known_decorators)
                if known_decorators and st.name.startswith("test_"):
                    self._record_setup(st)
                env.pop(st.name, None)
            elif isinstance(st, ast.ClassDef):
                for d in [*st.decorator_list, *st.bases, *(k.value for k in st.keywords)]:
                    self._mark_expr(d)
                    self._effects(d, env)
                late = {k for k in (lexical if lexical is not None else env) if last_write.get(k,-1)>i or last_mutation.get(k,-1)>i} | inherited_future
                class_opaque=opaque or any(self._decorator(d,env)=="unknown" for d in st.decorator_list)
                self._walk(st.body, env.copy(), depth+1,
                           lexical=(lexical if lexical is not None else env).copy(),
                           inherited_future=late,inherited_dynamic=inherited_dynamic or last_dynamic>i,
                           opaque=class_opaque)
                env.pop(st.name, None)
            elif isinstance(st, ast.If):
                self._mark_expr(st.test)
                self._effects(st.test, env)
                cond=_literal_truth(st.test)
                if cond is not None:
                    self._walk(st.body if cond else st.orelse, env, depth+1,
                               lexical, inherited_future,inherited_dynamic,opaque)
                else:
                    a,b=env.copy(),env.copy()
                    self._walk(st.body,a,depth+1,lexical,inherited_future,inherited_dynamic,opaque)
                    self._walk(st.orelse,b,depth+1,lexical,inherited_future,inherited_dynamic,opaque)
                    self._join(env,[a,b])
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                recognized = False
                for item in st.items:
                    c=item.context_expr
                    if isinstance(c,ast.Call) and _resolve(c.func,env)=="pytest.raises":
                        recognized=True
                    self._mark_expr(c)
                    self._effects(c,env)
                    if item.optional_vars is not None:
                        self._assign(item.optional_vars,None,env)
                self.raises[st]=recognized
                # The body may exit early; do not use body alias mutations to
                # infer later binding authority unless identical on both paths.
                inner=env.copy()
                self._walk(st.body,inner,depth+1,lexical,inherited_future,inherited_dynamic,opaque)
                self._join(env,[env.copy(),inner])
            elif isinstance(st,ast.While) and _literal_truth(st.test) is False:
                self._mark_expr(st.test)
                self._walk(st.orelse,env,depth+1,lexical,inherited_future,inherited_dynamic,opaque)
            elif isinstance(st, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.Match)) or (
                hasattr(ast,"TryStar") and isinstance(st,ast.TryStar)):
                # Unknown iteration/exception/pattern control: declarations can
                # be seen in an arm, but possible rebinding invalidates entry.
                inner=env.copy()
                for name in _stores([st]):
                    inner.pop(name,None)
                roots,dyn=_mutations([st])
                if dyn:inner.clear()
                for name in roots:self._invalidate_provider(inner,ast.Name(id=name))
                blocks=[]
                for attr in ("body","orelse","finalbody"):
                    block=getattr(st,attr,None)
                    if isinstance(block,list):
                        blocks.append(block)
                for handler in getattr(st,"handlers",[]):
                    self._mark_expr(handler.type)
                    blocks.append(handler.body)
                for case in getattr(st,"cases",[]):
                    self._mark_expr(case.guard)
                    blocks.append(case.body)
                for attr in ("iter","test","subject"):
                    expr=getattr(st,attr,None)
                    self._mark_expr(expr)
                    self._effects(expr,inner)
                arms=[inner.copy()]
                for block in blocks:
                    a=inner.copy()
                    self._walk(block,a,depth+1,lexical,inherited_future,inherited_dynamic,opaque)
                    arms.append(a)
                self._join(env,arms)
            else:
                for x in ast.iter_child_nodes(st):
                    self._mark_expr(x)
                    self._effects(x,env)
                if isinstance(st,(ast.Return,ast.Raise,ast.Break,ast.Continue)):
                    break

    @staticmethod
    def _in_body(parent, node, parents):
        return any(b is node or b in parents for b in parent.body)

    def at(self,line,column,source):
        # UTF-16 code-unit position to CPython AST UTF-8 byte offset.
        if source is not self.source and source!=self.source:
            raise ValueError("context-source-mismatch")
        lines=self.lines
        if type(line) is not int or type(column) is not int or not 1<=line<=len(lines) or column<1:
            raise ValueError("context-location")
        encoded=lines[line-1].encode("utf-16-le")
        if (column-1)*2>len(encoded):
            raise ValueError("context-location")
        prefix=encoded[:(column-1)*2].decode("utf-16-le","strict")
        byte=len(prefix.encode("utf-8"))
        candidates=self.nodes.get((line,byte),[])
        if not candidates:
            return _result("unknown","no-exact-call-anchor")
        node=min(candidates,key=lambda n:(n.end_lineno,n.end_col_offset))
        if node not in self.visited:
            return _result("unknown","unvisited-or-delayed-call")
        parents=[];p=self.parents.get(node)
        while p is not None:
            parents.append(p);p=self.parents.get(p)
        fn=None;unknown_context=False
        for p in parents:
            if isinstance(p,BOUNDARIES):
                if isinstance(p,FUNCTIONS) and self._in_body(p,node,parents):
                    fn=p
                # Do not cross deferred function, lambda, or class scope.
                break
            if isinstance(p,(ast.With,ast.AsyncWith)) and self._in_body(p,node,parents):
                if self.raises.get(p,False):
                    return _result("expected-error-test","explicit-pytest-raises")
                unknown_context=True
        if fn is not None:
            assertion,mark,fixture=self.functions.get(fn,(False,False,False))
            # With undocumented helper, do not upgrade a mark-only call from
            # unknown to body/expected-error. Existing assertion proof remains
            # a lexical test context, not a proof that a specific call raises.
            if unknown_context and not assertion:
                return _result("unknown","unresolved-context-manager")
            if fixture:
                return _result("test-body","explicit-pytest-fixture","test-fixture")
            if assertion:
                return _result("test-body","test-function-with-assertion")
            if mark:
                return _result("test-body","explicit-pytest-mark")
            if node in self.setup_calls:
                return _result("test-body","direct-setup-for-explicit-pytest-raises")
            if not unknown_context and fn in self.benchmarks:
                return _result("benchmark-harness","direct-timeit-callable-declaration")
            if not unknown_context and fn in self.exports:
                return _result("library-export","explicit-static-export-declaration")
        if not any(isinstance(p,BOUNDARIES) for p in parents):
            for p in parents:
                if p in self.main_guards and self._in_body(p,node,parents):
                    return _result("cli-command","explicit-main-guard-source-context")
        return _result("unknown","purpose-not-established")


def classify_source(source,line,column):
    try:
        return ContextIndex(source).at(line,column,source)
    except (ValueError,IndexError,UnicodeError,SyntaxError,RecursionError):
        return _result("unknown","context-unavailable")
