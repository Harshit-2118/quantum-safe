"""Bounded source-only Python TLS configuration inventory.

Never imports the scanned program, instantiates providers, or opens sockets.
Abstract objects store classifications, not arguments or source excerpts.
"""
import ast
import io
import json
import keyword
import sys
import tokenize

ROOTS = {"ssl", "requests", "httpx", "urllib"}
METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
VERSIONS = {
    "ssl.TLSVersion.TLSv1": "tls1", "ssl.TLSVersion.TLSv1_1": "tls1.1",
    "ssl.TLSVersion.TLSv1_2": "tls1.2", "ssl.TLSVersion.TLSv1_3": "tls1.3",
}
LIMIT = 16000
OBS_LIMIT = 512
BATCH_OBS_LIMIT = 4096
TOKEN_LIMIT = 50000
WRAPPER_DEPTH = 5
WRAPPER_INVOCATIONS = 96
WRAPPER_PER_FUNCTION = 24
WRAPPER_RETURNS = 12
ALIAS_MEMBERS = 128
SOURCE_LIMIT = 512 * 1024
UNKNOWN = ("unknown",)
OMITTED = ("omitted",)
NULL = ("none",)
TEXT = ("text",)
DATA = ("data",)
OTHER = ("other",)
ON = ("bool", True)
OFF = ("bool", False)
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
CLIENTS = {"requests-session", "httpx-client"}


class Budget(Exception):
    pass


class Env:
    def __init__(self,names=None,objects=None,poisoned=None,urllib_policy=False,poisoned_helpers=None,touched=None):
        self.names = dict(names or {})
        self.objects = dict(objects or {})
        self.poisoned = set(poisoned or ())
        self.urllib_policy = urllib_policy
        self.poisoned_helpers=set(poisoned_helpers or ())
        self.touched=touched

    def copy(self):
        return Env(self.names,self.objects,self.poisoned,self.urllib_policy,self.poisoned_helpers,self.touched)

    def object(self,ref):
        if len(ref)!=2 or ref[0] not in CLIENTS | {"ssl-context","dict","container","urllib-opener","urllib-handler"}:
            return {}
        state=self.objects.get(ref[1])
        if state is not None:
            return state
        fallback=opaque_state(ref)
        if ref[1] is not None:
            fallback["methods-shadowed"]=True
        return fallback

    def change(self,ref,changes):
        if ref[1] is not None:
            self.objects[ref[1]]={**self.object(ref),**changes}
            if self.touched is not None:
                self.touched.add(ref[1])


def symbol(ref, text):
    return ref == ("symbol", text)


def opaque_state(ref):
    if ref[0] == "ssl-context":
        return {"trust-chain":"unknown","hostname-check":"unknown","ca-source":"unknown",
                "min-version":"unknown","max-version":"unknown","policy-conflict":"unknown","kind":"unknown"}
    if ref[0] in CLIENTS:
        return {"trust-chain":"unknown","hostname-check":"unknown","ca-source":"unknown","context":"unknown","opaque":True}
    if ref[0] == "dict":
        return {"opaque":True}
    if ref[0] in {"urllib-opener","urllib-handler"}:
        return {"ref":UNKNOWN,"context":"unknown","trust-chain":"unknown","hostname-check":"unknown"}
    return {}


def choices(setting, value):
    if setting == "check_hostname":
        return {ON: "enabled",OFF: "disabled"}.get(value, "unknown")
    if setting == "verify_mode":
        return {("symbol","ssl.CERT_REQUIRED"):"enabled",("symbol","ssl.CERT_NONE"):"disabled",
                ("symbol","ssl.CERT_OPTIONAL"):"optional"}.get(value,"unknown")
    return VERSIONS.get(value[1], "unknown") if len(value) == 2 and value[0] == "symbol" else "unknown"


def ca_source(*arguments):
    # Proven material type only; an opaque expression may evaluate to None.
    if any(arg in (TEXT,DATA) for arg in arguments):
        return "custom"
    if all(arg in (OMITTED,NULL) for arg in arguments):
        return "default"
    return "unknown"


def default_verify():
    return {"trust-chain":"default","hostname-check":"default","ca-source":"default"}


class Scanner:
    def __init__(self, source, local_modules):
        self.lines = source.split("\n")
        self.local_roots = {raw.strip().replace("/", ".").removesuffix(".py").lstrip(".").split(".")[0]
                            for raw in local_modules if isinstance(raw,str) and len(raw) <= 300}
        self.observations = []
        self.steps = 0
        self.next_object = 0
        self.object_kinds = {}
        self.stable_declarations = []
        self.module_writes = {}
        self.globals = Env()
        self.function_locals = []
        self.helpers = {}
        self.frames = []
        self.invocations = 0
        self.invocations_by_helper = {}
        self.wrapper_limited = False
        self.observation_index = {}
        self.incomplete_roots=set()
        self.has_tls_provider = False

    def step(self):
        self.steps += 1
        if self.steps > LIMIT:
            raise Budget()

    def available(self, path):
        # A dotted workspace candidate also shadows its top-level package.
        root = path.split(".")[0]
        return root in ROOTS and root not in self.local_roots

    def new(self, env, kind, state):
        self.next_object += 1
        env.objects[self.next_object] = state
        self.object_kinds[self.next_object]=kind
        return kind,self.next_object

    def coordinates(self,node):
        line=node.lineno
        prefix=self.lines[line-1].encode("utf-8")[:node.col_offset].decode("utf-8")
        return line,len(prefix.encode("utf-16-le"))//2+1

    def observation_context(self):
        return None,None

    def register_observation(self,item,site_file):
        pass

    def emit(self, node, consumer, role, conditional, info):
        line,col=self.coordinates(node)
        safe=("trust-chain","hostname-check","server-hostname","min-version","max-version",
              "ca-source","context","configuration-conflict")
        root=self.frames[0]["origin"] if self.frames else None
        site_file,caller_file=self.observation_context()
        if root in self.incomplete_roots:
            return
        if root==(line,col) and caller_file is None:
            root=None
        key=(line,col,consumer,root,site_file)
        values={name:info[name] for name in safe if name in info}
        confidence="conditional" if conditional else "high"
        if previous:=self.observation_index.get(key):
            original={item["name"]:item["value"] for item in previous["settings"]}
            changed=original!=values or role!=previous["role"]
            if role!=previous["role"]:
                previous["role"]="unknown"
            if changed or previous["confidence"]!=confidence:
                previous["confidence"]="conditional"
            values={name:original[name] if name in original and original[name]==values.get(name) else "unknown"
                    for name in safe if name in original or name in values}
            if previous["role"]=="server":
                values={name:value for name,value in values.items()
                        if name not in ("trust-chain","hostname-check","server-hostname")}
            previous["settings"]=[{"name":name,"value":value} for name,value in values.items()]
            return
        if len(self.observations)>=OBS_LIMIT:
            raise Budget()
        item={"line":line,"column":col,"consumer":consumer,"role":role,"confidence":confidence,
              "settings":[{"name":name,"value":value} for name,value in values.items()]}
        if root:
            item["invocation"]={"line":root[0],"column":root[1]}
            if caller_file is not None:
                item["callerFile"]=caller_file
        self.observation_index[key]=item
        self.observations.append(item)
        self.register_observation(item,site_file)

    def state_at_use(self, env, ref, role):
        state = dict(env.object(ref) or opaque_state(ref))
        lo,hi=state.get("min-version"),state.get("max-version")
        version_order=("tls1","tls1.1","tls1.2","tls1.3")
        policy=state.get("policy-conflict")
        if lo in version_order and hi in version_order and version_order.index(lo)>version_order.index(hi):
            state["configuration-conflict"]="present"
        elif policy:
            state["configuration-conflict"]=policy
        if kind_conflict(state,role):
            state.update({"trust-chain":"unknown","hostname-check":"unknown","configuration-conflict":"present"})
        if role == "server":
            # SSL server verification concerns client certificates, not server
            # authentication by a client. Keep protocol limits separately.
            for key in ("trust-chain","hostname-check","ca-source"):
                state.pop(key,None)
        return state

    def bindings(self, args, keywords, env):
        positional = []
        named = {}
        opaque = False
        for item,value in args:
            if isinstance(item,ast.Starred):
                opaque = True
            else:
                positional.append(value)
        for key,value in keywords:
            if key is None:
                if value[0] != "dict" or env.object(value).get("opaque"):
                    opaque = True
                    continue
                actual = env.object(value).get("fields",{})
            else:
                actual = {key:value}
            if named.keys() & actual.keys():
                opaque = True
            named.update(actual)
        return positional,named,opaque

    @staticmethod
    def argument(pos, names, opaque, name, index=None):
        values = ([pos[index]] if index is not None and len(pos)>index else []) + ([names[name]] if name in names else [])
        return UNKNOWN if opaque or len(values)>1 else values[0] if values else OMITTED

    def attribute(self,base,name,env):
        if base[0]=="symbol":
            return ("symbol",base[1]+"."+name)
        if base[0] in CLIENTS | {"ssl-context","urllib-opener","urllib-handler","dict","container"}:
            if env.object(base).get("methods-shadowed"):
                return UNKNOWN
            return ("method",base,name)
        return UNKNOWN

    @staticmethod
    def call_target_supported(node):
        return isinstance(node.func,ast.Name)

    def helper_globals(self,token,env):
        return self.frames[0]["module"] if self.frames else env

    def helper_body(self,token,function,child,conditional):
        return self.block(function.body,child,conditional)

    def imported(self,node,alias,env,conditional):
        origin=(alias.name if isinstance(node,ast.Import) else (node.module or "")+"."+alias.name)
        path=origin if isinstance(node,ast.ImportFrom) or alias.asname else origin.split(".")[0]
        return ("symbol",path) if not getattr(node,"level",0) and self.available(origin) else UNKNOWN

    def wildcard(self,node,env):
        env.names.clear()

    def literal(self,node):
        if isinstance(node,ast.Constant):
            if node.value is None:
                return NULL
            if node.value is True:
                return ON
            if node.value is False:
                return OFF
            if isinstance(node.value,str):
                return TEXT if node.value else OTHER
            if isinstance(node.value,bytes):
                return DATA if node.value else OTHER
            return OTHER
        return UNKNOWN

    def expr(self, node, env, conditional=False, depth=0):
        if node is None:
            return OMITTED
        self.step()
        if depth > 60:
            raise Budget()
        sub = lambda item: self.expr(item,env,conditional,depth+1)
        if isinstance(node,ast.Constant):
            return self.literal(node)
        if isinstance(node,ast.Name):
            found = env.names.get(node.id,UNKNOWN)
            if found[0] == "symbol" and found[1].split(".")[0] in env.poisoned:
                return UNKNOWN
            return found
        if isinstance(node,ast.Attribute):
            return self.attribute(sub(node.value),node.attr,env)
        if isinstance(node,(ast.List,ast.Tuple,ast.Set)):
            items=[sub(item.value) if isinstance(item,ast.Starred) else sub(item) for item in node.elts]
            return self.new(env,"container",self.members(items))
        if isinstance(node,ast.Dict):
            entries={}
            extras=[]
            unknown=len(node.keys)>64
            for key,item in zip(node.keys,node.values):
                if key is not None:
                    sub(key)
                val=sub(item)
                if key is None and val[0]=="dict" and not env.object(val).get("opaque"):
                    entries.update(env.object(val)["fields"])
                elif isinstance(key,ast.Constant) and isinstance(key.value,str) and len(key.value)<=128:
                    entries[key.value]=val
                else:
                    extras.append(val)
                    unknown=True
            return self.new(env,"dict",{"fields":entries,"opaque":unknown,**self.members(extras)})
        if isinstance(node,ast.Subscript):
            base = sub(node.value)
            name = node.slice.value if isinstance(node.slice,ast.Constant) and isinstance(node.slice.value,str) else None
            sub(node.slice)
            data = env.object(base)
            return data.get("fields",{}).get(name,UNKNOWN) if base[0] == "dict" and not data.get("opaque") else UNKNOWN
        if isinstance(node,ast.Call):
            target = sub(node.func)
            args = [(item,sub(item.value) if isinstance(item,ast.Starred) else sub(item)) for item in node.args]
            keys = [(item.arg,sub(item.value)) for item in node.keywords]
            pos,names,opaque = self.bindings(args,keys,env)
            result = (self.invoke(node,target,pos,names,opaque,env,conditional) if target[0]=="helper"
                      else self.call(node,target,pos,names,opaque,env,conditional))
            if result is not None:
                return result
            # A tracked mutable object passed to unknown code may be changed.
            escaped = [item for _,item in args] + [item for _,item in keys]
            if target[0] == "method":
                escaped.append(target[1])
            self.escape(escaped,env)
            return UNKNOWN
        if isinstance(node,ast.NamedExpr):
            value = sub(node.value)
            self.store(node.target,value,env,conditional)
            return value
        if isinstance(node,ast.IfExp):
            test = sub(node.test)
            if test in (ON,OFF):
                return sub(node.body if test == ON else node.orelse)
            left,right = env.copy(),env.copy()
            a = self.expr(node.body,left,True,depth+1)
            b = self.expr(node.orelse,right,True,depth+1)
            self.join(env,[left,right])
            return self.agree([a,b])
        if isinstance(node,ast.UnaryOp) and isinstance(node.op,ast.Not):
            value=sub(node.operand)
            return OFF if value==ON else ON if value==OFF else UNKNOWN
        if isinstance(node,ast.Compare):
            sub(node.left)
            for index,item in enumerate(node.comparators):
                if not index:
                    sub(item)
                else:
                    # Chained comparators beyond the first may not execute.
                    optional=env.copy()
                    self.expr(item,optional,True,depth+1)
                    self.join(env,[env.copy(),optional])
            return UNKNOWN
        if isinstance(node,ast.BoolOp):
            first=sub(node.values[0])
            for item in node.values[1:]:
                short = OFF if isinstance(node.op,ast.And) else ON
                if first==short:
                    return first
                if first in (ON,OFF):
                    first=sub(item)
                else:
                    optional=env.copy()
                    self.expr(item,optional,True,depth+1)
                    self.join(env,[env.copy(),optional])
                    first=UNKNOWN
            return first
        if isinstance(node,(ast.Lambda,ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp)):
            # Do not traverse uncertain deferred evaluation as proof of
            # mutation; erase potentially escaped captured settings.
            self.opaque_refs(node,env)
            return UNKNOWN
        for child in ast.iter_child_nodes(node):
            if isinstance(child,ast.expr):
                sub(child)
        return UNKNOWN

    @staticmethod
    def request_shape(pos,names,opaque,method,requests,bound):
        # Recognize the supported provider signature, not the runtime URL or
        # any unknown adapter/mount. Positional verify is Session.request only.
        required=("method","url") if method=="request" else ("url",)
        if requests and bound and method=="request":
            slots=required+("params","data","headers","cookies","files","auth","timeout","allow_redirects","proxies","hooks","stream","verify","cert")
        elif requests and method=="post":
            slots=required+("data","json")
        elif requests and not bound and method=="get":
            slots=required+("params",)
        else:
            slots=required
        kwargs={"params","data","json","headers","cookies","files","auth","timeout","verify","cert","stream",
                "allow_redirects","proxies","hooks"} if requests else {
                "params","content","data","json","headers","cookies","files","auth","timeout","extensions",
                "follow_redirects","verify","trust_env","proxy","cert"}
        supplied=set(slots[:len(pos)])
        return (not opaque and len(pos)<=len(slots) and not supplied.intersection(names)
                and not names.keys()-kwargs-set(required)
                and set(required).issubset(supplied|names.keys()))

    def call(self,node,target,pos,names,opaque,env,conditional):
        pick = lambda name,index=None: self.argument(pos,names,opaque,name,index)
        opaque_config = {"trust-chain":"unknown","hostname-check":"unknown","ca-source":"unknown","context":"unknown"}
        if target[0] == "symbol":
            label = target[1]
            if label in ("ssl.create_default_context","ssl.SSLContext"):
                if label.endswith(".create_default_context"):
                    protocol = pick("purpose",0)
                    kind = ("client" if protocol in (OMITTED,("symbol","ssl.Purpose.SERVER_AUTH")) else
                            "server" if symbol(protocol,"ssl.Purpose.CLIENT_AUTH") else "unknown")
                    ca = ca_source(*(pick(name) for name in ("cafile","capath","cadata")))
                    valid = not opaque and len(pos)<=1 and not names.keys()-{"purpose","cafile","capath","cadata"} and protocol != UNKNOWN
                else:
                    protocol = pick("protocol",0)
                    kind = ("client" if symbol(protocol,"ssl.PROTOCOL_TLS_CLIENT") else
                            "server" if symbol(protocol,"ssl.PROTOCOL_TLS_SERVER") else "unknown")
                    ca = "unknown"
                    valid = not opaque and len(pos)<=1 and not names.keys()-{"protocol"} and protocol not in (UNKNOWN,OMITTED)
                if not valid:
                    kind,ca = "unknown","unknown"
                state = {"kind":kind,"trust-chain":"enabled" if kind=="client" else "unknown",
                         "hostname-check":"enabled" if kind=="client" else "unknown",
                         "ca-source":ca,"min-version":"default" if valid else "unknown","max-version":"default" if valid else "unknown"}
                ref = self.new(env,"ssl-context",state)
                self.emit(node,"python.ssl.context","configuration-only",conditional,self.state_at_use(env,ref,kind))
                return ref
            if label in ("requests.Session","requests.sessions.Session","requests.session","httpx.Client","httpx.AsyncClient"):
                req = label.startswith("requests.")
                unknown_transport = (not req and (pick("transport") not in (OMITTED,NULL) or pick("mounts") not in (OMITTED,NULL)))
                if opaque or pos or req and names or unknown_transport:
                    state = {"value":UNKNOWN,**opaque_config,"opaque":True}
                else:
                    value = OMITTED if req else pick("verify")
                    state = {"value":value,**self.verify(value,env,not req)}
                self.emit(node,"python.requests.session" if req else "python.httpx.client","configuration-only",conditional,state)
                return self.new(env,"requests-session" if req else "httpx-client",state)
            if (label.startswith(("requests.","requests.api.","httpx.")) and label.rsplit(".",1)[-1] in METHODS and
                    label.count(".") == (2 if label.startswith("requests.api.") else 1)):
                req = label.startswith("requests.")
                state = (self.verify(pick("verify"),env,not req) if
                         self.request_shape(pos,names,opaque,label.rsplit(".",1)[-1],req,False) else opaque_config)
                self.emit(node,"python.requests.request" if req else "python.httpx.request","client",conditional,state)
                return UNKNOWN
            if label == "urllib.request.urlopen":
                slots=("url","data","timeout")
                valid=(not opaque and len(pos)<=len(slots) and not names.keys()-set(slots)-{"context"} and
                       not set(slots[:len(pos)]).intersection(names) and pick("url",0) not in (OMITTED,NULL))
                ref = pick("context") if valid else UNKNOWN
                if ref in (NULL,OMITTED) and env.urllib_policy:
                    ref=UNKNOWN
                state = self.context_argument(ref,env)
                self.emit(node,"python.urllib.urlopen","client",conditional,state)
                return UNKNOWN
            if label == "urllib.request.HTTPSHandler":
                slots=("debuglevel","context","check_hostname")
                valid=not opaque and len(pos)<=len(slots) and not names.keys()-set(slots) and not set(slots[:len(pos)]).intersection(names)
                ref = pick("context",1) if valid else UNKNOWN
                state = self.context_argument(ref,env)
                # A handler config is not automatically a consumer.
                host_override = pick("check_hostname",2) not in (OMITTED,NULL)
                if host_override:
                    state["hostname-check"] = "unknown"
                self.emit(node,"python.urllib.opener","configuration-only",conditional,state)
                return self.new(env,"urllib-handler",{"ref":ref,"host-override":host_override,**state})
            if label == "urllib.request.install_opener":
                # An installed opener changes omitted-context uses. Never
                # infer a runtime TLS decision from global installation.
                env.urllib_policy=True
                return UNKNOWN
            if label == "urllib.request.build_opener" and not opaque and not names and len(pos)==1 and pos[0][0]=="urllib-handler":
                state=dict(env.object(pos[0]) or opaque_state(pos[0]))
                self.emit(node,"python.urllib.opener","configuration-only",conditional,state)
                return self.new(env,"urllib-opener",state)
            return None
        if target[0] != "method":
            return None
        ref,name = target[1:]
        saved = env.object(ref)
        if ref[0] == "ssl-context":
            if name == "load_verify_locations":
                names_ca = ("cafile","capath","cadata")
                supplied = [pick(key,index) for index,key in enumerate(names_ca)]
                ca = ca_source(*supplied) if len(pos)<=3 and not names.keys()-set(names_ca) else "unknown"
                env.change(ref,{"ca-source":ca if ca!="default" else "unknown"})
                self.emit(node,"python.ssl.context","configuration-only",conditional,self.state_at_use(env,ref,saved.get("kind","unknown")))
                return UNKNOWN
            if name == "wrap_socket":
                side = pick("server_side",1)
                role = "client" if side in (OFF,OMITTED) else "server" if side==ON else "unknown"
                allowed=("sock","server_side","do_handshake_on_connect","suppress_ragged_eofs","server_hostname","session")
                if opaque or len(pos)>len(allowed) or names.keys()-set(allowed) or set(allowed[:len(pos)]).intersection(names) or pick("sock",0)==OMITTED:
                    role="unknown"
                state = self.state_at_use(env,ref,role)
                host = pick("server_hostname",4)
                if role != "server":
                    state["server-hostname"] = "present" if host==TEXT else "omitted" if host in (OMITTED,NULL) else "unknown"
                if role == "client" and state.get("hostname-check") == "enabled" and state.get("server-hostname") == "omitted":
                    state["configuration-conflict"] = "present"
                if role == "unknown":
                    state.update({"trust-chain":"unknown","hostname-check":"unknown"})
                self.emit(node,"python.ssl.wrap-socket",role,conditional,state)
                return UNKNOWN
            return None
        if ref[0] in CLIENTS and name in METHODS:
            req = ref[0]=="requests-session"
            valid=self.request_shape(pos,names,opaque,name,req,True)
            if req:
                value = pick("verify")
                # Session request signature permits verify positionally only on
                # .request(), never on convenience methods.
                if name=="request":
                    value = pick("verify",13)
                if value in (OMITTED,NULL):
                    value = saved.get("value",UNKNOWN)
                state = self.verify(value,env,False)
                if not valid or ref[1] is None or saved.get("opaque"):
                    # An escaped/custom-adapter session does not establish how
                    # a call will apply even an explicit request override.
                    state = opaque_config
            else:
                verify = pick("verify")
                if not valid or verify != OMITTED or saved.get("opaque"):
                    state = opaque_config
                else:
                    state = self.verify(saved.get("value",UNKNOWN),env,True)
            self.emit(node,"python.requests.request" if req else "python.httpx.request","client",conditional,state)
            return UNKNOWN
        if ref[0]=="urllib-opener" and name=="open" or ref[0]=="urllib-handler" and name=="https_open":
            slots=("fullurl","data","timeout") if ref[0]=="urllib-opener" else ("req",)
            valid=(not opaque and len(pos)<=len(slots) and not names.keys()-set(slots) and
                   not set(slots[:len(pos)]).intersection(names) and pick(slots[0],0) not in (OMITTED,NULL))
            context=saved.get("ref",UNKNOWN) if valid else UNKNOWN
            state=self.context_argument(context,env)
            if saved.get("host-override"):
                state["hostname-check"]="unknown"
            self.emit(node,"python.urllib.opener","client",conditional,state)
            return UNKNOWN
        return None

    def context_argument(self,ref,env):
        if ref[0] == "ssl-context":
            return {**self.state_at_use(env,ref,"client"),"context":"supplied"}
        if ref in (NULL,OMITTED):
            return {**default_verify(),"context":"default"}
        return {"trust-chain":"unknown","hostname-check":"unknown","ca-source":"unknown","context":"unknown"}

    def verify(self,value,env,httpx):
        if value == OMITTED:
            return default_verify()
        if value == OFF:
            return {"trust-chain":"disabled","hostname-check":"disabled"}
        if value == ON:
            return {"trust-chain":"enabled","hostname-check":"enabled"}
        if value == TEXT:
            return {"trust-chain":"custom-ca","hostname-check":"enabled","ca-source":"custom"}
        if httpx and value[0]=="ssl-context":
            return self.context_argument(value,env)
        return {"trust-chain":"unknown","hostname-check":"unknown","ca-source":"unknown"}

    def store(self,target,value,env,conditional=False):
        self.step()
        if isinstance(target,ast.Name):
            env.names[target.id] = value
        elif isinstance(target,ast.Attribute):
            self.store_attribute(self.expr(target.value,env,conditional),target.attr,value,env)
        elif isinstance(target,ast.Subscript):
            ref=self.expr(target.value,env,conditional)
            # Python evaluates an ordinary assignment RHS before the target
            # base and key. A computed key may itself call another helper.
            self.expr(target.slice,env,conditional)
            if ref[0]=="dict":
                key=target.slice.value if isinstance(target.slice,ast.Constant) and isinstance(target.slice.value,str) else None
                state=env.object(ref)
                if key is None or len(key)>128 or state.get("opaque"):
                    env.change(ref,{"opaque":True,**self.members((*state.get("items",()),value),state.get("overflow",False))})
                else:
                    fields=dict(state.get("fields",{}))
                    if value==OMITTED:
                        fields.pop(key,None)
                    else:
                        fields[key]=value
                    env.change(ref,{"fields":fields,"opaque":len(fields)>64})
            elif ref[0]=="container":
                state=env.object(ref)
                env.change(ref,self.members((*state.get("items",()),value),state.get("overflow",False)))
        elif isinstance(target,(ast.Tuple,ast.List)):
            for part in target.elts:
                self.store(part,UNKNOWN,env,conditional)
        elif isinstance(target,ast.Starred):
            self.store(target.value,UNKNOWN,env,conditional)

    def store_attribute(self,base,name,value,env):
        if (base[0]=="ssl-context" and name in {"wrap_socket","load_verify_locations"} or
                base[0] in CLIENTS and name in METHODS or
                base[0] in {"urllib-opener","urllib-handler"} and name in {"open","https_open"}):
            env.change(base,{"methods-shadowed":True})
        elif base[0]=="ssl-context":
            setting=name
            names={"verify_mode":"trust-chain","check_hostname":"hostname-check",
                   "minimum_version":"min-version","maximum_version":"max-version"}
            if setting not in names:
                return
            field=names[setting]
            result=choices(setting,value)
            prev=env.object(base)
            changes={field:result}
            conflict=prev.get("policy-conflict")
            if setting=="verify_mode" and result=="disabled" and prev.get("hostname-check")!="disabled":
                changes[field]="unknown"
                changes["policy-conflict"]="present" if prev.get("hostname-check")=="enabled" else "unknown"
            if setting=="check_hostname" and result=="enabled" and prev.get("trust-chain") in ("disabled","unknown"):
                # Do not infer the provider's runtime normalization from this order.
                changes["trust-chain"]="unknown"
            if conflict:
                changes.update({"trust-chain":"unknown","hostname-check":"unknown","policy-conflict":conflict})
            env.change(base,changes)
        elif base[0]=="requests-session" and name=="verify":
            env.change(base,{"value":value,**self.verify(value,env,False)})
        elif base[0]=="symbol":
            env.poisoned.add(base[1].split(".")[0])
            if base[1]=="ssl" and name=="_create_default_https_context":
                env.urllib_policy=True
        elif base[0]=="helper":
            env.poisoned_helpers.add(base[1])

    @staticmethod
    def agree(values):
        first=values[0]
        if all(x==first for x in values):
            return first
        if first[0] in CLIENTS | {"ssl-context","dict","urllib-opener","urllib-handler"} and all(x[0]==first[0] for x in values):
            return first[0],None
        return UNKNOWN

    def join(self,env,options):
        env.names={name:self.agree([x.names.get(name,UNKNOWN) for x in options])
                   for name in set().union(*(child.names.keys() for child in options))}
        objects={}
        for oid in set().union(*(child.objects.keys() for child in options)):
            present=[child.objects.get(oid,{}) for child in options]
            if all(item is present[0] or item==present[0] for item in present):
                objects[oid]=present[0]
            elif any("fields" in item or "items" in item or item.get("opaque") is True and "value" not in item
                     for item in present):
                members=[value for item in present for value in (*item.get("items",()),*item.get("fields",{}).values())]
                objects[oid]={"opaque":True,**self.members(members,any(item.get("overflow") for item in present))}
            else:
                state={}
                for key in set().union(*(props.keys() for props in present)):
                    answers=[props.get(key) for props in present]
                    if all(v==answers[0] for v in answers):
                        state[key]=answers[0]
                    elif key=="fields" or key=="opaque":
                        state["opaque"]=True
                    elif key in ("value","ref"):
                        state[key]=UNKNOWN
                    else:
                        state[key]="unknown"
                objects[oid]=state
        env.objects=objects
        env.poisoned=set().union(*(child.poisoned for child in options))
        env.urllib_policy=any(child.urllib_policy for child in options)
        env.poisoned_helpers=set().union(*(child.poisoned_helpers for child in options))

    @staticmethod
    def members(values,overflow=False):
        linked=tuple(dict.fromkeys(item for item in values if item[0] in
            CLIENTS | {"ssl-context","dict","container","urllib-opener","urllib-handler","method","symbol","helper"}))
        return {"items":linked[:ALIAS_MEMBERS],"overflow":bool(overflow or len(linked)>ALIAS_MEMBERS)}

    def escape(self,values,env):
        pending=list(values)
        seen=set()
        while pending:
            value=pending.pop()
            if value in seen:
                continue
            seen.add(value)
            self.step()
            if len(seen)>ALIAS_MEMBERS or env.object(value).get("overflow"):
                # Some aliases may be hidden beyond the bounded graph. Keep
                # ordinary reports closed, and abandon strong state locally.
                self.abandon_wrapper()
                env.poisoned.update(ROOTS)
                env.poisoned_helpers.update(self.helpers)
                env.urllib_policy=True
                env.objects.clear()
                return
            if value[0] in ("dict","container"):
                state=env.object(value)
                pending.extend(state.get("items",()))
                pending.extend(state.get("fields",{}).values())
            elif value[0]=="method":
                pending.append(value[1])
            elif value[0]=="helper":
                env.poisoned_helpers.add(value[1])
            elif value[0]=="symbol" and value[1] in ROOTS | {"urllib.request","requests.sessions","requests.api"}:
                env.poisoned.add(value[1].split(".")[0])
            if state:=opaque_state(value):
                env.change(value,state)

    def opaque_refs(self,node,env,namespaces=False):
        for child in self.walk(node):
            if isinstance(child,ast.Name):
                value=env.names.get(child.id,UNKNOWN)
                if value[0] in CLIENTS | {"ssl-context","dict","container","urllib-opener","urllib-handler","method"}:
                    self.escape((value,),env)
                elif namespaces and value[0] in ("symbol","helper"):
                    self.escape((value,),env)
                elif value in (("symbol","urllib"),("symbol","urllib.request")):
                    env.urllib_policy=True

    def walk(self,node):
        pending=[node]
        while pending:
            item=pending.pop()
            self.step()
            yield item
            if not isinstance(item,SCOPES):
                pending.extend(ast.iter_child_nodes(item))

    def local_names(self, nodes):
        names=set()
        for node in nodes:
            for item in self.walk(node):
                if isinstance(item,ast.Name) and isinstance(item.ctx,(ast.Store,ast.Del)):
                    names.add(item.id)
                elif isinstance(item,(ast.Import,ast.ImportFrom)):
                    names.update(alias.asname or alias.name.split(".")[0] for alias in item.names)
                elif isinstance(item,(ast.Global,ast.Nonlocal)):
                    names.update(item.names)
                elif isinstance(item,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                    names.add(item.name)
                elif isinstance(item,ast.ExceptHandler) and item.name:
                    names.add(item.name)
        return names

    def safe_default(self,node,env):
        if isinstance(node,ast.Constant):
            return self.literal(node)
        if isinstance(node,ast.Name) or isinstance(node,ast.Attribute) and isinstance(node.value,(ast.Name,ast.Attribute)):
            # Resolve only closed primitives and provider enum symbols. Shared
            # containers, application callables and nonliteral values are opaque.
            current=node
            while isinstance(current,ast.Attribute):
                current=current.value
            if not isinstance(current,ast.Name):
                return UNKNOWN
            found=self.expr(node,env)
            if found[0] in ("bool","none","text","data","other") or found[0]=="symbol" and (
                    found[1] in VERSIONS or found[1] in ("ssl.CERT_NONE","ssl.CERT_OPTIONAL","ssl.CERT_REQUIRED")):
                return found
        return UNKNOWN

    def define_helper(self,node,env,locals_seen):
        if not self.has_tls_provider or not isinstance(node,ast.FunctionDef) or node.decorator_list:
            return UNKNOWN
        args=node.args
        if args.vararg or args.kwarg:
            return UNKNOWN
        positional=[p.arg for p in args.posonlyargs+args.args]
        named=[p.arg for p in args.args+args.kwonlyargs]
        params=positional+[p.arg for p in args.kwonlyargs]
        if len(params)>24:
            return UNKNOWN
        # Refuse helpers whose execution/escape conditions are outside the
        # straight-line/conditional return model. The original declaration
        # visitor still inventories actual provider syntax in their bodies.
        unsupported=(ast.Assert,ast.AugAssign,ast.Global,ast.Nonlocal,ast.For,ast.AsyncFor,ast.While,ast.Try,
                     getattr(ast,"TryStar",ast.Try),ast.With,ast.AsyncWith,ast.Match,
                     ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef,ast.Yield,ast.YieldFrom,
                     ast.Await,ast.Break,ast.Continue)
        for statement in node.body:
            for part in self.walk(statement):
                if isinstance(part,unsupported) or isinstance(part,ast.ImportFrom) and any(a.name=="*" for a in part.names):
                    return UNKNOWN
        default_nodes=(list(zip(positional[len(positional)-len(args.defaults):],args.defaults))+
                       [(p.arg,d) for p,d in zip(args.kwonlyargs,args.kw_defaults) if d is not None])
        annotations=[p.annotation for p in args.posonlyargs+args.args+args.kwonlyargs if p.annotation is not None]
        if node.returns is not None:
            annotations.append(node.returns)
        for expression in [node for _,node in default_nodes]+annotations:
            if any(isinstance(part,(ast.Call,ast.NamedExpr,ast.Await,ast.Yield,ast.YieldFrom,ast.Lambda,
                                    ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp))
                   for part in self.walk(expression)):
                return UNKNOWN
        defaults={name:self.safe_default(expression,env) for name,expression in default_nodes}
        # Mutable definition-time aliases are not interpreted as defaults.
        # Omission can expose those same caller objects to the wrapper.
        default_aliases={name:tuple(env.names.get(item.id,UNKNOWN) for item in self.walk(expression)
                                    if isinstance(item,ast.Name))
                         for name,expression in default_nodes if defaults[name]==UNKNOWN}
        token=id(node)
        self.helpers[token]=(node,positional,set(named),params,defaults,default_aliases,set(locals_seen)|set(params))
        return "helper",token

    def abandon_wrapper(self,origin=None):
        self.wrapper_limited=True
        if self.frames:
            origin=self.frames[0]["origin"]
        if origin is not None:
            self.incomplete_roots.add(origin)
            # A later branch/budget may hide a conflicting setting for a
            # site emitted earlier in this same contextual evaluation.
            self.observations[:]=[row for row in self.observations if
                (row.get("invocation",{}).get("line"),row.get("invocation",{}).get("column"))!=origin]
            for key in tuple(self.observation_index):
                if key[3]==origin:
                    del self.observation_index[key]
        for frame in self.frames:
            frame["truncated"]=True

    def invoke(self,node,ref,pos,names,opaque,env,conditional):
        token=ref[1]
        spec=self.helpers.get(token)
        if spec is None or token in env.poisoned_helpers or opaque or not self.call_target_supported(node):
            return None
        function,positionals,named,params,defaults,default_aliases,locals_seen=spec
        if len(pos)>len(positionals) or names.keys()-named:
            return None
        supplied=dict(zip(positionals,pos))
        if supplied.keys() & names.keys():
            return None
        supplied.update(names)
        if any(key not in supplied and key not in defaults for key in params):
            return None
        if (len(self.frames)>=WRAPPER_DEPTH or any(frame["token"]==token for frame in self.frames) or
                self.invocations>=WRAPPER_INVOCATIONS or self.invocations_by_helper.get(token,0)>=WRAPPER_PER_FUNCTION):
            self.abandon_wrapper(self.coordinates(node))
            return None
        self.invocations+=1
        self.invocations_by_helper[token]=self.invocations_by_helper.get(token,0)+1
        for name,aliases in default_aliases.items():
            if name not in supplied:
                self.escape(aliases,env)
        module=self.helper_globals(token,env)
        if module is None:
            return None
        child=Env(module.names,{**module.objects,**env.objects},module.poisoned|env.poisoned,
                  module.urllib_policy or env.urllib_policy,module.poisoned_helpers|env.poisoned_helpers,set())
        for key in locals_seen:
            child.names.pop(key,None)
        for key in params:
            child.names[key]=supplied[key] if key in supplied else defaults[key]
        frame={"token":token,"origin":self.coordinates(node),"module":module,"returns":[],"truncated":False,
               "application":self.frames[0]["application"] if self.frames else env}
        starting_ids=set(child.objects)
        self.frames.append(frame)
        try:
            falls=self.helper_body(token,function,child,conditional)
        except (Budget,RecursionError):
            self.abandon_wrapper()
            raise
        finally:
            self.frames.pop()
        if env.touched is not None:
            env.touched.update(child.touched)
        if frame["truncated"] or not falls and not frame["returns"]:
            # An incomplete helper cannot return trusted object state. Do not
            # leave a stale pre-call setting on aliases it may have mutated.
            touched=[(self.object_kinds[oid],oid) for oid in sorted(child.touched) if oid in env.objects]
            self.escape((*supplied.values(),*touched),env)
            env.poisoned.update(child.poisoned)
            env.poisoned_helpers.update(child.poisoned_helpers)
            env.urllib_policy|=child.urllib_policy
            return UNKNOWN
        paths=frame["returns"]+([(NULL,child)] if falls else [])
        states=[path for _,path in paths]
        if len(states)==1:
            effects=states[0]
        else:
            effects=env.copy()
            self.join(effects,states)
        # Scope-local name assignments do not overwrite caller bindings.
        # Object states model aliasing, so proven effects are shared.
        env.objects=effects.objects
        env.poisoned=effects.poisoned
        env.urllib_policy=effects.urllib_policy
        env.poisoned_helpers=effects.poisoned_helpers
        values=[value for value,_ in paths]
        mutable={"dict","container","ssl-context","requests-session","httpx-client","urllib-handler","urllib-opener"}
        if any(value[0] in mutable and (value[1] is None or value[1] in starting_ids) for value in values):
            # Do not materialize existing shared mutable return values as
            # fresh factories. Preserve the possibility of escape by
            # invalidating their reachable state in the caller.
            self.escape((value for value in values if value[0] in mutable),env)
            return UNKNOWN
        if all(value[0]=="dict" for value in values) and len(set(values))>1:
            alternatives=[path.object(value) for value,path in paths]
            if any(state.get("opaque",True) for state in alternatives):
                return UNKNOWN
            fields=[state["fields"] for state in alternatives]
            keys=set().union(*(values.keys() for values in fields))
            if len(keys)>64:
                return UNKNOWN
            merged={key:self.agree([record.get(key,OMITTED) for record in fields]) for key in sorted(keys)}
            return self.new(env,"dict",{"fields":merged,"opaque":False})
        agreed=self.agree(values)
        return UNKNOWN if agreed[0] in mutable and agreed[1] is None else agreed

    def definition_effects(self,node,env):
        expressions=list(node.decorator_list)
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            args=node.args
            expressions.extend(expr for expr in args.defaults+args.kw_defaults if expr is not None)
        elif isinstance(node,ast.ClassDef):
            expressions.extend(node.bases)
            expressions.extend(keyword.value for keyword in node.keywords)
        for expression in expressions:
            if any(isinstance(part,(ast.Call,ast.NamedExpr,ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp))
                   for part in self.walk(expression)):
                # These are evaluated at declaration time but not interpreted
                # as helper calls. Any explicit escaping aliases become opaque.
                self.opaque_refs(expression,env,namespaces=True)

    def declaration(self,node,env,depth):
        is_function=isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))
        # A method does not lexically capture class-body locals. Nested
        # function captures may get rebound before invocation; only module
        # imports unshadowed by enclosing functions are reused.
        child=self.globals.copy() if is_function else env.copy()
        hidden=self.local_names(node.body)
        if is_function:
            hidden.update(item.arg for item in node.args.posonlyargs+node.args.args+node.args.kwonlyargs)
            hidden.update(item.arg for item in (node.args.vararg,node.args.kwarg) if item)
            blocked=set().union(hidden,*self.function_locals)
            self.function_locals.append(hidden)
        else:
            blocked=hidden
        for name in blocked:
            child.names.pop(name,None)
        try:
            self.block(node.body,child,True,depth+1)
        finally:
            if is_function:
                self.function_locals.pop()

    def block(self,nodes,env,conditional=False,depth=0,main=False):
        if depth>50:
            raise Budget()
        for node in nodes:
            self.step()
            if self.frames and self.frames[-1]["truncated"]:
                return False
            if main:
                here=self.local_names([node])
                for name in here:
                    self.module_writes[name]=self.module_writes.get(name,0)+1
            if isinstance(node,(ast.Import,ast.ImportFrom)):
                for alias in node.names:
                    name=alias.asname or alias.name.split(".")[0]
                    if alias.name=="*":
                        self.wildcard(node,env)
                    else:
                        env.names[name]=self.imported(node,alias,env,conditional)
            elif isinstance(node,(ast.Assign,ast.AnnAssign)):
                result=self.expr(node.value,env,conditional)
                for target in node.targets if isinstance(node,ast.Assign) else [node.target]:
                    self.store(target,result,env,conditional)
            elif isinstance(node,ast.AugAssign):
                self.expr(node.value,env,conditional)
                self.store(node.target,UNKNOWN,env,conditional)
            elif isinstance(node,ast.Delete):
                for target in node.targets:
                    self.store(target,OMITTED,env,conditional)
            elif isinstance(node,ast.Expr):
                self.expr(node.value,env,conditional)
            elif isinstance(node,(ast.Return,ast.Raise,ast.Break,ast.Continue)):
                if isinstance(node,ast.Return):
                    returned=self.expr(node.value,env,conditional) if node.value is not None else NULL
                    if self.frames and not self.frames[-1]["truncated"]:
                        frame=self.frames[-1]
                        if len(frame["returns"])>=WRAPPER_RETURNS:
                            self.abandon_wrapper()
                        else:
                            frame["returns"].append((returned,env.copy()))
                else:
                    self.expr(getattr(node,"exc",None),env,conditional)
                return False
            elif isinstance(node,ast.If):
                flag=self.expr(node.test,env,conditional)
                if flag in (ON,OFF):
                    if not self.block(node.body if flag==ON else node.orelse,env,conditional,depth+1):
                        return False
                else:
                    a,b=env.copy(),env.copy()
                    options=[]
                    if self.block(node.body,a,True,depth+1):
                        options.append(a)
                    if self.block(node.orelse,b,True,depth+1):
                        options.append(b)
                    if not options:
                        return False
                    self.join(env,options)
                    conditional=True
            elif isinstance(node,(ast.For,ast.AsyncFor,ast.While)):
                test=self.expr(node.test if isinstance(node,ast.While) else node.iter,env,conditional)
                if not isinstance(node,ast.While) or test!=OFF:
                    child=env.copy()
                    if not isinstance(node,ast.While):
                        self.store(node.target,UNKNOWN,child,True)
                    self.block(node.body,child,True,depth+1)
                    self.join(env,[env.copy(),child])
                    conditional=True
                self.block(node.orelse,env,True,depth+1)
            elif isinstance(node,(ast.With,ast.AsyncWith)):
                child=env.copy()
                for item in node.items:
                    binding=self.expr(item.context_expr,child,conditional)
                    if item.optional_vars:
                        self.store(item.optional_vars,binding if binding[0] in CLIENTS else UNKNOWN,child,True)
                self.block(node.body,child,True,depth+1)
                self.join(env,[env.copy(),child])
                conditional=True
            elif isinstance(node,SCOPES):
                if self.has_tls_provider:
                    self.definition_effects(node,env)
                env.names[node.name]=self.define_helper(node,env,self.local_names(node.body)) if main and isinstance(node,ast.FunctionDef) else UNKNOWN
                if main:
                    self.stable_declarations.append(node)
                else:
                    self.declaration(node,env,depth)
            else:
                # Unsupported control regions cannot establish reaching
                # mutation order. Inspect isolated obvious suites but widen
                # existing state where the unmodeled region references it.
                self.opaque_refs(node,env)
                for name in self.local_names([node]):
                    env.names.pop(name,None)
                for field in ("body","orelse","finalbody"):
                    group=getattr(node,field,None)
                    if isinstance(group,list):
                        self.block(group,env.copy(),True,depth+1)
                for handler in getattr(node,"handlers",()):
                    self.block(handler.body,env.copy(),True,depth+1)
                for case in getattr(node,"cases",()):
                    self.block(case.body,env.copy(),True,depth+1)
        return True

    def provider_present(self,tree):
        return any(isinstance(item,ast.ImportFrom) and not item.level and self.available(item.module or "") or
                   isinstance(item,ast.Import) and any(self.available(alias.name) for alias in item.names)
                   for item in ast.walk(tree))

    def run(self,tree):
        self.has_tls_provider=self.provider_present(tree)
        env=Env()
        self.block(tree.body,env,main=True)
        # Module globals that may be rebound cannot prove a provider inside a
        # function that could be invoked later. Local imports still resolve.
        stable={name:item for name,item in env.names.items()
                if self.module_writes.get(name)==1 and item[0]=="symbol"}
        self.globals=Env(stable,poisoned=env.poisoned,urllib_policy=env.urllib_policy,
                         poisoned_helpers=env.poisoned_helpers)
        for node in self.stable_declarations:
            self.declaration(node,self.globals,0)


def kind_conflict(state,role):
    return role in ("client","server") and state.get("kind") in ("client","server") and state["kind"]!=role


def analyze(source,local_modules=()):
    if not isinstance(source,str) or len(source)>SOURCE_LIMIT:
        return {"observations":[],"limited":True}
    try:
        if len(source.encode("utf-8"))>SOURCE_LIMIT:
            return {"observations":[],"limited":True}
    except UnicodeEncodeError:
        return {"observations":[],"limited":True}
    source=source.replace("\r\n","\n").replace("\r","\n")
    if not isinstance(local_modules,(list,tuple)) or len(local_modules)>2048:
        return {"observations":[],"limited":True}
    scanner=Scanner(source,local_modules)
    limited=False
    try:
        # Admit bounded syntax volume before constructing an AST. This
        # preflight does not substitute token matching for provider analysis.
        for index,_ in enumerate(tokenize.generate_tokens(io.StringIO(source).readline)):
            if index>=TOKEN_LIMIT:
                raise Budget()
        scanner.run(ast.parse(source))
    except (SyntaxError,tokenize.TokenError):
        limited=True
    except (Budget,RecursionError,ValueError):
        limited=True
    observations=sorted(scanner.observations,key=lambda row:(row["line"],row["column"],row["consumer"],
        row.get("invocation",{}).get("line",0),row.get("invocation",{}).get("column",0),row["role"]))
    return {"observations":observations,"limited":limited or scanner.wrapper_limited}


PROJECT_FILES=64
PROJECT_EDGES=384
PROJECT_DEPTH=8
PROJECT_TOKENS=180000
IMPORT_SPECIAL={"__name__","__package__","__path__","__spec__","__loader__","__builtins__"}


def virtual_path(path):
    if not isinstance(path,str) or not path or len(path)>4096 or "\0" in path or ":" in path:
        return None
    path=path.replace("\\","/")
    if path.startswith("/"):
        return None
    pieces=[]
    for part in path.split("/"):
        if part in ("","."):
            continue
        if part=="..":
            if not pieces:
                return None
            pieces.pop()
        else:
            pieces.append(part)
    return "/".join(pieces) if pieces else None


def virtual_module(path):
    pieces=path.split("/")
    if not pieces[-1].endswith(".py"):
        return None
    pieces[-1]=pieces[-1][:-3]
    package=pieces[-1]=="__init__"
    if package:
        pieces.pop()
    if not pieces or any(not item.isidentifier() or keyword.iskeyword(item) for item in pieces):
        return None
    return ".".join(pieces),package


class VirtualPython:
    def __init__(self,inputs,modules,skipped,strict=False):
        self.strict=strict
        self.paths={}
        self.providers={}
        self.namespace=set()
        self.errors={}
        self.names=set()
        self.edges=set()
        self.token_count=0
        self.has_provider=False
        self.known={name.strip().replace("/",".").removesuffix(".py").lstrip(".").split(".")[0]
                    for name in modules if isinstance(name,str) and len(name)<=300}
        self.roots=set()
        self.direct_ok=set()
        self.skipped=set()
        duplicate={}
        clean={}
        for item in inputs:
            if not isinstance(item,dict):
                continue
            path=virtual_path(item.get("path"))
            if path is None:
                continue
            if path in clean:
                duplicate[path]=True
            else:
                clean[path]=item
        for raw in skipped:
            path=virtual_path(raw)
            module=virtual_module(path) if path else None
            if module:
                self.skipped.add(module[0])
                self.known.add(module[0].split(".")[0])
        aggregate=0
        for i,path in enumerate(sorted(clean)):
            item=clean[path]
            self.paths[path]=item
            module=virtual_module(path)
            if module:
                label,package=module
                self.known.add(label.split(".")[0])
                self.providers.setdefault(label,[]).append((path,package))
                names=label.split(".")
                self.namespace.update(".".join(names[:j]) for j in range(1,len(names)))
            if path in duplicate:
                self.errors[path]="local-ambiguous"
                continue
            source=item.get("source")
            if not isinstance(source,str):
                self.errors[path]="local-unsupported"
                continue
            if self.strict and len(source)>SOURCE_LIMIT:
                self.errors[path]="graph-budget"
                continue
            try:
                size=len(source.encode("utf-8"))
            except UnicodeEncodeError:
                self.errors[path]="parse-failure"
                continue
            if self.strict:
                if size>SOURCE_LIMIT or aggregate+size>4*1024*1024:
                    self.errors[path]="graph-budget"
                    continue
                aggregate+=size
            else:
                aggregate+=size
                if size>SOURCE_LIMIT or aggregate>4*1024*1024:
                    self.errors[path]="graph-budget"
                    continue
            if not self.strict or path.endswith(".py"):
                self.direct_ok.add(path)
            if not module or i>=PROJECT_FILES:
                self.errors[path]="local-unsupported" if not module else "graph-budget"
                continue
            source=source.replace("\r\n","\n").replace("\r","\n")
            try:
                for token,_ in enumerate(tokenize.generate_tokens(io.StringIO(source).readline)):
                    self.token_count+=1
                    if token>=TOKEN_LIMIT or self.token_count>PROJECT_TOKENS:
                        raise Budget()
                tree=ast.parse(source)
            except (SyntaxError,tokenize.TokenError,ValueError):
                self.errors[path]="parse-failure"
                continue
            except (Budget,RecursionError):
                self.errors[path]="graph-budget"
                continue
            self.roots.add(path)
            self.paths[path]={**item,"source":source,"tree":tree,"module":module}
        for path in self.roots:
            checker=Scanner(self.paths[path]["source"],list(self.known))
            if checker.provider_present(self.paths[path]["tree"]):
                self.has_provider=True
                break

    def locate(self,module):
        names=module.split(".")
        for i in range(1,len(names)+1):
            prefix=".".join(names[:i])
            paths=self.providers.get(prefix,[])
            if len(paths)>1 or paths and prefix in self.skipped:
                return None,"local-ambiguous"
            if paths:
                path,package=paths[0]
                if path in self.errors:
                    return None,self.errors[path]
                if i!=len(names) and not package:
                    return None,"local-ambiguous"
            elif prefix in self.skipped:
                return None,"local-missing"
            elif self.strict and prefix in self.namespace:
                # A directory is not evidence of an installed namespace
                # package or a source root. It still claims local authority.
                return None,"local-unsupported"
        candidates=self.providers.get(module)
        if candidates:
            return candidates[0][0],None
        if module in self.namespace:
            return "",None
        return None,"local-missing"

    def edge(self,owner,target):
        if (owner,target) not in self.edges and len(self.edges)>=PROJECT_EDGES:
            return False
        self.edges.add((owner,target))
        return True


class ProjectScanner(Scanner):
    def __init__(self,root,graph):
        record=graph.paths[root]
        super().__init__(record["source"],list(graph.known))
        self.project=graph
        self.root=root
        self.active=root
        self.row_files={}
        self.reasons=set()
        self.issue_events=[]
        self.lexical=0
        self.helper_file={}
        self.environments={}
        self.loading=[]
        self.exports_failed={}
        self.lines_by_path={root:self.lines}

    def provider_present(self,tree):
        return self.project.has_provider

    def observation_context(self):
        return self.active,(self.project.paths[self.root]["path"] if self.active!=self.root and self.frames else None)

    def register_observation(self,item,site_file):
        self.row_files[id(item)]=site_file

    def issue(self,value):
        if value:
            self.reasons.add(value)
            self.issue_events.append(value)

    def declaration(self,node,env,depth):
        self.lexical+=1
        try:
            super().declaration(node,env,depth)
        finally:
            self.lexical-=1

    def coordinates_in(self,path):
        self.active=path
        if path not in self.lines_by_path:
            self.lines_by_path[path]=self.project.paths[path]["source"].split("\n")
        self.lines=self.lines_by_path[path]

    def define_helper(self,node,env,locals_seen):
        ref=super().define_helper(node,env,locals_seen)
        if ref[0]=="helper":
            self.helper_file[ref[1]]=self.active
        return ref

    @staticmethod
    def call_target_supported(node):
        return isinstance(node.func,(ast.Name,ast.Attribute))

    def helper_globals(self,token,env):
        owner=self.helper_file.get(token,self.active)
        if self.targets_poisoned(owner,env):
            self.issue("local-unsupported")
            return None
        if owner==self.root:
            return self.frames[0]["application"] if self.frames else env
        return self.environment(owner)

    def helper_body(self,token,function,child,conditional):
        previous=self.active
        self.coordinates_in(self.helper_file[token])
        try:
            return self.block(function.body,child,conditional)
        finally:
            self.coordinates_in(previous)

    def targets_poisoned(self,path,env):
        module=self.project.paths[path]["module"][0]
        return any(module==name[8:] or module.startswith(name[8:]+".")
                   for name in env.poisoned if name.startswith("project:"))

    def resolve_module(self,module,env,parents=True):
        if any(module==key[8:] or module.startswith(key[8:]+".") for key in env.poisoned if key.startswith("project:")):
            self.issue("local-unsupported")
            return None
        path,reason=self.project.locate(module)
        if reason or not self.project.edge(self.active,module):
            self.issue(reason or "graph-budget")
            return None
        if path is None:
            return None
        if path==self.root and self.active!=self.root and self.loading:
            self.issue("cycle")
            return None
        if parents:
            parts=module.split(".")
            for end in range(1,len(parts)):
                parent,why=self.project.locate(".".join(parts[:end]))
                if why:
                    self.issue(why)
                    return None
                if parent and parent!=self.root and parent not in self.loading and self.environment(parent) is None:
                    return None
        if path and path!=self.root and self.environment(path) is None:
            return None
        return path

    def absolute(self,node):
        if not node.level:
            return node.module or ""
        owning,package=self.project.paths[self.active]["module"]
        parts=owning.split(".")
        if not package:
            parts.pop()
        if not parts or node.level>len(parts):
            self.issue("local-unsupported")
            return None
        anchor=parts[:len(parts)-node.level+1]
        return ".".join(anchor+([node.module] if node.module else []))

    def exported(self,module,name,env,submodule=False):
        path,reason=self.project.locate(module)
        if reason:
            self.issue(reason)
            return UNKNOWN
        label=module+"."+name
        child,child_reason=(self.project.locate(label) if label in self.project.providers or
                            label in self.project.namespace or label in self.project.skipped else (None,"local-missing"))
        if path==self.active and path in self.loading and submodule:
            # A package initializer may import its own explicit child.
            if child is not None and self.resolve_module(label,env,parents=False) is not None:
                return ("project-module",label,label)
            self.issue(child_reason or "cycle")
            return UNKNOWN
        chosen=self.resolve_module(module,env)
        if chosen is None:
            return UNKNOWN
        if chosen==self.root:
            current=self.frames[0]["application"] if self.frames else env
            binding=current.names.get(name,UNKNOWN)
        elif chosen:
            target=self.environment(chosen)
            binding=target.names.get(name,UNKNOWN) if target else UNKNOWN
            if target and name in target.names and binding==UNKNOWN:
                self.issue("local-unsupported")
                return UNKNOWN
        else:
            binding=UNKNOWN
        if submodule and child is not None:
            exact=("project-module",label,label)
            if binding not in (UNKNOWN,exact):
                self.issue("local-ambiguous")
                return UNKNOWN
            if self.resolve_module(label,env) is not None:
                return exact
        if binding==UNKNOWN:
            self.issue(child_reason if submodule and child_reason!="local-missing" else "local-missing")
        return binding

    def imported(self,node,alias,env,conditional):
        if isinstance(node,ast.Import):
            module=alias.name
            if module.split(".")[0] not in self.project.known:
                return super().imported(node,alias,env,conditional)
            if self.lexical:
                return UNKNOWN
            if conditional:
                self.issue("local-unsupported")
                return UNKNOWN
            if self.resolve_module(module,env) is None:
                return UNKNOWN
            bound=module if alias.asname else module.split(".")[0]
            return ("project-module",bound,module)
        if node.level and "project-namespace" in env.poisoned:
            self.issue("local-unsupported")
            return UNKNOWN
        module=self.absolute(node)
        if module is None:
            return UNKNOWN
        if not node.level and module.split(".")[0] not in self.project.known:
            return super().imported(node,alias,env,conditional)
        if self.lexical:
            return UNKNOWN
        if conditional:
            self.issue("local-unsupported")
            return UNKNOWN
        return self.exported(module,alias.name,env,submodule=True)

    def wildcard(self,node,env):
        module=self.absolute(node)
        if not self.lexical and (node.level or module and module.split(".")[0] in self.project.known):
            self.issue("local-unsupported")
        super().wildcard(node,env)

    def attribute(self,base,name,env):
        if base[0]!="project-module":
            return super().attribute(base,name,env)
        module,allowed=base[1:]
        target=module+"."+name
        if allowed==target or allowed.startswith(target+"."):
            if self.resolve_module(target,env) is not None:
                return "project-module",target,allowed
            return UNKNOWN
        return self.exported(module,name,env)

    @staticmethod
    def members(values,overflow=False):
        values=list(values)
        known=Scanner.members(values,overflow)
        combined=tuple(dict.fromkeys((*known["items"],*(x for x in values if x[0]=="project-module"))))
        return {"items":combined[:ALIAS_MEMBERS],"overflow":known["overflow"] or len(combined)>ALIAS_MEMBERS}

    def poison_module(self,ref,env):
        if ref[0]=="project-module":
            env.poisoned.add("project:"+ref[1])

    def escape(self,values,env):
        values=list(values)
        pending=list(values)
        seen=set()
        while pending and len(seen)<ALIAS_MEMBERS:
            item=pending.pop()
            if item in seen:
                continue
            seen.add(item)
            self.poison_module(item,env)
            if item[0] in ("dict","container"):
                state=env.object(item)
                pending.extend(state.get("items",()))
                pending.extend(state.get("fields",{}).values())
        super().escape(values,env)
        if pending:
            env.poisoned.update("project:"+module for module in self.project.known)

    def store(self,target,value,env,conditional=False):
        if isinstance(target,ast.Name) and target.id in IMPORT_SPECIAL:
            env.poisoned.add("project-namespace")
        super().store(target,value,env,conditional)

    def store_attribute(self,base,name,value,env):
        if base[0]=="project-module":
            self.poison_module(base,env)
            return
        super().store_attribute(base,name,value,env)

    @staticmethod
    def literal_assignment(value):
        if isinstance(value,(ast.Constant,ast.Name)):
            return True
        if isinstance(value,ast.Attribute):
            while isinstance(value,ast.Attribute):
                value=value.value
            return isinstance(value,ast.Name)
        return False

    @staticmethod
    def main_guard(node):
        return (isinstance(node,ast.If) and not node.orelse and isinstance(node.test,ast.Compare) and
                isinstance(node.test.left,ast.Name) and node.test.left.id=="__name__" and
                len(node.test.ops)==1 and isinstance(node.test.ops[0],ast.Eq) and
                isinstance(node.test.comparators[0],ast.Constant) and node.test.comparators[0].value=="__main__")

    def environment(self,path):
        if path in self.environments:
            return self.environments[path]
        if path in self.exports_failed:
            self.issue(self.exports_failed[path])
            return None
        if path in self.loading:
            self.issue("cycle")
            return None
        if len(self.loading)>=PROJECT_DEPTH:
            self.issue("graph-budget")
            return None
        report=self.project.paths[path]
        if "tree" not in report:
            self.issue(self.project.errors.get(path,"local-missing"))
            return None
        previous=self.active
        self.coordinates_in(path)
        self.loading.append(path)
        env=Env()
        seen=set()
        before=len(self.issue_events)
        try:
            for node in report["tree"].body:
                self.step()
                names=[]
                if isinstance(node,(ast.Import,ast.ImportFrom)):
                    for alias in node.names:
                        if alias.name=="*":
                            self.issue("local-unsupported")
                            break
                        name=alias.asname or alias.name.split(".")[0]
                        env.names[name]=self.imported(node,alias,env,False)
                        names.append(name)
                elif isinstance(node,ast.FunctionDef):
                    parameters=node.args.posonlyargs+node.args.args+node.args.kwonlyargs
                    expressions=[x for x in (*node.args.defaults,*node.args.kw_defaults,
                                             *(p.annotation for p in parameters),node.returns) if x is not None]
                    if node.decorator_list or any(isinstance(part,(ast.Call,ast.NamedExpr,ast.Subscript,ast.Lambda,
                                    ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp))
                                    for expression in expressions for part in self.walk(expression)):
                        self.issue("local-unsupported")
                        break
                    env.names[node.name]=self.define_helper(node,env,self.local_names(node.body))
                    names.append(node.name)
                elif isinstance(node,(ast.Assign,ast.AnnAssign)):
                    targets=node.targets if isinstance(node,ast.Assign) else [node.target]
                    unsafe_annotation=isinstance(node,ast.AnnAssign) and not self.literal_assignment(node.annotation)
                    if len(targets)!=1 or not isinstance(targets[0],ast.Name) or unsafe_annotation or not self.literal_assignment(node.value):
                        self.issue("local-unsupported")
                        break
                    name=targets[0].id
                    env.names[name]=self.expr(node.value,env)
                    names.append(name)
                elif not (isinstance(node,ast.Pass) or isinstance(node,ast.Expr) and isinstance(node.value,ast.Constant) or self.main_guard(node)):
                    self.issue("local-unsupported")
                    break
                if set(names)&IMPORT_SPECIAL:
                    # An admitted source can overwrite these globals. In an
                    # imported module this invalidates the virtual namespace
                    # assumptions, including the otherwise literal main guard.
                    self.issue("local-unsupported")
                    break
                for name in names:
                    if name in seen:
                        env.names[name]=UNKNOWN
                    seen.add(name)
            errors=sorted(set(self.issue_events[before:]))
            if errors:
                self.exports_failed[path]=errors[0]
                return None
            self.environments[path]=env
            return env
        finally:
            self.loading.pop()
            self.coordinates_in(previous)


def project_batch(data,strict=False):
    inputs=data.get("inputs")
    if not isinstance(inputs,list) or len(inputs)>128:
        return []
    modules=data.get("localModules",[])
    skipped=data.get("skippedPaths",[])
    bad_metadata=not isinstance(modules,list) or len(modules)>2048 or not isinstance(skipped,list) or len(skipped)>256
    graph=VirtualPython(inputs,modules if isinstance(modules,list) and len(modules)<=2048 else [],
                        skipped if isinstance(skipped,list) and len(skipped)<=256 else [],strict)
    grouped={path:[] for path in graph.paths}
    issues={path:set() for path in graph.paths}
    for root in sorted(graph.paths):
        if root not in graph.roots:
            reason=graph.errors.get(root,"local-unsupported")
            issues[root].add(reason)
            # Within regular source bounds, independently analyze files that
            # missed only the project graph budget, without inventing edges.
            if reason in ("graph-budget","local-unsupported") and root in graph.direct_ok:
                result=analyze(graph.paths[root].get("source"),list(graph.known))
                grouped[root].extend(result["observations"])
            continue
        scanner=ProjectScanner(root,graph)
        try:
            scanner.run(graph.paths[root]["tree"])
        except (Budget,RecursionError):
            scanner.issue("graph-budget")
            result=analyze(graph.paths[root].get("source"),list(graph.known))
            grouped[root].extend(result["observations"])
        else:
            for row in scanner.observations:
                provider=scanner.row_files[id(row)]
                grouped[provider].append(row)
        if scanner.wrapper_limited:
            scanner.issue("graph-budget")
        issues[root].update(scanner.reasons)
    remaining=BATCH_OBS_LIMIT
    bounded={}
    for path in sorted(grouped):
        rows=sorted(grouped[path],key=lambda row:(row["line"],row["column"],row["consumer"],
                    row.get("callerFile",""),row.get("invocation",{}).get("line",0),
                    row.get("invocation",{}).get("column",0),row["role"]))
        unique=[]
        seen=set()
        for row in rows:
            key=json.dumps(row,separators=(",",":"),sort_keys=True)
            if key not in seen:
                seen.add(key)
                unique.append(row)
        count=min(OBS_LIMIT,remaining)
        if len(unique)>count:
            issues[path].add("graph-budget")
        bounded[path]=unique[:count]
        remaining-=len(bounded[path])
    result=[]
    for item in inputs:
        file=item.get("path") if isinstance(item,dict) else None
        path=virtual_path(file)
        scoped=set(issues.get(path,{"local-unsupported"}))
        if bad_metadata:
            scoped.add("graph-budget")
        limited=bool(scoped)
        result.append({"file":file if isinstance(file,str) and len(file)<=4096 else "","limited":limited,
                       "projectReasons":sorted(scoped),"result":{"observations":bounded.get(path,[]),"limited":limited}})
    return result


def batch(data):
    if isinstance(data,dict) and data.get("project") is True:
        return project_batch(data)
    inputs=data.get("inputs") if isinstance(data,dict) else None
    if not isinstance(inputs,list) or len(inputs)>128:
        return []
    modules=data.get("localModules",[])
    aggregate=0
    remaining=BATCH_OBS_LIMIT
    out=[]
    for item in inputs:
        file=item.get("path") if isinstance(item,dict) else None
        source=item.get("source") if isinstance(item,dict) else None
        result={"observations":[],"limited":True}
        size=None
        if isinstance(source,str) and len(source)<=SOURCE_LIMIT:
            try:
                size=len(source.encode("utf-8"))
            except UnicodeEncodeError:
                pass
        if isinstance(file,str) and len(file)<=4096 and size is not None and size<=SOURCE_LIMIT:
            aggregate+=size
            if aggregate<=4*1024*1024 and remaining:
                result=analyze(source,modules)
                if len(result["observations"])>remaining:
                    result={"observations":result["observations"][:remaining],"limited":True}
                remaining-=len(result["observations"])
        out.append({"file":file if isinstance(file,str) and len(file)<=4096 else "",
                    "limited":result["limited"],"result":result})
    return out


WIRE_INPUT_BYTES=24*1024*1024
WIRE_ROWS_BYTES=2500000


def wire_response(status,reasons,received,results):
    return {"version":1,"status":status,"reasons":reasons,
            "counts":{"received":received,"returned":len(results),"limited":sum(x["limited"] for x in results)},
            "results":results}


def reject_wire(reason,received=None):
    return wire_response("rejected",[reason],received,[])


def unique_keys(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key]=value
    return result


def reject_non_json(value):
    raise ValueError("non-json constant")


def wire_text(value,limit):
    if not isinstance(value,str) or not value or len(value)>limit or any(ord(c)<32 for c in value):
        return False
    try:
        return len(value.encode("utf-8"))<=limit
    except UnicodeEncodeError:
        return False


def bound_wire_results(results,project):
    remaining=WIRE_ROWS_BYTES
    dropped_callers=set()
    # Allocation and selection are stable across reordered requests.
    for record in sorted(results,key=lambda item:item["file"]):
        rows=record["result"]["observations"]
        stop_at=len(rows)
        for index,row in enumerate(rows):
            cost=len(json.dumps(row,ensure_ascii=False,separators=(",",":")).encode("utf-8"))+1
            if remaining<cost:
                stop_at=index
                break
            remaining-=cost
        if stop_at<len(rows):
            dropped_callers.add(record["file"])
            dropped_callers.update(row["callerFile"] for row in rows[stop_at:] if "callerFile" in row)
            del rows[stop_at:]
    for record in results:
        if record["file"] in dropped_callers:
            record["limited"]=record["result"]["limited"]=True
            if project:
                record["projectReasons"]=sorted({*record.get("projectReasons",[]),"graph-budget"})


def direct_v1(data):
    items=data["inputs"]
    paths=[virtual_path(item["path"]) for item in items]
    frequencies={}
    known=set(data.get("localModules",[]))
    for path in paths:
        if path is None:
            continue
        frequencies[path]=frequencies.get(path,0)+1
        module=virtual_module(path)
        if module:
            known.add(module[0].split(".")[0])
    result=[{"file":item["path"],"limited":True,
             "result":{"observations":[],"limited":True}} for item in items]
    aggregate=0
    remaining=BATCH_OBS_LIMIT
    for index in sorted(range(len(items)),key=lambda i:paths[i] or ""):
        path=paths[index]
        source=items[index]["source"]
        if not path or not path.endswith(".py") or frequencies[path]!=1 or len(source)>SOURCE_LIMIT:
            continue
        try:
            size=len(source.encode("utf-8"))
        except UnicodeEncodeError:
            continue
        if size>SOURCE_LIMIT or aggregate+size>4*1024*1024 or not remaining:
            continue
        aggregate+=size
        inspected=analyze(source,list(known))
        if len(inspected["observations"])>remaining:
            inspected={"observations":inspected["observations"][:remaining],"limited":True}
        remaining-=len(inspected["observations"])
        result[index]["limited"]=inspected["limited"]
        result[index]["result"]=inspected
    return result


def versioned_batch(raw):
    if len(raw)>WIRE_INPUT_BYTES:
        return reject_wire("input-bytes")
    try:
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=unique_keys,parse_constant=reject_non_json)
    except (ValueError,RecursionError):
        return reject_wire("invalid-json")
    if not isinstance(data,dict):
        return reject_wire("invalid-envelope")
    items=data.get("inputs")
    received=len(items) if isinstance(items,list) else None
    if "version" not in data or type(data["version"]) is not int or data["version"]!=1:
        return reject_wire("unsupported-version",received)
    if received is not None and received>128:
        return reject_wire("input-count",received)
    project=data.get("project")
    if (set(data)-{"version","inputs","project","localModules","skippedPaths"} or
            not isinstance(project,bool) or not isinstance(items,list)):
        return reject_wire("invalid-envelope",received)
    for name,count,limit in (("localModules",2048,300),("skippedPaths",256,4096)):
        hints=data.get(name,[])
        if not isinstance(hints,list) or len(hints)>count or any(not wire_text(h,limit) for h in hints):
            return reject_wire("invalid-envelope",received)
    if (not project and data.get("skippedPaths") or
            any(virtual_path(path) is None for path in data.get("skippedPaths",[]))):
        return reject_wire("invalid-envelope",received)
    if any(not isinstance(x,dict) or set(x)!={"path","source"} or not wire_text(x["path"],4096)
           or not isinstance(x["source"],str) for x in items):
        return reject_wire("invalid-envelope",received)
    try:
        results=project_batch(data,strict=True) if project else direct_v1(data)
        if len(results)!=received:
            return reject_wire("worker-error",received)
        bound_wire_results(results,project)
    except Exception:
        # The explicitly versioned boundary never writes source/tracebacks.
        return reject_wire("worker-error",received)
    return wire_response("partial" if any(x["limited"] for x in results) else "ok",[],received,results)


def main():
    if sys.argv[1:]==["--batch-v1"]:
        raw=sys.stdin.buffer.read(WIRE_INPUT_BYTES+1)
        payload=json.dumps(versioned_batch(raw),ensure_ascii=False,separators=(",",":"))
        sys.stdout.buffer.write(payload.encode("utf-8")+b"\n")
        return
    batched=sys.argv[1:]==["--batch"]
    result=[] if batched else {"observations":[],"limited":True}
    try:
        limit=24*1024*1024 if batched else 6*SOURCE_LIMIT
        text=sys.stdin.buffer.read(limit+1)
        if len(text)<=limit:
            data=json.loads(text)
            if batched:
                result=batch(data)
            elif isinstance(data,dict):
                result=analyze(data.get("source"),data.get("localModules",[]))
    except (ValueError,RecursionError):
        pass
    print(json.dumps(result,separators=(",",":")))


if __name__=="__main__":
    main()
