#!/usr/bin/env python3
"""Opt-in, in-memory static settings/framework sidecar. Never imports target code."""
import ast
import json
import math
import re
import sys
import tomllib
from pathlib import PurePosixPath

VERSION = 1
MAX_INPUT = 2_000_000
MAX_FILE = 200_000
MAX_FILES = 64
MAX_NODES_PER_FILE = 18000
MAX_NODES_TOTAL = 48000
MAX_AST_VISITS = 64000
MAX_TRAVERSAL_PER_FILE = 120000
MAX_TRAVERSAL_TOTAL = 360000
MAX_DEPTH = 24
MAX_PROFILES = 24
MAX_PROFILE_DEPTH = 8
MAX_ROWS = 128
MAX_SETTINGS_ROWS = 512
MAX_ITEMS = 256
MAX_STRING = 4096
UNKNOWN = object()
UNSET = object()
SAFE_KEYS = {
    'PASSWORD_HASHERS', 'SIGNING_BACKEND', 'INSTALLED_APPS', 'MIDDLEWARE',
    'SECURE_SSL_REDIRECT', 'SESSION_COOKIE_SECURE', 'CSRF_COOKIE_SECURE',
    'SESSION_COOKIE_HTTPONLY', 'CSRF_COOKIE_HTTPONLY',
    'SECURE_HSTS_SECONDS', 'SECURE_HSTS_INCLUDE_SUBDOMAINS',
    'SECURE_HSTS_PRELOAD', 'SECURE_PROXY_SSL_HEADER', 'DEBUG', 'EMAIL_USE_TLS', 'EMAIL_USE_SSL', 'CACHES',
    'SESSION_COOKIE_SAMESITE', 'CSRF_COOKIE_SAMESITE',
    'SESSION_COOKIE_SECURE', 'SESSION_COOKIE_HTTPONLY',
    'WTF_CSRF_ENABLED', 'WTF_CSRF_SSL_STRICT', 'TESTING',
    'SECRET_KEY', 'SECRET_KEY_FALLBACKS', 'SECURITY_PASSWORD_HASH',
    'SECURITY_PASSWORD_SALT',
}
BOOL_KEYS = SAFE_KEYS - {
    'PASSWORD_HASHERS', 'SIGNING_BACKEND', 'INSTALLED_APPS', 'MIDDLEWARE',
    'SECURE_HSTS_SECONDS', 'SECURE_PROXY_SSL_HEADER',
    'SESSION_COOKIE_SAMESITE', 'CSRF_COOKIE_SAMESITE', 'SECRET_KEY',
    'SECRET_KEY_FALLBACKS', 'SECURITY_PASSWORD_HASH', 'SECURITY_PASSWORD_SALT', 'CACHES',
}
# Fixed public taxonomy only. Never emit input-controlled values, paths, env names,
# route names/URLs, identifiers, or exception text.
HASHERS = {
    'django.contrib.auth.hashers.PBKDF2PasswordHasher': 'django-pbkdf2',
    'django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher': 'django-pbkdf2-sha1',
    'django.contrib.auth.hashers.Argon2PasswordHasher': 'django-argon2',
    'django.contrib.auth.hashers.BCryptSHA256PasswordHasher': 'django-bcrypt-sha256',
    'django.contrib.auth.hashers.ScryptPasswordHasher': 'django-scrypt',
    'django.contrib.auth.hashers.MD5PasswordHasher': 'django-md5',
    'django.contrib.auth.hashers.SHA1PasswordHasher': 'django-sha1',
}
MIDDLEWARE = {
    'django.middleware.security.SecurityMiddleware':'django-security',
    'django.middleware.csrf.CsrfViewMiddleware':'django-csrf',
    'django.contrib.sessions.middleware.SessionMiddleware':'django-session',
    'django.contrib.auth.middleware.AuthenticationMiddleware':'django-auth',
}
APPS = {
    'django.contrib.auth':'django-auth',
    'django.contrib.sessions':'django-sessions',
    'django.contrib.admin':'django-admin',
    'django.contrib.contenttypes':'django-contenttypes',
}
SIGNING = {'django.core.signing.TimestampSigner':'django-timestamp-signer',
           'django.core.signing.Signer':'django-signer'}
PASSWORD_ALGORITHMS = {'bcrypt':'bcrypt','argon2':'argon2','pbkdf2_sha256':'pbkdf2-sha256',
                       'pbkdf2_sha512':'pbkdf2-sha512','scrypt':'scrypt'}
EXTENSIONS = {'flask_login.LoginManager':'flask-login',
              'flask_limiter.Limiter':'flask-limiter',
              'flask_wtf.csrf.CSRFProtect':'flask-csrf',
              'flask_wtf.CSRFProtect':'flask-csrf',
              'flask_security.Security':'flask-security'}
MODULE_RE = re.compile(r'[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*\Z')
PATH_PART = re.compile(r'[A-Za-z_0-9][A-Za-z0-9_.-]*\Z')
class Reject(Exception): pass
class TraversalLimit(Exception): pass
def reject(code):
    raise Reject(code)
def unique_pairs(pairs):
    out = {}
    for k,v in pairs:
        if k in out:
            reject('duplicate-key')
        out[k] = v
    return out
def json_parse(s):
    return json.loads(s, object_pairs_hook=unique_pairs,
                      parse_constant=lambda x: reject('nonfinite-value'))
def check_value(x, depth=0, budget=None):
    if budget is None: budget=[4096]
    budget[0]-=1
    if budget[0]<0 or depth>MAX_DEPTH: reject('value-limit')
    if x is None or isinstance(x,bool): return x
    if isinstance(x,int):
        if abs(x)>2**53-1:reject('value-limit')
        return x
    if isinstance(x,float):
        if not math.isfinite(x): reject('nonfinite-value')
        return x
    if isinstance(x,str):
        if len(x)>MAX_STRING:reject('value-limit')
        return x
    if isinstance(x,(tuple,list)):
        if len(x)>MAX_ITEMS:reject('value-limit')
        return [check_value(v,depth+1,budget) for v in x]
    if isinstance(x,dict):
        if len(x)>MAX_ITEMS or any(not isinstance(k,str) or len(k)>MAX_STRING for k in x):reject('value-limit')
        return {k:check_value(v,depth+1,budget) for k,v in x.items()}
    reject('unsupported-data-value')
def path_ok(path):
    if not isinstance(path,str) or len(path)>240 or '\\' in path or path.startswith('/') or ':' in path or '\x00' in path:
        return False
    parts=path.split('/')
    return len(parts)<=12 and all(p not in {'.','..',''} and PATH_PART.fullmatch(p) for p in parts) and str(PurePosixPath(path))==path
def module_ok(name): return isinstance(name,str) and len(name)<=200 and MODULE_RE.fullmatch(name) is not None
def checked_dict(x,keys,code):
    if not isinstance(x,dict) or set(x)-set(keys): reject(code)
    return x
def fixed_settings(d):
    if not isinstance(d,dict) or len(d)>MAX_ITEMS:reject('invalid-settings-map')
    # Store any synthetic keys internally to enable settings aliases, but project only fixed keys.
    return check_value(d)
def position(node,file_id,source):
    line=getattr(node,'lineno',1); col=getattr(node,'col_offset',0)
    # Python columns are UTF-8 bytes. Public coordinate is UTF-16 one-based.
    lines=re.split(r'\r\n|\r|\n',source)
    if 0<line<=len(lines):
        physical=lines[line-1]
        bom=line==1 and physical.startswith('\ufeff')
        if bom:physical=physical[1:]
        col=len(physical.encode('utf-8')[:col].decode('utf-8').encode('utf-16-le'))//2+int(bom)
    return {'fileId':file_id,'line':line,'column':col+1}
def sanitize_value(key,value):
    if value is UNKNOWN: return 'unknown',None
    if value is UNSET: return 'unset',None
    if key in {'SECRET_KEY','SECURITY_PASSWORD_SALT'}:
        return ('known',{'present':bool(value),'redacted':True}) if value is None or isinstance(value,str) else ('unknown',None)
    if key=='SECRET_KEY_FALLBACKS':
        return ('known',{'count':len(value),'redacted':True}) if isinstance(value,list) and all(isinstance(v,str) for v in value) else ('unknown',None)
    if key in BOOL_KEYS:
        return ('known',value) if isinstance(value,bool) else ('unknown',None)
    if key=='SECURE_HSTS_SECONDS':
        return ('known',value) if type(value) is int and 0<=value<=315360000 else ('unknown',None)
    if key=='SECURE_PROXY_SSL_HEADER':
        return ('known',{'pairConfigured':True,'redacted':True}) if isinstance(value,list) and len(value)==2 and all(isinstance(v,str) for v in value) else ('unknown',None)
    if key in {'SESSION_COOKIE_SAMESITE','CSRF_COOKIE_SAMESITE'}:
        if value is None:return 'known','none-value'
        if isinstance(value,str) and value.lower() in {'strict','lax','none'}:return 'known',value.lower()
        return 'unknown',None
    if key in {'PASSWORD_HASHERS','INSTALLED_APPS','MIDDLEWARE'}:
        if not isinstance(value,list) or not all(isinstance(v,str) for v in value):return 'unknown',None
        table={'PASSWORD_HASHERS':HASHERS,'INSTALLED_APPS':APPS,'MIDDLEWARE':MIDDLEWARE}[key]
        return 'known',{'count':len(value),'recognized': [table.get(v,'other-configured') for v in value]}
    if key=='CACHES':
        # Only bounded public backend families; aliases and location/options
        # may contain private material, and are never included.
        if not isinstance(value,dict) or len(value)>16:return 'unknown',None
        table={'django.core.cache.backends.locmem.LocMemCache':'django-local-memory',
               'django.core.cache.backends.redis.RedisCache':'django-redis',
               'django.core.cache.backends.db.DatabaseCache':'django-database',
               'django.core.cache.backends.dummy.DummyCache':'django-dummy',
               'django.core.cache.backends.filebased.FileBasedCache':'django-file',
               'django.core.cache.backends.memcached.PyMemcacheCache':'django-memcached'}
        if any(not isinstance(item,dict) or not isinstance(item.get('BACKEND'),str) for item in value.values()):
            return 'unknown',None
        return 'known',{'count':len(value),'recognized':sorted(table.get(item['BACKEND'],'other-configured') for item in value.values())}
    if key in {'SIGNING_BACKEND','SECURITY_PASSWORD_HASH'} and isinstance(value,str):
        return 'known', (SIGNING if key=='SIGNING_BACKEND' else PASSWORD_ALGORITHMS).get(value,'other-configured')
    return 'unknown',None

def profile_context(profiles, name):
    if profiles is None:profiles={}
    if not isinstance(profiles,dict) or len(profiles)>MAX_PROFILES:reject('invalid-profiles')
    for n,p in profiles.items():
        if not module_ok(n):reject('invalid-profile-name')
        checked_dict(p,{'extends','env','completeEnv','settings','settingsModule','configFiles'},'invalid-profile')
        if 'extends' in p and not module_ok(p['extends']):reject('invalid-profile-parent')
        if 'env' in p and (not isinstance(p['env'],dict) or not all(isinstance(k,str) and len(k)<=128 and (v is None or isinstance(v,str)) for k,v in p['env'].items())):reject('invalid-profile-env')
        if 'completeEnv' in p and not isinstance(p['completeEnv'],bool):reject('invalid-profile')
        if 'settings' in p:fixed_settings(p['settings'])
        if 'settingsModule' in p and not module_ok(p['settingsModule']):reject('invalid-settings-module')
        if 'configFiles' in p and (not isinstance(p['configFiles'],list) or not all(path_ok(v) for v in p['configFiles'])):reject('unsafe-config-path')
    if name is None:return {'env':{},'completeEnv':False,'settings':{},'configFiles':[],'depth':0,'selected':False}
    if not module_ok(name):reject('invalid-profile-name')
    seen=set()
    def fold(n,depth):
        if depth>MAX_PROFILE_DEPTH:reject('profile-depth-limit')
        if n in seen:reject('profile-cycle')
        if n not in profiles:reject('missing-profile')
        seen.add(n); p=profiles[n]
        r=fold(p['extends'],depth+1) if 'extends' in p else {'env':{},'completeEnv':False,'settings':{},'configFiles':[],'depth':0,'selected':True}
        r['depth']+=1
        for key in ('env','settings'):r[key]={**r[key],**p.get(key,{})}
        if 'completeEnv' in p:r['completeEnv']=p['completeEnv']
        if 'settingsModule' in p:r['settingsModule']=p['settingsModule']
        if 'configFiles' in p:r['configFiles']=p['configFiles']
        return r
    return fold(name,1)

def safe_yaml(s):
    try:
        import yaml
    except ImportError:reject('yaml-parser-unavailable')
    # No tag directives, anchors, aliases or explicit tags. Compose nodes only;
    # no constructor ever instantiates document-defined objects.
    try:
        for i,event in enumerate(yaml.parse(s,Loader=yaml.SafeLoader)):
            if i>8192:reject('yaml-event-limit')
            if getattr(event,'anchor',None) is not None or getattr(event,'tag',None) is not None:reject('yaml-tags-anchors-aliases')
            if getattr(event,'tags',None):reject('yaml-tags-anchors-aliases')
            if isinstance(event,yaml.AliasEvent):reject('yaml-tags-anchors-aliases')
        root=yaml.compose(s,Loader=yaml.SafeLoader)
        budget=[4096]
        def convert(n,depth):
            budget[0]-=1
            if budget[0]<0 or depth>MAX_DEPTH:reject('value-limit')
            prefix='tag:yaml.org,2002:'
            if not n.tag.startswith(prefix):reject('yaml-unsupported-tag')
            tag=n.tag[len(prefix):]
            if isinstance(n,yaml.ScalarNode):
                v=n.value
                if tag=='str':return v
                if tag=='null':return None
                if tag=='bool' and v.lower() in {'true','false'}:return v.lower()=='true'
                if tag=='int' and re.fullmatch(r'-?(?:0|[1-9][0-9]*)',v):return int(v)
                if tag=='float' and re.fullmatch(r'-?[0-9]+\.[0-9]+(?:[eE][+-]?[0-9]+)?',v):return float(v)
                reject('yaml-unsupported-scalar')
            if isinstance(n,yaml.SequenceNode) and tag=='seq':return [convert(x,depth+1) for x in n.value]
            if isinstance(n,yaml.MappingNode) and tag=='map':
                out={}
                for k,v in n.value:
                    ck=convert(k,depth+1)
                    if not isinstance(ck,str):reject('invalid-settings-map')
                    if ck in out:reject('duplicate-key')
                    out[ck]=convert(v,depth+1)
                return out
            reject('yaml-unsupported-tag')
        return convert(root,0) if root is not None else {}
    except Reject:raise
    except (yaml.YAMLError,RecursionError,ValueError,TypeError):reject('invalid-yaml')

class Analyzer:
    def __init__(self,files,profile):
        self.files=files;self.profile=profile
        self.ids={p:f'input-{i+1}' for i,p in enumerate(sorted(files))}
        self.trees={};self.cache={};self.visiting=set();self.reasons=set();self.framework=[]
        self.records={};self.config_count=0;self.framework_rows=0;self.scanned=set()
        self.fw_exports={};self.fw_visiting=set();self.namespace_exports={};self.config_status={};self.function_lifetimes={}
        self.ast_nodes={};self.ast_visits=0;self.total_ast_nodes=0;self.parse_status={}
        self.analysis_status={};self.analysis_steps={};self.total_analysis_steps=0;self.active_path=None
        self._parse()
    def _parse(self):
        # Byte admission is enforced before AST parse. Partition node admission
        # by virtual file, retain safe neighbors, cap both accepted project nodes
        # and all node-count traversal (including rejected partitions).
        for path,source in sorted(self.files.items()):
            if not path.endswith('.py'):continue
            if self.ast_visits>=MAX_AST_VISITS:
                self.parse_status[path]='ast-aggregate-limit';self.reasons.add('ast-aggregate-limit');continue
            try:
                tree=ast.parse(source.encode('utf-8') if source.startswith('\ufeff') else source,filename='<virtual-input>')
                nodes=0;reason=None
                for node in ast.walk(tree):
                    if self.ast_visits>=MAX_AST_VISITS:
                        reason='ast-aggregate-limit';break
                    if nodes>=MAX_NODES_PER_FILE:
                        reason='ast-node-limit';break
                    nodes+=1;self.ast_visits+=1
                self.ast_nodes[path]=nodes
                if reason is None and self.total_ast_nodes+nodes>MAX_NODES_TOTAL:
                    reason='ast-aggregate-limit'
                if reason:
                    self.parse_status[path]=reason;self.reasons.add(reason);continue
                self.total_ast_nodes+=nodes;self.trees[path]=tree
            except (SyntaxError,RecursionError,ValueError):
                self.parse_status[path]='python-parse-failed';self.reasons.add('python-parse-failed')
    def charge(self):
        path=self.active_path
        if path is None:return
        if self.total_analysis_steps>=MAX_TRAVERSAL_TOTAL:raise TraversalLimit('ast-traversal-aggregate-limit')
        if self.analysis_steps.get(path,0)>=MAX_TRAVERSAL_PER_FILE:raise TraversalLimit('ast-traversal-file-limit')
        self.total_analysis_steps+=1;self.analysis_steps[path]=self.analysis_steps.get(path,0)+1
    def walk_nodes(self,node):
        for n in ast.walk(node):
            self.charge();yield n
    def mark_analysis_partial(self,path,reason):
        self.analysis_status[path]=reason;self.reasons.add(reason)
        file_id=self.ids[path]
        # Facts found before the traversal stop are source declarations but
        # their full-file context is incomplete. Preserve, explicitly downgrade.
        for fact in self.framework:
            if (fact.get('source') or {}).get('fileId')==file_id:
                fact['certainty']='ambiguous-declaration';fact['reason']='unresolved-binding-or-configuration'
        for rec in list(self.records.values()):
            if (rec.get('source') or {}).get('fileId')==file_id or (':'+file_id+':') in rec['container']:
                self.add_setting(rec['key'],UNKNOWN,'framework-config-unknown',rec['source'],rec['container'],rec['context'])
    def source_root_present(self,mod):
        # A present admitted root module or package can shadow a dotted
        # external provider even when the requested child is absent. Namespace
        # folders are similarly ambiguous; never resolve through host imports.
        if not module_ok(mod):return False
        first=mod.split('.',1)[0]
        return first+'.py' in self.files or any(path.startswith(first+'/') and path.endswith('.py') for path in self.files)

    def module_path(self,mod):
        if not module_ok(mod):return None
        parts=mod.split('.'); stem='/'.join(parts)
        # Require regular admitted package ancestry. Never resolve via FS/imports.
        for i in range(1,len(parts)):
            if '/'.join(parts[:i])+'/__init__.py' not in self.files:return None
        candidates=[x for x in (stem+'.py',stem+'/__init__.py') if x in self.files]
        if len(candidates)!=1:
            if len(candidates)>1:self.reasons.add('ambiguous-module')
            return None
        return candidates[0]
    def relative(self,path,node):
        if node.level==0:return node.module or ''
        parts=path.split('/')[:-1]
        if node.level>len(parts): # package root cannot escape virtual set
            return None
        for i in range(1,len(parts)+1):
            if '/'.join(parts[:i])+'/__init__.py' not in self.files:return None
        base=parts[:len(parts)-node.level+1]
        if node.module:base+=node.module.split('.')
        return '.'.join(base)
    def pos(self,path,node):return position(node,self.ids[path],self.files[path])
    def bindname(self,node,bindings):
        if isinstance(node,ast.Name):return bindings.get(node.id)
        if isinstance(node,ast.Attribute):
            x=self.bindname(node.value,bindings)
            if isinstance(x,str) and x.startswith('@local-module:'):
                return self.namespace_exports.get(x,{}).get(node.attr)
            return x+'.'+node.attr if isinstance(x,str) and not x.startswith('@') else None
        return None
    def eval(self,node,values,bindings,depth=0):
        self.charge()
        if node is None or depth>MAX_DEPTH:return UNKNOWN
        rec=lambda n:self.eval(n,values,bindings,depth+1)
        if isinstance(node,ast.Constant):
            try:return check_value(node.value)
            except Reject:return UNKNOWN
        if isinstance(node,ast.Name):return values.get(node.id,UNKNOWN)
        if isinstance(node,(ast.List,ast.Tuple)):
            if len(node.elts)>MAX_ITEMS:return UNKNOWN
            items=[rec(x) for x in node.elts]
            return UNKNOWN if any(x is UNKNOWN for x in items) else items
        if isinstance(node,ast.Dict):
            out={};explicit=set()
            if len(node.keys)>MAX_ITEMS:return UNKNOWN
            for k,v in zip(node.keys,node.values):
                if k is None:
                    # Known admitted mapping spreads follow source order.
                    # Unknown/dynamic mapping retains uncertainty.
                    spread=rec(v)
                    if not isinstance(spread,dict):return UNKNOWN
                    out.update(spread)
                    if len(out)>MAX_ITEMS:return UNKNOWN
                    continue
                kk,vv=rec(k),rec(v)
                if not isinstance(kk,str) or kk in explicit:
                    if isinstance(kk,str):self.reasons.add('duplicate-python-dict-key')
                    return UNKNOWN
                if vv is UNKNOWN:return UNKNOWN
                explicit.add(kk)
                out[kk]=vv
                if len(out)>MAX_ITEMS:return UNKNOWN
            return out
        if isinstance(node,ast.Attribute):
            base=rec(node.value)
            return base.get(node.attr,UNKNOWN) if isinstance(base,dict) else UNKNOWN
        if isinstance(node,ast.Subscript):
            base,key=rec(node.value),rec(node.slice)
            if self.bindname(node.value,bindings)=='os.environ' and isinstance(key,str):
                if bindings.get('@env-invalidated'):return UNKNOWN
                value=self.profile['env'].get(key)
                return value if isinstance(value,str) else UNKNOWN
            if isinstance(base,dict) and isinstance(key,str):return base.get(key,UNKNOWN)
            return UNKNOWN
        if isinstance(node,ast.UnaryOp) and isinstance(node.op,ast.Not):
            v=rec(node.operand);return not v if type(v) is bool else UNKNOWN
        if isinstance(node,ast.BinOp) and isinstance(node.op,ast.Add):
            a,b=rec(node.left),rec(node.right)
            if type(a) is type(b) and isinstance(a,(str,list,int)) and not isinstance(a,bool):
                try:return check_value(a+b)
                except Reject:return UNKNOWN
            return UNKNOWN
        if isinstance(node,ast.IfExp):
            cond,a,b=rec(node.test),rec(node.body),rec(node.orelse)
            if type(cond) is bool:return a if cond else b
            return a if self.equal(a,b) else UNKNOWN
        if isinstance(node,ast.Call):
            bound=self.bindname(node.func,bindings)
            if bound in {'os.getenv','os.environ.get'} and 1<=len(node.args)<=2 and not node.keywords:
                if bindings.get('@env-invalidated'):return UNKNOWN
                name=rec(node.args[0]);default=rec(node.args[1]) if len(node.args)==2 else None
                if not isinstance(name,str):return UNKNOWN
                env=self.profile['env']
                if name in env:return default if env[name] is None else env[name]
                return default if self.profile['completeEnv'] else UNKNOWN
            return UNKNOWN
        return UNKNOWN
    @staticmethod
    def equal(a,b):
        return a is b or (a is not UNKNOWN and b is not UNKNOWN and a is not UNSET and b is not UNSET and type(a) is type(b) and a==b)
    def module(self,path,depth=0):
        if depth>MAX_PROFILE_DEPTH:
            self.reasons.add('module-depth-limit');return {},{}
        if path in self.cache:return self.cache[path]
        if path in self.visiting:
            self.reasons.add('settings-module-cycle');return {},{}
        if path not in self.trees:
            self.reasons.add('settings-module-unavailable');return {},{}
        self.visiting.add(path)
        vals={}; origins={}; binds={};saved=self.active_path;self.active_path=path
        try:
            self.eval_block(self.trees[path].body,path,vals,origins,binds,depth)
        except (TraversalLimit,RecursionError) as ex:
            why=str(ex) if isinstance(ex,TraversalLimit) else 'ast-traversal-depth-limit'
            self.mark_analysis_partial(path,why)
            # An unfinished selected module may overwrite any prior declaration.
            vals={k:UNKNOWN for k in SAFE_KEYS};origins={k:None for k in SAFE_KEYS}
        finally:
            self.active_path=saved;self.visiting.remove(path)
        self.cache[path]=(vals,origins)
        return vals,origins
    def invalidate_aliases(self,name,origin,vals,origins,binds):
        old=vals.get(name,UNKNOWN)
        aliases=[k for k,v in vals.items() if isinstance(old,(dict,list)) and v is old]
        for k in {*aliases,name}:vals[k]=UNKNOWN;origins[k]=origin;binds.pop(k,None)
    def opaque_effects(self,expr,origin,vals,origins,binds):
        # No execution or interprocedural side-effect proof; calls may mutate named containers.
        for n in self.walk_nodes(expr):
            if not isinstance(n,ast.Call):continue
            bound=self.bindname(n.func,binds)
            if bound in {'os.getenv','os.environ.get'}:continue
            if bound in {'os.environ.update','os.environ.setdefault','os.environ.pop','os.environ.clear','os.putenv','os.unsetenv','os.environ.__setitem__','os.environ.__delitem__'}:
                binds['@env-invalidated']=True;self.reasons.add('source-environment-mutation-unknown')
            names=[]
            if isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name):names.append(n.func.value.id)
            names.extend(x.id for x in n.args if isinstance(x,ast.Name))
            names.extend(x.value.id for x in n.keywords if isinstance(x.value,ast.Name))
            for name in names:
                if isinstance(vals.get(name),(list,dict)):self.invalidate_aliases(name,origin,vals,origins,binds)
            # An unknown module-level call could overwrite settings globals. Keep
            # previously known values unavailable unless explicit later layers restore.
            touched=[k for k in vals if (k in SAFE_KEYS or k=='DATABASES') and vals[k] is not UNKNOWN]
            if touched:self.reasons.add('unknown-settings-side-effect')
            for k in touched:vals[k]=UNKNOWN;origins[k]=origin
    def assign(self,target,value,origin,vals,origins,binds):
        if isinstance(target,ast.Name):
            vals[target.id]=value;origins[target.id]=origin;binds.pop(target.id,None)
        elif isinstance(target,ast.Subscript) and self.bindname(target.value,binds)=='os.environ':
            binds['@env-invalidated']=True;self.reasons.add('source-environment-mutation-unknown')
        elif isinstance(target,ast.Subscript) and isinstance(target.value,ast.Name):
            # Reject arbitrary mutation rather than silently retaining a previously known dict.
            self.invalidate_aliases(target.value.id,origin,vals,origins,binds)
        elif isinstance(target,ast.Attribute) and isinstance(target.value,ast.Name):
            self.invalidate_aliases(target.value.id,origin,vals,origins,binds)
        else:
            for x in self.walk_nodes(target):
                if isinstance(x,ast.Name):vals[x.id]=UNKNOWN;origins[x.id]=origin;binds.pop(x.id,None)
    def eval_block(self,body,path,vals,origins,binds,depth):
        if depth>MAX_DEPTH:
            self.reasons.add('settings-control-depth-limit')
            for k in vals: vals[k]=UNKNOWN
            return
        for st in body:
            self.charge()
            pos=self.pos(path,st)
            if isinstance(st,ast.Import):
                for m in st.names:
                    local=m.asname or m.name.split('.')[0]
                    binds[local]=m.name if m.asname else m.name.split('.')[0];vals.pop(local,None)
                    pp=self.module_path(m.name)
                    if pp and (m.asname or '.' not in m.name):
                        vv,_=self.module(pp,depth+1);vals[local]=vv.copy();binds.pop(local,None)
                    elif pp:self.reasons.add('unmodeled-dotted-import')
                    elif self.source_root_present(m.name):
                        binds.pop(local,None);vals[local]=UNKNOWN;self.reasons.add('settings-local-import-unknown')
            elif isinstance(st,ast.ImportFrom):
                target_mod=self.relative(path,st); localpath=self.module_path(target_mod)
                if localpath:
                    vv,oo=self.module(localpath,depth+1)
                    for item in st.names:
                        if item.name=='*':
                            # Dynamic __all__ / external star not admitted.
                            if '__all__' in vv:
                                # Dynamic/unknown __all__ affects only exported values, do not guess.
                                self.reasons.add('unsupported-star-all')
                                for k in SAFE_KEYS:vals[k]=UNKNOWN;origins[k]=pos
                                continue
                            for k,v in vv.items():
                                if not k.startswith('_'):
                                    vals[k]=v;origins[k]=oo.get(k,pos);binds.pop(k,None)
                        else:
                            name=item.asname or item.name
                            vals[name]=vv.get(item.name,UNKNOWN);origins[name]=oo.get(item.name,pos);binds.pop(name,None)
                else:
                    for item in st.names:
                        if item.name=='*':
                            self.reasons.add('unresolved-star-import')
                            for k in SAFE_KEYS: vals[k]=UNKNOWN;origins[k]=pos
                        else:
                            n=item.asname or item.name
                            if target_mod and self.source_root_present(target_mod):
                                binds.pop(n,None);vals[n]=UNKNOWN;origins[n]=pos
                                self.reasons.add('settings-local-import-unknown')
                            else:
                                binds[n]=(target_mod+'.'+item.name) if target_mod else None;vals.pop(n,None)
                                if n.isupper():vals[n]=UNKNOWN;origins[n]=pos
                    if st.level:self.reasons.add('unresolved-local-import')
            elif isinstance(st,(ast.Assign,ast.AnnAssign)):
                targets=st.targets if isinstance(st,ast.Assign) else [st.target]
                if st.value is None:continue
                v=self.eval(st.value,vals,binds)
                bind=self.bindname(st.value,binds)
                self.opaque_effects(st.value,pos,vals,origins,binds)
                for t in targets:
                    self.assign(t,v,pos,vals,origins,binds)
                    if isinstance(t,ast.Name) and bind:binds[t.id]=bind
            elif isinstance(st,ast.AugAssign):
                a=self.eval(st.target,vals,binds);b=self.eval(st.value,vals,binds)
                result=UNKNOWN
                if isinstance(st.op,ast.Add) and type(a) is type(b) and isinstance(a,(str,list,int)) and not isinstance(a,bool):
                    try:result=check_value(a+b)
                    except Reject:pass
                self.assign(st.target,result,pos,vals,origins,binds)
            elif isinstance(st,ast.If):
                cond=self.eval(st.test,vals,binds)
                if type(cond) is bool:
                    self.eval_block(st.body if cond else st.orelse,path,vals,origins,binds,depth+1)
                else:
                    left,lo,lb=vals.copy(),origins.copy(),binds.copy()
                    right,ro,rb=vals.copy(),origins.copy(),binds.copy()
                    self.eval_block(st.body,path,left,lo,lb,depth+1)
                    self.eval_block(st.orelse,path,right,ro,rb,depth+1)
                    for k in left.keys()|right.keys():
                        a,b=left.get(k,UNSET),right.get(k,UNSET)
                        vals[k]=a if self.equal(a,b) and a is not UNSET else UNKNOWN
                        origins[k]=lo.get(k,ro.get(k,pos)) if self.equal(a,b) else pos
                    env_bad=lb.get('@env-invalidated') or rb.get('@env-invalidated')
                    binds.clear();binds.update({k:v for k,v in lb.items() if v==rb.get(k)})
                    if env_bad:binds['@env-invalidated']=True
            elif isinstance(st,ast.ClassDef):
                cv={};co={};cb=binds.copy()
                self.eval_block(st.body,path,cv,co,cb,depth+1)
                vals[st.name]=UNKNOWN if st.bases or st.keywords else cv
                if st.bases or st.keywords:self.reasons.add('settings-class-inheritance-unknown')
                origins[st.name]=pos;binds.pop(st.name,None)
            elif isinstance(st,(ast.FunctionDef,ast.AsyncFunctionDef)):
                vals[st.name]=UNKNOWN;binds.pop(st.name,None)
            elif isinstance(st,ast.Delete):
                for target in st.targets:self.assign(target,UNKNOWN,pos,vals,origins,binds)
            elif isinstance(st,ast.Expr) and isinstance(st.value,ast.Call):
                # Potential mutation of named setting containers: invalidate, no target execution.
                self.opaque_effects(st.value,pos,vals,origins,binds)
            elif isinstance(st,(ast.For,ast.AsyncFor,ast.While,ast.Try,ast.With,ast.AsyncWith,ast.Match)):
                for n in self.walk_nodes(st):
                    if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)):
                        vals[n.id]=UNKNOWN;origins[n.id]=pos;binds.pop(n.id,None)
                    elif isinstance(n,ast.Call):
                        if self.bindname(n.func,binds) in {'os.environ.update','os.environ.setdefault','os.environ.pop','os.environ.clear','os.putenv','os.unsetenv','os.environ.__setitem__','os.environ.__delitem__'}:
                            binds['@env-invalidated']=True;self.reasons.add('source-environment-mutation-unknown')
                        if isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id in vals:
                            self.invalidate_aliases(n.func.value.id,pos,vals,origins,binds)
                    elif isinstance(n,ast.Subscript) and isinstance(n.ctx,(ast.Store,ast.Del)) and self.bindname(n.value,binds)=='os.environ':
                        binds['@env-invalidated']=True;self.reasons.add('source-environment-mutation-unknown')
                self.reasons.add('unsupported-settings-control')
    def load_config(self,path):
        source=self.files.get(path)
        if source is None:reject('selected-config-unavailable')
        try:
            if path.endswith('.json'):v=json_parse(source)
            elif path.endswith('.toml'):v=tomllib.loads(source)
            elif path.endswith(('.yaml','.yml')):v=safe_yaml(source)
            else:reject('unsupported-config-format')
            if isinstance(v,dict) and set(v)=={'settings'}:v=v['settings']
            return fixed_settings(v)
        except Reject:raise
        except (ValueError,TypeError,RecursionError):reject('invalid-config')
    def select(self,selection):
        selected=selection.get('settingsModule',self.profile.get('settingsModule'))
        synthetic_env=self.profile['env'].get('DJANGO_SETTINGS_MODULE')
        if selected is None and module_ok(synthetic_env):selected=synthetic_env
        elif selected is None and synthetic_env is not None:self.reasons.add('synthetic-settings-module-invalid')
        if selected is not None and not module_ok(selected):reject('invalid-settings-module')
        paths=selection.get('configFiles',self.profile['configFiles'])
        if not isinstance(paths,list) or len(paths)>MAX_FILES or not all(path_ok(x) for x in paths):reject('unsafe-config-path')
        if len(set(paths))!=len(paths):reject('duplicate-config-selection')
        vals={};orig={};layers={};source_path=None;state='unselected'
        if selected is not None:
            source_path=self.module_path(selected)
            if source_path and source_path in self.trees:
                vals0,orig0=self.module(source_path)
                for k,v in vals0.items():
                    if k in SAFE_KEYS:vals[k]=UNKNOWN if 'settings-module-cycle' in self.reasons or source_path in self.analysis_status else v;orig[k]=orig0.get(k);layers[k]='selected-module'
                state='selected-synthetic'
            else:
                self.reasons.add('selected-settings-module-unavailable');state='selection-unavailable';source_path=None
        if paths or self.profile['selected']:
            if state=='unselected':state='selected-synthetic-profile'
        for path in paths:
            try:
                v=self.load_config(path)
                for k,x in v.items():
                    if k in SAFE_KEYS:vals[k]=x;orig[k]={'fileId':self.ids[path],'line':None,'column':None};layers[k]='selected-config'
                self.config_count+=1;self.config_status[path]='parsed-selected-config'
            except Reject as ex:
                self.reasons.add(str(ex));self.config_status[path]='selected-config-rejected'
                # A failed higher-precedence source may override ANY previously known setting.
                for k in SAFE_KEYS:vals[k]=UNKNOWN;orig[k]=None;layers[k]='unavailable-config'
                state='selection-partial'
        for k,x in self.profile['settings'].items():
            if k in SAFE_KEYS:vals[k]=x;orig[k]=None;layers[k]='synthetic-profile'
        for k in sorted(vals):
            self.add_setting(k,vals[k],layers[k],orig.get(k))
        return state,source_path
    def add_setting(self,key,value,layer,pos,container='selected-settings',context='selection'):
        if key not in SAFE_KEYS:return
        # Identity is explicit bounded context, never raw app names.
        state,safe=sanitize_value(key,value)
        identity=(key,container,context)
        if identity not in self.records and len(self.records)>=MAX_SETTINGS_ROWS:
            self.reasons.add('settings-row-limit');return
        why='source-value-unresolved' if value is UNKNOWN else 'not-configured' if value is UNSET else 'unsupported-value-shape' if state=='unknown' else 'static-or-synthetic-value'
        self.records[identity]=dict(key=key,state=state,value=safe,layer=layer,source=pos,container=container,context=context,reason=why)
    def fact(self,framework,role,path,node,context,certainty='declared',detail=None):
        self.framework_rows+=1
        if self.framework_rows>MAX_ROWS:
            self.reasons.add('framework-row-limit');return
        why={'declared':'static-source-declaration','conditional-declaration':'conditional-source-control','ambiguous-declaration':'unresolved-binding-or-configuration','synthetic-selection':'explicit-synthetic-selection'}[certainty]
        self.framework.append(dict(framework=framework,role=role,source=self.pos(path,node),context=context,certainty=certainty,detail=detail,reason=why))
    def marker(self,prefix,path,node):
        p=self.pos(path,node)
        return '@'+prefix+':'+p['fileId']+':'+str(p['line'])+':'+str(p['column'])
    def mark_kind(self,v):
        return v[1:].split(':',1)[0] if isinstance(v,str) and v.startswith('@') else None
    def app_settings(self,container,ctx,values,path,node,certainty,unknown_all=False):
        # branch/factory state is never an assertion that a request used this app.
        if unknown_all:
            self.reasons.add('unknown-framework-config-update')
            keys={r['key'] for r in self.records.values() if r['container']==container}
            keys|={k for k in values if k in SAFE_KEYS}
            for k in keys:self.add_setting(k,UNKNOWN,'framework-config-unknown',self.pos(path,node),container,ctx)
            return
        for k,v in values.items():
            if k in SAFE_KEYS:
                self.add_setting(k,v if certainty=='declared' else UNKNOWN,'framework-declaration',self.pos(path,node),container,ctx)
    def dictargs(self,call,vals,binds,allow_pos=True):
        out={}
        if call.args:
            if not allow_pos or len(call.args)!=1:return {},False
            v=self.eval(call.args[0],vals,binds)
            if not isinstance(v,dict):return {},False
            out.update(v)
        kw_seen=set()
        for kw in call.keywords:
            if kw.arg is None:
                v=self.eval(kw.value,vals,binds)
                if not isinstance(v,dict):return out,False
                if kw_seen&v.keys():
                    self.reasons.add('duplicate-framework-config-keyword');return out,False
                kw_seen.update(v)
                out.update(v)
            else:
                if kw.arg in kw_seen:
                    self.reasons.add('duplicate-framework-config-keyword');return out,False
                kw_seen.add(kw.arg)
                out[kw.arg]=self.eval(kw.value,vals,binds)
            if len(out)>MAX_ITEMS:return out,False
        return out,True
    @staticmethod
    def explicit_keyword(call,name):
        # Unknown expansions or duplicate spellings may make the call
        # invalid or select a different argument. Do not silently choose one.
        matches=[kw.value for kw in call.keywords if kw.arg==name]
        if len(matches)>1 or any(kw.arg is None for kw in call.keywords):
            return False,None
        return True,matches[0] if matches else None

    def fw_expr(self,node,path,vals,binds,ctx,conditional=False,depth=0):
        self.charge()
        if node is None:return
        if depth>MAX_DEPTH:
            self.reasons.add('framework-expression-depth-limit');return
        cert='conditional-declaration' if conditional else 'declared'
        if isinstance(node,ast.Lambda):
            return # target lambda body not a verified dependency or invocation
        if isinstance(node,ast.Call):
            facts_before=self.framework_rows
            f=node.func; bound=self.bindname(f,binds)
            obj=self.bindname(f.value,binds) if isinstance(f,ast.Attribute) else None
            k=self.mark_kind(obj); attr=f.attr if isinstance(f,ast.Attribute) else None
            if bound in {'flask.Flask','flask.app.Flask'}:
                self.fact('flask','app-declaration',path,node,ctx,cert,{'factoryContext':ctx!='module'})
            elif bound=='flask.Blueprint':
                self.fact('flask','blueprint-declaration',path,node,ctx,cert)
            elif bound in EXTENSIONS:
                self.fact('flask','extension-declaration',path,node,ctx,cert,{'extension':EXTENSIONS[bound]})
                if node.args and self.mark_kind(self.bindname(node.args[0],binds))=='flask-app':
                    self.fact('flask','extension-registration',path,node,ctx,cert,{'extension':EXTENSIONS[bound]})
            elif k and k.startswith('ext-') and attr=='init_app':
                known=bool(node.args and self.mark_kind(self.bindname(node.args[0],binds))=='flask-app')
                self.fact('flask','extension-registration',path,node,ctx,cert if known else 'ambiguous-declaration',{'extension': k[4:], 'appBindingKnown':known})
            elif k in {'flask-app','flask-blueprint'} and attr in {'route','get','post','put','delete','patch','options','head'}:
                self.fact('flask','route-registration-declaration',path,node,ctx,cert,{'container':'blueprint' if k=='flask-blueprint' else 'app'})
            elif k in {'flask-app','flask-blueprint'} and attr in {'before_request','after_request','teardown_request','before_app_request','after_app_request','teardown_app_request'} and len(node.args)==1 and not node.keywords:
                known=self.mark_kind(self.bindname(node.args[0],binds)) in {'function','async-function'}
                self.fact('flask','request-hook-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'hook':attr,'localCallableKnown':known})
            elif k=='flask-app' and attr=='app_context' and not node.args and not node.keywords:
                self.fact('flask','application-context-declaration',path,node,ctx,cert)
            elif bound=='flask.sessions.SecureCookieSessionInterface':
                self.fact('flask','session-signer-declaration',path,node,ctx,cert,{'provider':'flask-secure-cookie-session-interface','runtimeSigner':'unverified'})
            elif k=='flask-app' and attr=='register_blueprint':
                known=bool(node.args and self.mark_kind(self.bindname(node.args[0],binds))=='flask-blueprint')
                self.fact('flask','blueprint-registration-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'blueprintBindingKnown':known})
            elif isinstance(f,ast.Attribute) and isinstance(f.value,ast.Attribute) and f.value.attr=='config':
                app=self.bindname(f.value.value,binds)
                if self.mark_kind(app)=='flask-app' and attr in {'update','from_mapping','from_object','from_pyfile','from_envvar','from_prefixed_env'}:
                    values={};known=False
                    if attr in {'update','from_mapping'}:
                        values,known=self.dictargs(node,vals,binds)
                    elif attr=='from_object' and len(node.args)==1 and not node.keywords:
                        v=self.eval(node.args[0],vals,binds)
                        if isinstance(v,dict):values=v;known=True
                        elif isinstance(v,str) and module_ok(v):
                            mod,sep,classname=v.rpartition('.')
                            pp=self.module_path(mod)
                            if pp:
                                mv,_=self.module(pp);cv=mv.get(classname)
                                if isinstance(cv,dict):values=cv;known=True
                    self.fact('flask','config-update-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'method':attr,'literalMappingKnown':known})
                    self.app_settings(app,ctx,values,path,node,cert,not known)
            elif bound in {'fastapi.FastAPI','fastapi.applications.FastAPI'}:
                self.fact('fastapi','app-declaration',path,node,ctx,cert)
                valid,life=self.explicit_keyword(node,'lifespan')
                if life is not None or any(kw.arg=='lifespan' for kw in node.keywords):
                    known=valid and isinstance(life,ast.Name) and self.mark_kind(self.bindname(life,binds)) in {'function','async-function'}
                    self.fact('fastapi','lifespan-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'localCallableKnown':known})
            elif bound in {'fastapi.APIRouter','fastapi.routing.APIRouter'}:
                self.fact('fastapi','router-declaration',path,node,ctx,cert)
            elif k in {'fastapi-app','fastapi-router'} and attr in {'get','post','put','delete','patch','options','head','api_route','websocket'}:
                self.fact('fastapi','route-registration-declaration',path,node,ctx,cert,{'container':'router' if k=='fastapi-router' else 'app'})
            elif k in {'fastapi-app','fastapi-router'} and attr=='include_router':
                known=bool(node.args and self.mark_kind(self.bindname(node.args[0],binds))=='fastapi-router')
                self.fact('fastapi','router-registration-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'routerBindingKnown':known})
            elif k=='fastapi-app' and attr=='mount':
                valid,application=self.explicit_keyword(node,'app')
                app_arg=node.args[1] if 2<=len(node.args)<=3 else application if len(node.args)<=1 else None
                keys=[kw.arg for kw in node.keywords];positional=set(('path','app','name')[:len(node.args)])
                shape=(len(node.args)<=3 and not any(isinstance(a,ast.Starred) for a in node.args)
                       and len(set(keys))==len(keys) and set(keys)<={'path','app','name'}
                       and not positional.intersection(keys) and {'path','app'}<=positional.union(keys))
                known=shape and valid and self.mark_kind(self.bindname(app_arg,binds))=='fastapi-app'
                self.fact('fastapi','app-mount-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'appBindingKnown':known,'runtimeSelection':'unverified'})
            elif bound in {'fastapi.BackgroundTasks','fastapi.background.BackgroundTasks'}:
                self.fact('fastapi','background-tasks-declaration',path,node,ctx,cert,{'runtimeInvocation':'unverified'})
            elif k=='fastapi-background' and attr=='add_task':
                keys=[kw.arg for kw in node.keywords]
                known=bool(node.args and not any(isinstance(arg,ast.Starred) for arg in node.args)
                           and len(set(keys))==len(keys) and None not in keys and 'func' not in keys
                           and self.mark_kind(self.bindname(node.args[0],binds)) in {'function','async-function'})
                self.fact('fastapi','background-task-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'localCallableKnown':known,'runtimeInvocation':'unverified'})
            elif k in {'fastapi-app','fastapi-router'} and attr=='on_event':
                self.fact('fastapi','event-hook-declaration',path,node,ctx,cert)
            elif bound in {'fastapi.Depends','fastapi.Security','fastapi.params.Depends','fastapi.params.Security'}:
                valid,kw_dep=self.explicit_keyword(node,'dependency')
                dep=node.args[0] if node.args else kw_dep
                valid=valid and len(node.args)<=1 and not (node.args and kw_dep is not None) and not any(isinstance(arg,ast.Starred) for arg in node.args)
                known=valid and isinstance(dep,ast.Name) and self.mark_kind(self.bindname(dep,binds)) in {'function','async-function'}
                cache_valid,cache=self.explicit_keyword(node,'use_cache')
                cache_value=self.eval(cache,vals,binds) if cache_valid and valid else UNKNOWN
                cache_state='explicit-enabled' if cache_value is True else 'explicit-disabled' if cache_value is False else 'unknown'
                self.fact('fastapi','dependency-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'localCallableKnown':known,'cachePolicy':cache_state,'providerLifetime':self.function_lifetimes.get(self.bindname(dep,binds),'unknown') if known else 'unknown'})
            elif bound in {'fastapi.Header','fastapi.params.Header'}:
                self.fact('fastapi','header-declaration',path,node,ctx,cert)
            elif bound in {'fastapi.security.HTTPBearer','fastapi.security.HTTPBasic','fastapi.security.APIKeyHeader','fastapi.security.APIKeyCookie','fastapi.security.APIKeyQuery','fastapi.security.OAuth2PasswordBearer','fastapi.security.OAuth2AuthorizationCodeBearer','fastapi.security.OpenIdConnect'}:
                self.fact('fastapi','security-scheme-declaration',path,node,ctx,cert,{'provider':bound.rsplit('.',1)[1],'runtimeAuthentication':'unverified'})
            elif bound in {'httpx.Client','httpx.AsyncClient'}:
                valid,verify=self.explicit_keyword(node,'verify')
                v=self.eval(verify,vals,binds) if valid else UNKNOWN
                self.fact('http-client','client-constructor-declaration',path,node,ctx,cert,{'async':bound.endswith('AsyncClient'),'verifyState':'literal-enabled' if v is True else 'literal-disabled' if v is False else 'unknown'})
            elif bound=='django.conf.settings.configure':
                values,known=self.dictargs(node,vals,binds,False)
                self.fact('django','settings-configure-declaration',path,node,ctx,cert if known else 'ambiguous-declaration')
                self.app_settings('@django-configure:'+self.ids[path],ctx,values,path,node,cert,not known)
            elif bound in {'django.test.override_settings','django.test.utils.override_settings'}:
                values,known=self.dictargs(node,vals,binds,False)
                self.fact('django','settings-override-declaration',path,node,ctx,cert if known else 'ambiguous-declaration',{'scope':'test-or-context-override'})
                self.app_settings(self.marker('django-override',path,node),ctx,values,path,node,cert,not known)
            elif bound in {'django.core.signing.Signer','django.core.signing.TimestampSigner'}:
                valid,salt=self.explicit_keyword(node,'salt')
                sval=self.eval(salt,vals,binds) if valid and salt is not None else UNKNOWN
                self.fact('django','signing-provider-declaration',path,node,ctx,cert,{'provider':SIGNING.get(bound,'other-configured'),'saltState':'literal-configured' if isinstance(sval,str) else 'not-explicit' if valid and salt is None and not node.args else 'unknown'})
            elif bound in {'django.test.Client','django.test.client.Client','django.test.AsyncClient','django.test.client.AsyncClient'}:
                self.fact('django','test-client-declaration',path,node,ctx,cert,{'runtimeRequest':'unverified'})
            elif bound=='django.core.management.call_command':
                self.fact('django','management-command-declaration',path,node,ctx,cert,{'runtimeInvocation':'unverified'})
            elif bound=='django.setup':
                self.fact('django','setup-call-declaration',path,node,ctx,cert)
            elif bound in {'os.environ.setdefault','os.environ.__setitem__'} and node.args and self.eval(node.args[0],vals,binds)=='DJANGO_SETTINGS_MODULE':
                self.fact('django','settings-module-declaration',path,node,ctx,'ambiguous-declaration',{'reason':'environment-selection-unverified'})
            opaque_call = self.framework_rows==facts_before
            # Recurse into arguments/types for Depends, constructors and nested calls.
        for q in ast.iter_child_nodes(node):
            if isinstance(q,ast.expr) or isinstance(q,ast.keyword):
                self.fw_expr(q,path,vals,binds,ctx,conditional,depth+1)
        if isinstance(node,ast.Call) and opaque_call:
            # Opaque calls receiving a concrete app/router/extension can
            # mutate it. Invalidate only affected identity aliases, not
            # unrelated service instances. Literal containers can expose
            # those same identities without executing or reading them.
            pending=[a.value if isinstance(a,ast.Starred) else a for a in node.args]
            pending.extend(kw.value for kw in node.keywords)
            if isinstance(f,ast.Attribute):
                pending.append(f.value)
            count=0
            while pending and count<128:
                expr=pending.pop();count+=1;self.charge()
                if isinstance(expr,(ast.List,ast.Tuple,ast.Set)):
                    pending.extend(x.value if isinstance(x,ast.Starred) else x for x in expr.elts)
                elif isinstance(expr,ast.Dict):
                    pending.extend(x for x in expr.keys if x is not None)
                    pending.extend(expr.values)
                elif isinstance(expr,(ast.Name,ast.Attribute,ast.Subscript)):
                    base=expr
                    while isinstance(base,(ast.Attribute,ast.Subscript)):base=base.value
                    mark=self.mark_kind(self.bindname(base,binds))
                    if mark in {'flask-app','flask-blueprint','fastapi-app','fastapi-router','fastapi-background'} or mark and mark.startswith('ext-'):
                        self.fw_invalidate(base,vals,binds)
            if pending:
                self.reasons.add('framework-control-conditional')
                for name,binding in list(binds.items()):
                    mark=self.mark_kind(binding)
                    if mark in {'flask-app','flask-blueprint','fastapi-app','fastapi-router','fastapi-background'} or mark and mark.startswith('ext-'):
                        self.fw_invalidate(ast.Name(id=name),vals,binds)
    def rhs_marker(self,node,path,binds):
        if isinstance(node,ast.Name):return self.bindname(node,binds)
        if not isinstance(node,ast.Call):return None
        f=self.bindname(node.func,binds)
        kind={'flask.Flask':'flask-app','flask.app.Flask':'flask-app',
              'flask.Blueprint':'flask-blueprint',
              'fastapi.FastAPI':'fastapi-app','fastapi.applications.FastAPI':'fastapi-app',
              'fastapi.APIRouter':'fastapi-router','fastapi.routing.APIRouter':'fastapi-router',
              'fastapi.BackgroundTasks':'fastapi-background','fastapi.background.BackgroundTasks':'fastapi-background'}.get(f)
        if f in EXTENSIONS:kind='ext-'+EXTENSIONS[f]
        return self.marker(kind,path,node) if kind else None
    def fw_invalidate(self,target,vals,binds):
        while isinstance(target,(ast.Attribute,ast.Subscript)):target=target.value
        if not isinstance(target,ast.Name):return
        b=binds.get(target.id)
        if b is None:return
        aliases=[name for name,value in binds.items() if value==b]
        for name in aliases:binds.pop(name,None);vals[name]=UNKNOWN
        if self.mark_kind(b)=='flask-app':
            for r in list(self.records.values()):
                if r['container']==b:self.add_setting(r['key'],UNKNOWN,'framework-binding-mutation-unknown',None,b,r['context'])
        self.reasons.add('framework-binding-mutation-unknown')
    def dynamic_namespace(self,n):
        self.charge()
        # Scope-local namespace manipulation cannot safely preserve bindings.
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):return False
        if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in {'exec','eval','globals','locals'}:return True
        return any(self.dynamic_namespace(x) for x in ast.iter_child_nodes(n))
    def future_assignment_names(self,body):
        names=set()
        def visit(n):
            self.charge()
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                names.add(n.name);return
            if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)):names.add(n.id)
            if isinstance(n,(ast.Import,ast.ImportFrom)):
                names.update(a.asname or a.name.split('.')[0] for a in n.names)
            for c in ast.iter_child_nodes(n):visit(c)
        for n in body:visit(n)
        return names
    def fw_block(self,body,path,vals,binds,ctx='module',conditional=False,depth=0):
        if depth>MAX_DEPTH:self.reasons.add('framework-control-depth-limit');return
        cert='conditional-declaration' if conditional else 'declared'
        for st_index,st in enumerate(body):
            self.charge()
            if self.dynamic_namespace(st):
                self.reasons.add('framework-dynamic-namespace-unknown');binds.clear();vals.clear()
                for r in list(self.records.values()):
                    if r['container'].startswith('@flask-app:'):self.add_setting(r['key'],UNKNOWN,'framework-binding-mutation-unknown',None,r['container'],r['context'])
            if isinstance(st,ast.Expr) and isinstance(st.value,ast.Call) and isinstance(st.value.func,ast.Name) and st.value.func.id in {'setattr','delattr'} and st.value.args:
                self.fw_invalidate(st.value.args[0],vals,binds)
            if isinstance(st,ast.Import):
                for m in st.names:
                    local=m.asname or m.name.split('.')[0]
                    binds[local]=m.name if m.asname else m.name.split('.')[0];vals.pop(local,None)
                    pp=self.module_path(m.name)
                    if pp:
                        exports, vv=self.fw_module(pp)
                        if m.asname or '.' not in m.name:
                            mk='@local-module:'+self.ids[pp];self.namespace_exports[mk]=exports
                            binds[local]=mk;vals[local]=vv.copy()
                        else:
                            binds.pop(local,None);self.reasons.add('framework-dotted-import-unknown')
                    elif self.source_root_present(m.name):
                        binds.pop(local,None);vals[local]=UNKNOWN;self.reasons.add('framework-local-import-unknown')
            elif isinstance(st,ast.ImportFrom):
                mod=self.relative(path,st)
                pp=self.module_path(mod)
                for item in st.names:
                    name=item.asname or item.name
                    if item.name=='*':
                        # Cannot trust names after unknown or local star import without modelling exports.
                        binds.clear();vals.clear();self.reasons.add('framework-star-import-unknown')
                    elif pp and item.name!='*':
                        exports,vv=self.fw_module(pp)
                        vals[name]=vv.get(item.name,UNKNOWN)
                        if item.name in exports:binds[name]=exports[item.name]
                        else:
                            sub=self.module_path(mod+'.'+item.name)
                            if sub:
                                sx,sv=self.fw_module(sub)
                                mk='@local-module:'+self.ids[sub];self.namespace_exports[mk]=sx
                                binds[name]=mk;vals[name]=sv.copy()
                            else:binds.pop(name,None)
                    elif mod and st.level==0:
                        # An ambiguous/local unavailable module must never be mistaken
                        # for a known external framework provider.
                        if self.source_root_present(mod):
                            binds.pop(name,None);vals[name]=UNKNOWN;self.reasons.add('framework-local-import-unknown')
                        else:binds[name]=mod+'.'+item.name;vals.pop(name,None)
                    else:binds.pop(name,None);vals[name]=UNKNOWN;self.reasons.add('framework-local-import-unknown')
            elif isinstance(st,(ast.Assign,ast.AnnAssign)):
                targets=st.targets if isinstance(st,ast.Assign) else [st.target]
                if st.value is None:continue
                self.fw_expr(st.value,path,vals,binds,ctx,conditional)
                v=self.eval(st.value,vals,binds)
                marker=self.rhs_marker(st.value,path,binds)
                for t in targets:
                    if isinstance(t,ast.Name):
                        vals[t.id]=v
                        if marker:binds[t.id]=marker
                        else:binds.pop(t.id,None)
                    elif isinstance(t,ast.Subscript) and isinstance(t.value,ast.Attribute):
                        app=self.bindname(t.value.value,binds);kind=self.mark_kind(app);attr=t.value.attr
                        if kind=='flask-app' and attr=='config':
                            key=self.eval(t.slice,vals,binds)
                            self.fact('flask','config-assignment-declaration',path,t,ctx,cert if isinstance(key,str) else 'ambiguous-declaration')
                            self.app_settings(app,ctx,{key:v} if isinstance(key,str) else {},path,t,cert,not isinstance(key,str))
                        if kind=='fastapi-app' and attr=='dependency_overrides':
                            known=self.mark_kind(self.bindname(t.slice,binds)) in {'function','async-function'} and self.mark_kind(self.bindname(st.value,binds)) in {'function','async-function'}
                            self.fact('fastapi','dependency-override-declaration',path,t,ctx,cert if known else 'ambiguous-declaration',{'localCallablesKnown':known})
                        elif not (kind=='flask-app' and attr=='config'):self.fw_invalidate(t,vals,binds)
                    elif isinstance(t,ast.Attribute):
                        obj=self.bindname(t.value,binds)
                        if obj=='django.conf.settings':
                            self.fact('django','settings-assignment-declaration',path,t,ctx,cert)
                            self.app_settings('@django-settings:'+self.ids[path],ctx,{t.attr:v},path,t,cert)
                        elif self.mark_kind(obj)=='flask-app' and t.attr=='config':
                            self.fact('flask','config-replacement-declaration',path,t,ctx,'ambiguous-declaration')
                            self.app_settings(obj,ctx,{},path,t,cert,True)
                        elif self.mark_kind(obj)=='fastapi-app' and t.attr=='dependency_overrides':
                            self.fact('fastapi','dependency-overrides-replacement-declaration',path,t,ctx,'ambiguous-declaration')
                        else:self.fw_invalidate(t,vals,binds)
                    elif isinstance(t,ast.Subscript):self.fw_invalidate(t,vals,binds)
            elif isinstance(st,(ast.FunctionDef,ast.AsyncFunctionDef)):
                # Decorators are evaluations on this declaration, not proof route called.
                is_async=isinstance(st,ast.AsyncFunctionDef)
                fnctx='async-function-definition' if is_async else 'function-definition'
                for d in st.decorator_list:
                    # Bare Flask registration decorators are distinguishable
                    # from merely referencing an attribute in generic code.
                    if isinstance(d,ast.Attribute) and d.attr in {'before_request','after_request','teardown_request','before_app_request','after_app_request','teardown_app_request'} and self.mark_kind(self.bindname(d.value,binds)) in {'flask-app','flask-blueprint'}:
                        self.fact('flask','request-hook-declaration',path,d,fnctx,cert,{'hook':d.attr,'localCallableKnown':True})
                    self.fw_expr(d,path,vals,binds,fnctx,conditional)
                for arg in [*st.args.posonlyargs,*st.args.args,*st.args.kwonlyargs]:
                    if arg.annotation:self.fw_expr(arg.annotation,path,vals,binds,fnctx,conditional)
                for default in [*st.args.defaults,*st.args.kw_defaults]:
                    self.fw_expr(default,path,vals,binds,fnctx,conditional)
                innerb=binds.copy();innerv=vals.copy()
                future=self.future_assignment_names(body[st_index+1:])
                for name in future:
                    if name in innerb:self.reasons.add('framework-late-rebind-unknown')
                    innerb.pop(name,None);innerv[name]=UNKNOWN
                boundargs=[a.arg for a in [*st.args.posonlyargs,*st.args.args,*st.args.kwonlyargs]]
                if st.args.vararg:boundargs.append(st.args.vararg.arg)
                if st.args.kwarg:boundargs.append(st.args.kwarg.arg)
                # Python locals bind lexically through an entire function. Pre-invalidate
                # assignment names that shadow a provider before its local definition.
                localnames=set(boundargs)
                def collect_local(n):
                    self.charge()
                    if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                        localnames.add(n.name);return
                    if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)):localnames.add(n.id)
                    if isinstance(n,(ast.Import,ast.ImportFrom)):
                        for a in n.names:localnames.add(a.asname or a.name.split('.')[0])
                    for child in ast.iter_child_nodes(n):collect_local(child)
                for child in st.body:collect_local(child)
                if any(isinstance(n,(ast.Global,ast.Nonlocal)) for n in self.walk_nodes(st)):
                    self.reasons.add('framework-global-nonlocal-unknown')
                    innerb.clear();innerv.clear()
                for n in localnames:innerb.pop(n,None);innerv[n]=UNKNOWN
                self.fw_block(st.body,path,innerv,innerb,fnctx,conditional,depth+1)
                # Arbitrary decorators can replace the callable. Recognized
                # declaration hooks stay bounded; otherwise no known dependency.
                safe_dec=True
                for dec in st.decorator_list:
                    target=dec.func if isinstance(dec,ast.Call) else dec
                    bnd=self.bindname(target,binds)
                    obj=self.bindname(target.value,binds) if isinstance(target,ast.Attribute) else None
                    kind=self.mark_kind(obj)
                    recognized_route=kind in {'flask-app','flask-blueprint','fastapi-app','fastapi-router'} and isinstance(target,ast.Attribute) and target.attr in {'route','get','post','put','delete','patch','options','head','api_route','websocket','on_event'}
                    if bnd not in {'contextlib.asynccontextmanager','contextlib.contextmanager','django.test.override_settings','django.test.utils.override_settings'} and not recognized_route:safe_dec=False
                if safe_dec:
                    marker=self.marker('async-function' if is_async else 'function',path,st)
                    binds[st.name]=marker
                    # Only lexical yield ownership, not dependency cleanup,
                    # request lifetime or observed execution. Exclude nested scopes.
                    stack=list(st.body);has_yield=False
                    while stack:
                        q=stack.pop();self.charge()
                        if isinstance(q,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):continue
                        if isinstance(q,(ast.Yield,ast.YieldFrom)):has_yield=True
                        stack.extend(ast.iter_child_nodes(q))
                    self.function_lifetimes[marker]='yield-declaration' if has_yield else 'callable-declaration'
                else:
                    binds.pop(st.name,None);self.reasons.add('framework-unknown-decorator')
                vals[st.name]=UNKNOWN
            elif isinstance(st,ast.ClassDef):
                bases=[self.bindname(b,binds) for b in st.bases]
                if 'django.apps.AppConfig' in bases:
                    self.fact('django','app-config-declaration',path,st,ctx,cert)
                    for sub in st.body:
                        if isinstance(sub,(ast.FunctionDef,ast.AsyncFunctionDef)) and sub.name=='ready':
                            self.fact('django','app-ready-hook-declaration',path,sub,'function-definition',cert)
                cv={}; cb=binds.copy()
                self.fw_block(st.body,path,cv,cb,'class-definition',conditional,depth+1)
                vals[st.name]=UNKNOWN if st.bases or st.keywords else cv
                if (st.bases or st.keywords) and 'django.apps.AppConfig' not in bases:self.reasons.add('framework-class-inheritance-unknown')
                binds.pop(st.name,None)
            elif isinstance(st,ast.If):
                self.fw_expr(st.test,path,vals,binds,ctx,conditional)
                test=self.eval(st.test,vals,binds)
                if type(test) is bool:
                    self.fw_block(st.body if test else st.orelse,path,vals,binds,ctx,conditional,depth+1)
                else:
                    lv,lb=vals.copy(),binds.copy();rv,rb=vals.copy(),binds.copy()
                    self.fw_block(st.body,path,lv,lb,ctx,True,depth+1)
                    self.fw_block(st.orelse,path,rv,rb,ctx,True,depth+1)
                    for k in lv.keys()|rv.keys():
                        a,b=lv.get(k,UNSET),rv.get(k,UNSET);vals[k]=a if self.equal(a,b) and a is not UNSET else UNKNOWN
                    binds.clear();binds.update({k:v for k,v in lb.items() if v==rb.get(k)})
            elif isinstance(st,(ast.For,ast.AsyncFor,ast.While,ast.Try,ast.With,ast.AsyncWith,ast.Match)):
                # Conservative declaration pass in unsupported controls: no bound app escapes.
                self.reasons.add('framework-control-conditional')
                for n in ast.iter_child_nodes(st):
                    if isinstance(n,ast.expr):self.fw_expr(n,path,vals,binds,ctx,True)
                    elif isinstance(n,ast.withitem):self.fw_expr(n.context_expr,path,vals,binds,ctx,True)
                blocks=[]
                for attr in ('body','orelse','finalbody'):
                    b=getattr(st,attr,None)
                    if isinstance(b,list):blocks.append(b)
                for h in getattr(st,'handlers',[]):
                    blocks.append(h.body)
                for case in getattr(st,'cases',[]):
                    blocks.append(case.body)
                for b in blocks:self.fw_block(b,path,vals.copy(),binds.copy(),ctx,True,depth+1)
                # Unknown control could rebind a provider/instance.
                for n in self.walk_nodes(st):
                    if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)):
                        binds.pop(n.id,None);vals[n.id]=UNKNOWN
            elif isinstance(st,(ast.Return,ast.Raise)):
                for q in ast.iter_child_nodes(st):
                    if isinstance(q,ast.expr):self.fw_expr(q,path,vals,binds,ctx,conditional)
                return
            elif isinstance(st,ast.Delete):
                for t in st.targets:
                    if isinstance(t,ast.Name):binds.pop(t.id,None);vals[t.id]=UNKNOWN
                    if isinstance(t,ast.Subscript) and isinstance(t.value,ast.Attribute) and self.mark_kind(self.bindname(t.value.value,binds))=='flask-app':
                        self.app_settings(self.bindname(t.value.value,binds),ctx,{},path,t,cert,True)
                    elif isinstance(t,(ast.Attribute,ast.Subscript)):self.fw_invalidate(t,vals,binds)
            elif isinstance(st,ast.AugAssign):
                if isinstance(st.target,ast.Name):vals[st.target.id]=UNKNOWN;binds.pop(st.target.id,None)
                elif isinstance(st.target,(ast.Attribute,ast.Subscript)):self.fw_invalidate(st.target,vals,binds)
            else:
                for q in ast.iter_child_nodes(st):
                    if isinstance(q,ast.expr):self.fw_expr(q,path,vals,binds,ctx,conditional)
    def fw_module(self,path):
        if path in self.fw_exports:return self.fw_exports[path]
        if path in self.fw_visiting:
            self.reasons.add('framework-module-cycle');return {},{}
        if len(self.fw_visiting)>=MAX_PROFILE_DEPTH:
            self.reasons.add('framework-module-depth-limit');return {},{}
        if path not in self.trees:
            self.reasons.add('framework-module-unavailable');return {},{}
        self.fw_visiting.add(path);vals={};binds={};saved=self.active_path;self.active_path=path
        try:
            self.fw_block(self.trees[path].body,path,vals,binds)
        except (TraversalLimit,RecursionError) as ex:
            why=str(ex) if isinstance(ex,TraversalLimit) else 'ast-traversal-depth-limit'
            self.mark_analysis_partial(path,why);binds={};vals={}
        finally:
            self.active_path=saved;self.fw_visiting.remove(path)
        self.fw_exports[path]=(binds,vals)
        return binds,vals
    def scan_frameworks(self,selected_path):
        for path in sorted(self.trees):
            self.fw_module(path)
        if selected_path:
            self.fact('django','settings-module-selected-synthetic',selected_path,self.trees.get(selected_path,ast.Pass()),'selection','synthetic-selection')
            # DATABASES is not exported as a settings value: that would
            # expose connection names, credentials and endpoints. Project
            # only a selected source module's closed PostgreSQL sslmode
            # spelling and an explicit uncertainty outcome for other owners.
            vals,origins=self.module(selected_path)
            database=vals.get('DATABASES',UNKNOWN)
            if isinstance(database,dict) and selected_path not in self.analysis_status and 'settings-module-cycle' not in self.reasons:
                for entry in list(database.values())[:16]:
                    if not isinstance(entry,dict):continue
                    options=entry.get('OPTIONS')
                    if not isinstance(options,dict) or 'sslmode' not in options:continue
                    if self.framework_rows>=MAX_ROWS:
                        self.reasons.add('framework-row-limit');break
                    self.framework_rows+=1
                    provider=entry.get('ENGINE')=='django.db.backends.postgresql'
                    mode=options['sslmode']
                    known=provider and isinstance(mode,str) and mode in {'disable','allow','prefer','require','verify-ca','verify-full'}
                    self.framework.append(dict(framework='django',role='database-tls-configuration',
                        source=origins.get('DATABASES'),context='selection',
                        certainty='declared' if known else 'ambiguous-declaration',
                        detail={'provider':'django-postgresql' if provider else 'unknown',
                                'sslMode':mode if known else 'unknown','runtimeSelection':'unverified'},
                        reason='static-source-declaration' if known else 'unresolved-binding-or-configuration'))
                if len(database)>16:self.reasons.add('framework-row-limit')
            elif 'DATABASES' in origins and origins['DATABASES']:
                # Preserve the v1 row contract: no database TLS record when
                # the selected mapping could not be evaluated. Expose a bounded
                # coverage reason rather than silently treating it as complete.
                line=origins['DATABASES']['line']
                for stmt in self.trees[selected_path].body:
                    targets=stmt.targets if isinstance(stmt,ast.Assign) else [stmt.target] if isinstance(stmt,ast.AnnAssign) else []
                    if getattr(stmt,'lineno',None)!=line or not any(isinstance(t,ast.Name) and t.id=='DATABASES' for t in targets):continue
                    if isinstance(stmt.value,ast.Dict) and any(isinstance(n,ast.Constant) and n.value=='sslmode' for n in ast.walk(stmt.value)):
                        self.reasons.add('framework-database-tls-unresolved')
        for r in list(self.records.values()):
            if r['container']=='selected-settings' and r['key'] in {'PASSWORD_HASHERS','MIDDLEWARE','INSTALLED_APPS','SIGNING_BACKEND','CACHES'}:
                if self.framework_rows>=MAX_ROWS:self.reasons.add('framework-row-limit');break
                self.framework_rows+=1
                self.framework.append(dict(framework='django',role={'PASSWORD_HASHERS':'password-hashers-configured','MIDDLEWARE':'middleware-configured','INSTALLED_APPS':'applications-configured','SIGNING_BACKEND':'signing-backend-configured','CACHES':'cache-backends-configured'}[r['key']],source=r['source'],context='selection',certainty='synthetic-selection' if r['state']=='known' else 'ambiguous-declaration',detail=r['value'],reason='explicit-synthetic-selection' if r['state']=='known' else 'unresolved-binding-or-configuration'))
    def output(self,state):
        records=sorted(self.records.values(),key=lambda r:(r['container'],r['context'],r['key']))
        facts=sorted(self.framework,key=lambda r:((r['source'] or {}).get('fileId',''),(r['source'] or {}).get('line') or 0,(r['source'] or {}).get('column') or 0,r['framework'],r['role'],r['context']))
        rows=[]
        for path in sorted(self.files):
            suffix=PurePosixPath(path).suffix
            kind={'py':'python','json':'json','toml':'toml','yaml':'yaml','yml':'yaml'}.get(suffix.lstrip('.'),'unsupported')
            status='partial' if path in self.analysis_status else 'parsed' if path in self.trees else 'unavailable' if suffix=='.py' else self.config_status.get(path,'admitted-data-unselected')
            reason=self.analysis_status.get(path,self.parse_status.get(path))
            rows.append({'fileId':self.ids[path],'kind':kind,'status':status,'reasonCodes':[reason] if reason else [],'astNodes':self.ast_nodes.get(path,0),'analysisSteps':self.analysis_steps.get(path,0)})
        return {'version':VERSION,'status':'partial' if self.reasons else 'complete','reasons':sorted(self.reasons),
                'coverage':{'admittedFiles':len(self.files),'parsedPythonFiles':len(self.trees),'admittedAstNodes':self.total_ast_nodes,'visitedAstNodes':self.ast_visits,'analysisTraversalSteps':self.total_analysis_steps,'appliedConfigFiles':self.config_count,'frameworkRecords':len(facts),'settingRecords':len(records),'unknownSettings':sum(r['state']=='unknown' for r in records),'ambiguousFrameworkRecords':sum(r['certainty'] in {'conditional-declaration','ambiguous-declaration'} for r in facts)},
                'files':rows,'selection':{'state':state,'profileSelected':self.profile['selected'],'profileDepth':self.profile['depth'],'precedence':['selected-module','selected-config-in-order','synthetic-profile'],'runtimeSelection':'unverified'},
                'settings':records,'frameworks':facts,
                'limitations':['static-source-declarations-only','no-runtime-selection-or-execution-proof','synthetic-profile-not-deployment','unrecognized-settings-values-withheld','unsupported-controls-may-be-incomplete']}

def rejected(reason):
    return {'version':VERSION,'status':'rejected','reasons':[reason],
            'coverage':{'admittedFiles':0,'parsedPythonFiles':0,'appliedConfigFiles':0,'frameworkRecords':0,'settingRecords':0},
            'files':[],'selection':{'state':'unavailable','profileSelected':False,'profileDepth':0},'settings':[],'frameworks':[],
            'limitations':['no-results-from-rejected-request']}
def run(request):
    checked_dict(request,{'version','files','selection','profiles'},'invalid-envelope')
    if type(request.get('version')) is not int or request['version']!=VERSION:reject('unsupported-version')
    files=request.get('files')
    if not isinstance(files,list) or len(files)>MAX_FILES:reject('file-count-limit')
    loaded={};folded=set()
    for f in files:
        checked_dict(f,{'path','source'},'invalid-file-record')
        path,source=f.get('path'),f.get('source')
        if not path_ok(path):reject('unsafe-file-path')
        if path in loaded:reject('duplicate-file-path')
        if path.casefold() in folded:reject('case-fold-path-collision')
        folded.add(path.casefold())
        if not isinstance(source,str) or len(source.encode('utf-8'))>MAX_FILE:reject('file-size-limit')
        if not path.endswith(('.py','.json','.toml','.yaml','.yml')):reject('unsupported-file-type')
        loaded[path]=source
    if sum(len(v.encode('utf-8')) for v in loaded.values())>MAX_INPUT:reject('input-size-limit')
    selection=checked_dict(request.get('selection',{}),{'settingsModule','configFiles','profile'},'invalid-selection')
    profile=profile_context(request.get('profiles'),selection.get('profile'))
    a=Analyzer(loaded,profile)
    state,selected=a.select(selection)
    a.scan_frameworks(selected)
    return a.output(state)
def main():
    if len(sys.argv) not in {2,3} or sys.argv[1]!='--settings-context-v1' or (len(sys.argv)==3 and sys.argv[2]!='--redact'):
        print('Usage: python-settings-context.py --settings-context-v1 [--redact]',file=sys.stderr)
        return 2
    try:
        raw=sys.stdin.buffer.read(MAX_INPUT+1)
        if len(raw)>MAX_INPUT:reject('input-size-limit')
        obj=json_parse(raw.decode('utf-8'))
        out=run(obj)
    except Reject as e:out=rejected(str(e))
    except (ValueError,TypeError,UnicodeError,RecursionError):out=rejected('invalid-envelope')
    except Exception:out=rejected('internal-analysis-error')
    print(json.dumps(out,ensure_ascii=True,sort_keys=True,separators=(',',':')))
    return 0 if out['status']=='complete' else 2
if __name__=='__main__':raise SystemExit(main())
