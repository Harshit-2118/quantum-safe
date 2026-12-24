"""Explicit ordered inert configuration declarations, never runtime selection.

Caller provides digest-admitted JSON/TOML/YAML members and a plan referring
to file ordinals. Only bounded known policy fields are emitted; names, paths,
environment references, secret values and hashes are never output.
"""
import json, math, re, tomllib
from pathlib import PurePosixPath

FIELDS=('tls_minimum','tls_maximum','verify_peer','kdf_iterations','key_reference')
VERSIONS=('TLS1.0','TLS1.1','TLS1.2','TLS1.3')
PRIORITY={'base':0,'profile':1,'cli':2}
PARSERS={'json':'json-stdlib','toml':'toml-stdlib','yaml':'yaml-safe'}
CAP=64*1024
def need(v):
    if not v:raise ValueError('invalid configuration declaration')
def strict(raw):
    def pairs(xs):
        o={}
        for k,v in xs:
            need(k not in o);o[k]=v
        return o
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False))
def exact(x,fields):return type(x)is dict and set(x)==set(fields)
def tree(x,depth=0,count=None):
    if count is None:count=[0]
    count[0]+=1;need(depth<=16 and count[0]<=4096)
    if type(x)is dict:
        need(len(x)<=256 and all(type(k)is str and 0<len(k)<=128 for k in x))
        for v in x.values():tree(v,depth+1,count)
    elif type(x)is list:
        need(len(x)<=256)
        for v in x:tree(v,depth+1,count)
    else:need(x is None or type(x) in (str,bool,int,float) and (type(x)is not float or math.isfinite(x)) and (type(x)is not str or len(x)<=4096))
def yaml_load(raw):
    try:import yaml
    except ImportError:raise LookupError('parser unavailable') from None
    # SafeLoader only; reject even inert aliases, anchors, explicit tags,
    # multiple documents and YAML merge keys before constructing objects.
    count=0;depth=0;docs=0
    for e in yaml.parse(raw,Loader=yaml.SafeLoader):
        count+=1;need(count<=8192 and not getattr(e,'anchor',None) and not getattr(e,'tag',None))
        if isinstance(e,(yaml.events.MappingStartEvent,yaml.events.SequenceStartEvent)):depth+=1;need(depth<=16)
        if isinstance(e,(yaml.events.MappingEndEvent,yaml.events.SequenceEndEvent)):depth-=1
        if isinstance(e,yaml.events.DocumentStartEvent):docs+=1
    need(docs==1)
    class Strict(yaml.SafeLoader):pass
    def mapping(loader,node):
        out={}
        for kn,vn in node.value:
            # Reject merge (tagged by YAML resolver) and non-scalar keys.
            need(isinstance(kn,yaml.nodes.ScalarNode) and kn.tag=='tag:yaml.org,2002:str' and kn.value!='<<')
            k=loader.construct_object(kn,deep=False);need(k not in out);out[k]=loader.construct_object(vn,deep=False)
        return out
    def boolean(loader,node):
        need(node.value in ('true','false','True','False','TRUE','FALSE'))
        return node.value.casefold()=='true'
    Strict.add_constructor('tag:yaml.org,2002:map',mapping)
    Strict.add_constructor('tag:yaml.org,2002:bool',boolean)
    try:return yaml.load(raw,Loader=Strict)
    except yaml.YAMLError:raise ValueError('invalid yaml') from None
def parse_member(f):
    ext=PurePosixPath(f['path']).suffix.casefold().lstrip('.')
    fmt='yaml' if ext in ('yaml','yml') else ext
    if fmt not in PARSERS:return {'status':'unsupported','parser':'none','value':None}
    try:
        raw=f['source'];need(len(raw.encode('utf-8'))<=CAP)
        x=strict(raw) if fmt=='json' else tomllib.loads(raw) if fmt=='toml' else yaml_load(raw)
        tree(x);need(type(x)is dict)
        return {'status':'parsed','parser':PARSERS[fmt],'value':x}
    except LookupError:return {'status':'unavailable','parser':PARSERS[fmt],'value':None}
    except Exception as e:
        # Parser failures are data-level partial, not an invitation to use a
        # weaker parser or reveal the rejected input in diagnostics.
        if isinstance(e,(MemoryError,KeyboardInterrupt,SystemExit)):raise
        return {'status':'rejected','parser':PARSERS[fmt],'value':None}
def literal(field,v):
    if field in ('tls_minimum','tls_maximum'):return v if type(v)is str and v in VERSIONS else None
    if field=='verify_peer':return v if type(v)is bool else None
    if field=='kdf_iterations':return v if type(v)is int and 1<=v<=2**31-1 else None
    return None
def classify(field,v):
    if field=='key_reference':
        if exact(v,('secretRef',)) and type(v['secretRef'])is str and 0<len(v['secretRef'])<=256:return ('reference-only',None,'secret-reference')
        return ('unknown',None,'literal-or-invalid-reference-withheld')
    if exact(v,('env','default')) and type(v['env'])is str and 0<len(v['env'])<=128:
        default=literal(field,v['default'])
        if default is not None:return ('conditional-default',default,'environment-reference')
        return ('unknown',None,'invalid-default')
    if exact(v,('env',)) and type(v['env'])is str and 0<len(v['env'])<=128:return ('unknown',None,'environment-reference')
    x=literal(field,v)
    return ('declared',x,'literal') if x is not None else ('unknown',None,'unsupported-value')
def select(x,scope):
    for p in scope:
        if type(x)is not dict or p not in x:return None
        x=x[p]
    return x if type(x)is dict else None
def plan_validate(plan,files):
    need(exact(plan,('version','services')) and type(plan['version'])is int and plan['version']==1 and type(plan['services'])is list and 1<=len(plan['services'])<=64)
    known={x['ordinal'] for x in files}
    for svc in plan['services']:
        need(exact(svc,('fields','layers')) and type(svc['fields'])is list and 1<=len(svc['fields'])<=len(FIELDS) and len(set(svc['fields']))==len(svc['fields']) and all(f in FIELDS for f in svc['fields']))
        need(type(svc['layers'])is list and 1<=len(svc['layers'])<=8)
        prior=-1;seen=set()
        for l in svc['layers']:
            need(exact(l,('input','scope','precedence')) and type(l['input'])is int and l['input'] in known and l['precedence'] in PRIORITY and type(l['scope'])is list and len(l['scope'])<=8 and all(type(x)is str and 0<len(x)<=128 for x in l['scope']))
            key=(l['input'],tuple(l['scope']),l['precedence']);need(key not in seen);seen.add(key)
            rank=PRIORITY[l['precedence']];need(rank>=prior);prior=rank
def analyze(plan,files):
    plan_validate(plan,files);parsed={f['ordinal']:parse_member(f) for f in files}
    services=[]
    for idx,svc in enumerate(plan['services'],1):
        selected=[];layer_rows=[]
        for i,l in enumerate(svc['layers'],1):
            r=parsed[l['input']];x=select(r['value'],l['scope']) if r['status']=='parsed' else None
            status='parsed' if x is not None else 'scope-missing' if r['status']=='parsed' else r['status']
            selected.append((i,PRIORITY[l['precedence']],l,x,status))
            layer_rows.append({'layer':i,'input':l['input'],'precedence':l['precedence'],'parser':r['parser'],'status':status})
        facts=[]
        for field in svc['fields']:
            value=None;winners=[];highest=-1
            for i,rank,l,obj,status in selected:
                if status!='parsed':
                    # An unreadable higher/equal layer could override a
                    # known lower value. A later explicit higher declaration
                    # can still recover, while the service remains partial.
                    fact=('unknown',None,'layer-'+status);present=True
                else:
                    present=field in obj;fact=classify(field,obj[field]) if present else None
                if not present:continue
                if rank>highest:
                    value=fact;winners=[i];highest=rank
                elif rank==highest:
                    if fact!=value or fact[0]!='declared':value=('unknown',None,'same-precedence-conflict')
                    winners.append(i)
            if value is None:value=('unknown',None,'missing-field')
            facts.append({'field':field,'state':value[0],'value':value[1],'reason':value[2],'layers':winners})
        # No inconsistent TLS range may be reported as coherent.
        low=next((x for x in facts if x['field']=='tls_minimum'),None);high=next((x for x in facts if x['field']=='tls_maximum'),None)
        if low and high and low['state']==high['state']=='declared' and VERSIONS.index(low['value'])>VERSIONS.index(high['value']):
            for f in (low,high):f.update(state='unknown',value=None,reason='conflicting-tls-range')
        status='complete' if all(i['status']=='parsed' for i in layer_rows) and all(f['state'] in ('declared','reference-only') for f in facts) else 'partial'
        services.append({'service':idx,'status':status,'layers':layer_rows,'facts':facts})
    return {'kind':'quantumsafe-config-declarations','version':1,'status':'complete' if all(s['status']=='complete' for s in services) else 'partial','services':services,'deploymentEvidence':'not-collected','humanReview':'pending','consumerBound':False}
def validate(report):
    need(exact(report,('kind','version','status','services','deploymentEvidence','humanReview','consumerBound')) and report['kind']=='quantumsafe-config-declarations' and type(report['version'])is int and report['version']==1 and report['deploymentEvidence']=='not-collected' and report['humanReview']=='pending' and report['consumerBound'] is False and type(report['services'])is list and 1<=len(report['services'])<=64)
    services=report['services'];statuses=[]
    reasons={'literal','secret-reference','environment-reference','invalid-default','unsupported-value','literal-or-invalid-reference-withheld','missing-field','same-precedence-conflict','conflicting-tls-range'}|{'layer-'+s for s in ('scope-missing','unsupported','unavailable','rejected')}
    for idx,svc in enumerate(services,1):
        need(exact(svc,('service','status','layers','facts')) and type(svc['service'])is int and svc['service']==idx and type(svc['layers'])is list and 1<=len(svc['layers'])<=8 and type(svc['facts'])is list and 1<=len(svc['facts'])<=len(FIELDS))
        prev=-1;layer_status={}
        for i,l in enumerate(svc['layers'],1):
            need(exact(l,('layer','input','precedence','parser','status')) and type(l['layer'])is int and l['layer']==i and type(l['input'])is int and 1<=l['input']<=128 and l['precedence'] in PRIORITY and l['parser'] in {*PARSERS.values(),'none'} and l['status'] in ('parsed','scope-missing','unsupported','unavailable','rejected'))
            rank=PRIORITY[l['precedence']];need(rank>=prev);prev=rank
            need((l['parser']=='none')==(l['status']=='unsupported'));layer_status[i]=l
        seen=set()
        for f in svc['facts']:
            need(exact(f,('field','state','value','reason','layers')) and f['field'] in FIELDS and f['field'] not in seen and f['state'] in ('declared','conditional-default','reference-only','unknown') and f['reason'] in reasons and type(f['layers'])is list and f['layers']==sorted(set(f['layers'])) and all(type(n)is int and n in layer_status for n in f['layers']))
            seen.add(f['field']);st=f['state'];field=f['field'];v=f['value'];reason=f['reason'];ls=f['layers']
            if st in ('declared','conditional-default'):
                need(field!='key_reference' and literal(field,v) is not None and reason==('literal' if st=='declared' else 'environment-reference') and bool(ls) and all(layer_status[n]['status']=='parsed' for n in ls))
            elif st=='reference-only':need(field=='key_reference' and v is None and reason=='secret-reference' and bool(ls) and all(layer_status[n]['status']=='parsed' for n in ls))
            else:need(v is None and reason not in ('literal','secret-reference') and (bool(ls) or reason=='missing-field'))
            if ls:
                need(len({layer_status[n]['precedence'] for n in ls})==1)
                rank=PRIORITY[layer_status[ls[0]]['precedence']]
                if st!='unknown':
                    need(not any(l['status']!='parsed' and PRIORITY[l['precedence']]>=rank for l in svc['layers']))
                    if st in ('conditional-default','reference-only'):need(len(ls)==1)
            if reason=='same-precedence-conflict':need(len(ls)>=2)
            if reason.startswith('layer-'):need(any(layer_status[n]['status']==reason[6:] for n in ls))
            if reason=='missing-field':need(not ls)
        range_rows=[f for f in svc['facts'] if f['reason']=='conflicting-tls-range']
        if range_rows:need({f['field'] for f in range_rows}=={'tls_minimum','tls_maximum'})
        low=next((f for f in svc['facts'] if f['field']=='tls_minimum'),None);high=next((f for f in svc['facts'] if f['field']=='tls_maximum'),None)
        if low and high and low['state']==high['state']=='declared':need(VERSIONS.index(low['value'])<=VERSIONS.index(high['value']))
        expected='complete' if all(l['status']=='parsed' for l in svc['layers']) and all(f['state'] in ('declared','reference-only') for f in svc['facts']) else 'partial'
        need(svc['status']==expected);statuses.append(expected)
    need(report['status']==('complete' if all(s=='complete' for s in statuses) else 'partial'))
    return report
