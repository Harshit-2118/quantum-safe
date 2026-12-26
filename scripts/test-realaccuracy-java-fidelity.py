"""Native Java producer/consumer location controls; historical public fixtures only.

No historical private answer table is reconstructed or imported. The historical
aggregate is evidence only. Each public positive example below is reviewed for
its actual call, independently of scanner predictions. Taxonomy ablations
diagnose why a weaker observation cannot receive bound-static raw credit.
"""
import argparse, concurrent.futures, copy, hashlib, importlib.util, json, pathlib, re, shutil, subprocess, sys, tempfile, time
P=pathlib.Path
H=lambda b:hashlib.sha256(b).hexdigest()
PLAN_SHA='1757cf38bee350918c7658ace4c035cdd9168ccbdb43cc44f713ae6ef22e5e53'
def load(path):
    spec=importlib.util.spec_from_file_location('java_adapter',path); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
def sha_source(s):return H(s.encode('utf8'))
def fdata(s):return (sha_source(s),s.encode('utf8'),s)
def pos(source,offset):
    # Physical original-source positions, UTF-16 code units, half-open span.
    head=source[:offset]; lines=re.split(r'\r\n|\r|\n',head)
    return {'line':len(lines),'column':len(lines[-1].encode('utf-16-le'))//2+1}
def exp(s,start,end,anchor,api,family,role='factory'):
    return dict(start=pos(s,start),end=pos(s,end),canonicalAnchor=pos(s,anchor) if anchor is not None else None,api=api,family=family,role=role,certainty='definite',evidence='source-only')
def expectation(s,call,api,family,role='factory',occurrence=1,member=None):
    offset=-1
    for _ in range(occurrence):offset=s.index(call,offset+1)
    member=api.rsplit('.',1)[-1] if member is None else member
    j=call.rfind(member)
    return exp(s,offset,offset+len(call),offset+j if j>=0 else None,api,family,role)
def projection(row):
    return {k:row.get(k) for k in ('start','end','canonicalAnchor','api','family','role','certainty','evidence')}
MD='java.security.MessageDigest.getInstance'
D='java.security.MessageDigest.digest'
def known(source,call,family='SHA-256',**kw):
    return expectation(source,call,MD,family,**kw)
def fresh_cases():
    cases=[]
    def add(id,body,expected,status='parsed',prefix='',name=None):
        # Each case has a distinct package-private top-level name for safe
        # batched parse. Independent original public cases retain exact bytes.
        name=name or id.replace('-','')
        return cases.append((id,prefix+'import java.security.MessageDigest; import java.security.SecureRandom; class '+name+' { void f() throws Exception { '+body+' } }',expected,status))
    a='MessageDigest.getInstance("SHA-256")'
    b='MessageDigest.getInstance("SHA-512")'
    add('JRAW01','String t="é漢😀"; '+a+';',[(a,MD,'SHA-256','factory',1,None)])
    add('JRAW02','String t="é";\r\n\t'+a+';',[(a,MD,'SHA-256','factory',1,None)])
    add('JRAW03','String t="x";\r\t'+a+';',[(a,MD,'SHA-256','factory',1,None)])
    add('JRAW04',a+'; '+a+';',[(a,MD,'SHA-256','factory',1,None),(a,MD,'SHA-256','factory',2,None)])
    add('JRAW05',a+'.digest();',[(a,MD,'SHA-256','factory',1,None),(a+'.digest()',D,'SHA-256','digest',1,None)])
    add('JRAW06',a+'.digest('+b+'.digest());',[(a,MD,'SHA-256','factory',1,None),(b,MD,'SHA-512','factory',1,None),(b+'.digest()',D,'SHA-512','digest',1,None),(a+'.digest('+b+'.digest())',D,'SHA-256','digest',1,'digest('+b)])
    # The nested call's outer member must use the first digest marker, not
    # rfind on the invocation. Override explicit anchor below.
    add('JRAW07','MessageDigest.getInstance(\r\n  "SHA-256"\r\n);',[('MessageDigest.getInstance(\r\n  "SHA-256"\r\n)',MD,'SHA-256','factory',1,None)])
    add('JRAW08',a+';',[(a,MD,'SHA-256','factory',1,None)],'partial',prefix='\ufeff')
    escaped='MessageDigest.getInst'+chr(92)+'u0061nce("SHA-256")'
    add('JRAW09',escaped+';',[(escaped,MD,'SHA-256','factory',1,None)])
    escaped_receiver='Mess'+chr(92)+'u0061geDigest.getInstance("SHA-256")'
    add('JRAW10',escaped_receiver+';',[(escaped_receiver,MD,'SHA-256','factory',1,None)])
    add('JRAW11','String t="getInstance"; // '+chr(92)+'u000a '+a+';',[(a,MD,'SHA-256','factory',1,None)])
    ctor='new SecureRandom()'
    add('JRAW12',ctor+';',[(ctor,'java.security.SecureRandom','SecureRandom','constructor',1,None)])
    add('JRAW13','Object MessageDigest = new Object(); MessageDigest.toString();',[])
    add('JRAW14','MessageDigest.getInstance(System.getProperty("synthetic"));',None,'parsed')
    # Explicitly same semantics under added whitespace and tabs.
    add('JRAW15','\n\tMessageDigest . getInstance ( "SHA-256" );',[('MessageDigest . getInstance ( "SHA-256" )',MD,'SHA-256','factory',1,None)])
    # Repeated spelling in argument string is not the selector token.
    add('JRAW16','MessageDigest.getInstance("getInstance");',None,'parsed')
    return cases
def old_cases(plan):
    raw=plan.read_bytes();assert H(raw)==PLAN_SHA
    cs=json.loads(raw)['cases']
    # Source review: first 16 Java cases each contain exactly one specific
    # closed provider factory invocation. These are newly reviewed source
    # facts from exposed plan, not historical private answer records.
    facts=[
      ('SHA-256','java.security.MessageDigest'),('SHA-384','java.security.MessageDigest'),
      ('SHA-512','java.security.MessageDigest'),('SHA-256','java.security.MessageDigest'),
      ('SHA-1','java.security.MessageDigest'),('MD5','java.security.MessageDigest'),
      ('SHA-256','java.security.MessageDigest'),('SHA-512','java.security.MessageDigest'),
      ('SHA-384','java.security.MessageDigest'),('SHA-256','java.security.MessageDigest'),
      ('SHA-224','java.security.MessageDigest'),('SHA3-256','java.security.MessageDigest'),
      ('ECDSA','java.security.Signature'),('Ed25519','java.security.KeyPairGenerator'),
      ('HMAC-SHA512','javax.crypto.Mac'),('AES','javax.crypto.Cipher')]
    out=[]
    for i,(family,provider) in enumerate(facts,145):
        c=next(c for c in cs if c['id']==f'XXL-D{i:04d}' and c['language']=='java')
        assert len(c['files'])==1
        s=c['files'][0]['source'];assert sha_source(s)==c['files'][0]['sha256']
        # Every positive call here is one flat factory argument; no parser
        # output or hidden answer table enters this lexical source review.
        m=re.search(r'(?:(?:java\.security\.|javax\.crypto\.)?\w+)\.getInstance\([^()]*\)',s)
        assert m and len(re.findall(r'\.getInstance\(',s))==1
        want=exp(s,m.start(),m.end(),s.index('getInstance',m.start()),provider+'.getInstance',family)
        out.append((c['id'],s,want))
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--scanner',type=P,default=P(__file__).resolve().parents[1]);p.add_argument('--output',type=P,required=True);p.add_argument('--public-replay',action='store_true');a=p.parse_args()
    J=load(a.scanner/'scripts/java-depth-scan.py');java=shutil.which('java');start=time.monotonic()
    results=[];rows=[];processes=0
    def record(id,passed,expected,actual,mode='native'):
        results.append({'id':id,'state':'pass' if passed else 'fail','expected':expected,'observed':actual,'mode':mode})
    if not java:raise SystemExit(2)
    # Compute fresh independent expectations before predictions.
    cs=fresh_cases(); finputs=[]; fexpected=[]
    for cid,s,expect,status in cs:
        finputs.append(fdata(s));want=None if expect is None else [expectation(s,call,api,family,role,occ,member) for call,api,family,role,occ,member in expect]
        if cid=='JRAW06':
            outer=want[-1];outer['canonicalAnchor']=pos(s,s.index('.digest(')+1)
        fexpected.append(want)
    if a.public_replay:
        oc=old_cases(a.scanner/'scripts/closure-challenge/challenge-public.json')
    else:oc=[]
    seal=H(json.dumps({'fresh':[[cid,sha_source(s),v] for (cid,s,_,_),v in zip(cs,fexpected)],'public':[[cid,sha_source(s),v] for cid,s,v in oc]},sort_keys=True,separators=(',',':')).encode())
    # Distinct top-level classes and no shared source aliases. The old
    # public examples use overlapping class names and are isolated instead.
    fresh=J.scan(finputs,[],{},java,timeout=15,canonical_anchors=True);processes+=1
    for (cid,s,_,status),want,r in zip(cs,fexpected,fresh['files']):
        actual=[projection(x) for x in r['observations']]
        if want is None:
            ok=(len(actual)==1 and actual[0]['api']==MD and actual[0]['family']=='unknown' and actual[0]['certainty']=='unknown' and actual[0]['evidence']=='source-only')
            wanted='one unknown source-only factory; no definite family'
        else:
            def ordered(items):return sorted(items,key=lambda x:json.dumps(x,sort_keys=True))
            ok=ordered(want)==ordered(actual);wanted=want
        # Unsupported dynamic selectors can remain parsed with unknown row or
        # explicitly partial; no action-specific runtime status inferred.
        statusok=r['status']==status if cid not in ('JRAW14','JRAW16') else r['status'] in ('parsed','partial')
        record(cid,ok and statusok,{'status':status,'observations':wanted},{'status':r['status'],'reasons':r['reasonCodes'],'observations':actual})
    # Cold isolated anchor and BOM-free compatibility check. One producer
    # scan of exact bytes in each mode, and no canonical anchors in v1.
    c=cs[4];one=[fdata(c[1])]
    v1=J.scan(one,[],{},java,timeout=15);v2=J.scan(one,[],{},java,timeout=15,canonical_anchors=True);processes+=2
    b=v2['files'][0]['observations'];l=v1['files'][0]['observations']
    record('JRAW-COLD-PARITY',b==fresh['files'][4]['observations'],'cold and batch v2 exact observation equality',{'equal':b==fresh['files'][4]['observations'],'count':len(b)})
    record('JRAW-V1-LEGACY',len(l)==2 and l==[{k:v for k,v in x.items() if k!='canonicalAnchor'} for x in b],'legacy full invocation start/end unchanged',{'equal':l==[{k:v for k,v in x.items() if k!='canonicalAnchor'} for x in b],'count':len(l)})
    # Actual CLI output validates the same result and confirms private source
    # material is not copied to serialized inventory. Run both versions.
    with tempfile.TemporaryDirectory(prefix='qs-realaccuracy-java-') as td:
        folder=P(td);data=folder/'data';data.mkdir()
        s=cs[0][1];(data/'Probe.java').write_bytes(s.encode())
        manifest=folder/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':[{'path':'Probe.java','sha256':sha_source(s)}]}))
        for ver in (1,2):
            out=folder/f'v{ver}.json';argv=[sys.executable,'-I','-S','-B',str(a.scanner/'scripts/java-depth-scan.py'),'--enable-java-source','--manifest',str(manifest),'--data-root',str(data),'--output',str(out)]
            if ver==2:argv+=['--canonical-anchors']
            q=subprocess.run(argv,capture_output=True,timeout=30);processes+=1
            o=json.loads(out.read_bytes()) if out.is_file() else {}
            obs=o.get('files',[{}])[0].get('observations',[])
            actual=[projection(x) for x in obs]
            want=copy.deepcopy(fexpected[0])
            if ver==1:
                for x in want:x['canonicalAnchor']=None
            raw=out.read_bytes() if out.exists() else b''
            record(f'JRAW-CLI-V{ver}',q.returncode==0 and o.get('version')==ver and want==actual and b'Probe.java' not in raw and 'é漢😀'.encode() not in raw,{'exit':0,'version':ver,'observations':want,'sourceAbsent':True},{'exit':q.returncode,'version':o.get('version'),'observations':actual,'sourceAbsent':b'Probe.java' not in raw and 'é漢😀'.encode() not in raw})
    # Exact original public source replays, not historical private scoring.
    # Pair v1 and v2, retaining current source-only evidence in either mode.
    def old_one(c):
        cid,s,want=c;v1=J.scan([fdata(s)],[],{},java,timeout=15);v2=J.scan([fdata(s)],[],{},java,timeout=15,canonical_anchors=True)
        lhs=v1['files'][0];rhs=v2['files'][0];old=lhs['observations'];new=rhs['observations'];actual=projection(new[0]) if len(new)==1 else None
        parity=old==[{k:v for k,v in x.items() if k!='canonicalAnchor'} for x in new]
        baseok=bool(actual and parity and actual==want and lhs['status']=='parsed' and rhs['status']=='parsed')
        # Two separate source evidence comparisons. The prior raw expectation
        # tier is hypothesized from the historical aggregate, not asserted as
        # a recovered private label. The ablation carries zero operation credit.
        compared={'api':actual and actual['api']==want['api'],'family':actual and actual['family']==want['family'],'role':actual and actual['role']==want['role'],'display':actual and actual['start']==want['start'],'extent':actual and actual['end']==want['end'],'canonical':actual and actual['canonicalAnchor']==want['canonicalAnchor'],'sourceTier':actual and actual['evidence']=='source-only','boundTier':actual and actual['evidence']=='bound-static'}
        return baseok,{'case':cid,'language':'java','scope':'exposed-original-public-synthetic-source','sourceSha256':sha_source(s),'expectation':'new independent source review; historical private labels unavailable','expected':want,'v1Status':lhs['status'],'v2Status':rhs['status'],'firstV1':projection(old[0]) if len(old)==1 else None,'v2':actual,'legacyParity':parity,'comparisons':compared,'operationCredit':0}
    # JVM startup is intentionally isolated for old fixtures (same class name).
    for c in oc:
        ok,row=old_one(c);processes+=2; rows.append(row)
    if oc:
        record('JRAW-EXPOSED16',len(rows)==16 and all(r['legacyParity'] and all(r['comparisons'][k] for k in ('api','family','role','display','extent','canonical','sourceTier')) for r in rows),'16 exposed public source factories agree exactly with reviewed source coordinates/API/family/role; no historical raw credit',{'count':len(rows),'agreed':sum(bool(r['legacyParity'] and all(r['comparisons'][k] for k in ('api','family','role','display','extent','canonical','sourceTier'))) for r in rows),'historicLabelRowsSupplied':False})
        fixed_order=('api','family','role','display','extent','boundTier')
        remaining=rows[:];steps=[]
        for field in fixed_order:
            surviving=[r for r in remaining if r['comparisons'][field]]
            steps.append({'field':field,'before':len(remaining),'after':len(surviving),'dropped':len(remaining)-len(surviving)})
            remaining=surviving
        all_source=all(r['comparisons']['sourceTier'] for r in rows)
        record('JRAW-EVIDENCE-ABLATION',len(rows)==16 and all_source and len(remaining)==0 and steps[-1]['dropped']==16,'all 16 source-only factories fail bound-static tier; no location substitution or operation credit',{'waterfall':steps,'sourceOnlyTierMatches':sum(bool(r['comparisons']['sourceTier']) for r in rows),'displaySubstitutionMatches':0,'operationCredit':0})
    obj={'version':1,'mode':'native JDK source-only + actual CLI; independent public-source review, not historical label replay','seal':seal,'publicPlanSha256':PLAN_SHA if oc else None,'duration':round(time.monotonic()-start,3),'processes':processes,'pass':sum(r['state']=='pass' for r in results),'fail':sum(r['state']=='fail' for r in results),'results':results,'publicSourceRows':rows}
    a.output.write_text(json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n')
    print(json.dumps({k:v for k,v in obj.items() if k not in ('results','publicSourceRows')}|{'failIds':[x['id'] for x in results if x['state']=='fail']}))
    return bool(obj['fail'])
if __name__=='__main__':raise SystemExit(main())
