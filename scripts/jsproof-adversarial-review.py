"""Independent post-implementation class-loader and JS escape review.
Synthetic contrary examples; never a blinded challenge or execution of target.
"""
import argparse,hashlib,json,pathlib,runpy,subprocess
P=pathlib.Path
def sha(x):return hashlib.sha256(x).hexdigest()
def fixtures():
    prefix='import importlib\n'
    loader='class Loader:\n    library = "bcrypt"\n    def load(self):\n        return importlib.import_module(self.library)\n    def configure(self):\n        lib = self.load()\n        return lib.gensalt(12)\n'
    arg="""import importlib
class Loader:
    library="argon2"
    time_cost=2
    memory_cost=1024
    parallelism=2
    def load(self):
        return importlib.import_module(self.library)
    def params(self):
        lib=self.load()
        return lib.Parameters(type=lib.low_level.Type.ID,version=19,salt_len=16,hash_len=32,time_cost=self.time_cost,memory_cost=self.memory_cost,parallelism=self.parallelism)
    def hash(self,secret,salt):
        lib=self.load()
        p=self.params()
        return lib.low_level.hash_secret(secret,salt,2,1024,2,32,type=p.type)
"""
    dig='import hashlib\nclass D:\n    digest=hashlib.sha256\n    def f(self,data):\n        return self.digest(data).digest()\n'
    cases=[]
    def p(id,s,family,operation,expect):
        cases.append(dict(id='JA-P'+id,language='python',source=s,family=family,operation=operation,expected=expect))
    def b(id,s,expect):p(id,s,'bcrypt','randomness',expect)
    b('01',prefix+loader,1)
    b('02',prefix+'import bcrypt\nbcrypt.gensalt=foreign\n'+loader,0)
    b('03',prefix+'m=importlib.import_module("bcrypt")\nm.gensalt=foreign\n'+loader,0)
    b('04',prefix+'m=importlib.import_module("bcrypt")\nopaque(m)\n'+loader,0)
    b('05',prefix+'import sys\nsys.modules["bcrypt"]=foreign\n'+loader,0)
    b('06',prefix+loader.replace('library = "bcrypt"','library="bcrypt"\n    m=importlib.import_module("bcrypt")\n    m.gensalt=foreign'),0)
    b('07',prefix+loader.replace('return lib.gensalt(12)','lib.gensalt=foreign\n        again=self.load()\n        return again.gensalt(12)'),0)
    b('08',prefix+loader.replace('return lib.gensalt(12)','opaque(lib)\n        again=self.load()\n        return again.gensalt(12)'),0)
    b('09',prefix+loader.replace('def configure(self):','def poison(self):\n        lib=self.load()\n        lib.gensalt=foreign\n    def configure(self):'),0)
    b('10',prefix+loader.replace('def configure(self):','def poison(self):\n        lib=self.load()\n        opaque(lib)\n    def configure(self):'),0)
    b('11',prefix+'@decorate\n'+loader,0)
    b('12',prefix+loader.replace('class Loader:', 'class Loader(metaclass=Meta):'),0)
    b('13',prefix+loader+'class Child(Loader):\n    @property\n    def library(self):return "other"\n',0)
    b('14',prefix+loader.replace('lib = self.load()','self.mutate()\n        lib = self.load()'),0)
    b('15',prefix+loader+'alias=Loader\n',0)
    b('16',prefix+loader.replace('lib = self.load()','get=self.load\n        opaque(get)\n        lib=self.load()'),0)
    p('17',arg,'Argon2id','kdf',1)
    for id,insert in [('18','p.type=foreign'),('19','q=p\n        q.type=foreign'),('20','opaque(p)'),('21','q=[p]\n        opaque(q)')]:
        p(id,arg.replace('return lib.low_level.hash_secret',insert+'\n        return lib.low_level.hash_secret'),'Argon2id','kdf',0)
    p('22',arg.replace('type=p.type)','type=p.type,**opts)'),'Argon2id','kdf',0)
    p('23',arg+'class Child(Loader):\n    def params(self):return foreign\n','Argon2id','kdf',0)
    p('24',dig,'SHA-256','digest',2)
    p('25',dig.replace('class D:', 'hashlib.sha256=foreign\nclass D:'),'SHA-256','digest',0)
    p('26',dig+'class Child(D):\n    digest=hashlib.md5\n','SHA-256','digest',0)
    p('27',dig.replace('return self.digest(data).digest()','if self.digest is not None:\n            return self.digest(data).digest()')+'class Child(D):\n    digest=None\n','SHA-256','digest',2)
    def j(id,s,expect,module=None):cases.append(dict(id='JA-J'+id,language='javascript',source=s,family='SHA-256',operation='digest',expected=expect,module=module))
    j('01',"const c=require('crypto'); const get=x=>c.createHash;const alias=get; function poison(){opaque(c)}; poison(); alias(0)('sha256');",0)
    j('02',"const c=require('crypto'); const meth='create'+'Hash'; function poison(){opaque(c)}; poison(); c[meth]('sha256');",0)
    j('03',"import c from './bridge.js'; function poison(){opaque(c)}; poison(); c.createHash('sha256');",0,'export {default} from "node:crypto"')
    j('04',"const c=require('crypto');const f=c.createHash;const get=x=>f;const alias=get;alias((c.createHash=evil,0))('sha256');",1)
    j('05',"const c=require('crypto');const get=x=>c.createHash;const alias=get;alias((c.createHash=evil,0))('sha256');",0)
    j('06',"const c=require('crypto');const meth='create'+'Hash'; c[meth]('sha256');",1)
    j('07',"import c from './bridge.js'; c.createHash('sha256');",1,'export {default} from "node:crypto"')
    return cases
def main():
    a=argparse.ArgumentParser(description=__doc__)
    for n in ('python-tree','js-tree','phase','out'):a.add_argument('--'+n,required=True,type=P if n!='phase' else str)
    z=a.parse_args();py=z.python_tree.resolve()/'src/lib/recovery-python.py';js=z.js_tree.resolve()/'src/lib/recovery-javascript.mjs'
    rows=fixtures();scan=runpy.run_path(str(py))['extract'];jr=[r for r in rows if r['language']=='javascript']
    program="""import fs from 'node:fs';import {pathToFileURL} from 'node:url';const rows=JSON.parse(fs.readFileSync(0,'utf8'));const {scanRecoveryJavaScript}=await import(pathToFileURL(process.argv[1]).href);console.log(JSON.stringify(rows.map(r=>({id:r.id,...scanRecoveryJavaScript(r.source,'javascript',r.module?{moduleSources:new Map([['main.js',r.source],['bridge.js',r.module]]),modulePath:'main.js'}:{})}))));"""
    proc=subprocess.run(['node','--input-type=module','-e',program,str(js)],input=json.dumps(jr).encode(),capture_output=True,timeout=60,check=True)
    actual={r['id']:r for r in json.loads(proc.stdout)};out=[]
    for r in rows:
        response=scan(r['source']) if r['language']=='python' else actual.get(r['id']);facts=[f for f in response['facts'] if f['family']==r['family'] and f['operation']==r['operation']]
        observed=len(facts)
        out.append(dict(id=r['id'],phase=z.phase,language=r['language'],sourceSha256=sha(r['source'].encode()),moduleSha256=sha(r['module'].encode()) if r.get('module') else None,
            workerSha256=sha((py if r['language']=='python' else js).read_bytes()),expected=r['expected'],observed=observed,family=r['family'],operation=r['operation'],
            observedFacts=[{k:f[k] for k in ('provider','family','operation','role','start','end')} for f in facts],status='pass' if observed==r['expected'] else 'fail',parserStatus=response['status'],reasons=response['reasons']))
    z.out.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in out),encoding='utf8')
    tests={r['id']:r['status'] for r in out};fail=[k for k,v in tests.items() if v=='fail'];print(json.dumps(dict(tests=tests,passCount=len(tests)-len(fail),failCount=len(fail),failingIds=fail)))
    return bool(fail)
if __name__=='__main__':raise SystemExit(main())
