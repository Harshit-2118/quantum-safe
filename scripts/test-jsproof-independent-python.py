"""Independent class-loader authority review. Only parse inert source strings."""
import hashlib,json,pathlib,runpy,sys
root=pathlib.Path(__file__).resolve().parents[1]
worker=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else root/'src/lib/recovery-python.py'
extract=runpy.run_path(str(worker))['extract']
loader="import importlib\nclass C:\n library='bcrypt'\n def load(self):\n  return importlib.import_module(self.library)\n def f(self):\n  b=self.load()\n"
digest="import hashlib as h\nclass C:\n digest=h.sha256\n def f(self):\n"
cases=[
 ('JSPIR-01-loader-positive',loader+"  b.hashpw(x,y)\n",'bcrypt',1),
 ('JSPIR-02-opaque-reimport',loader+"  opaque(b)\n  b2=self.load()\n  b2.hashpw(x,y)\n",'bcrypt',0),
 ('JSPIR-03-member-write-reimport',loader+"  b.hashpw=foreign\n  b2=self.load()\n  b2.hashpw(x,y)\n",'bcrypt',0),
 ('JSPIR-04-setattr-reimport',loader+"  setattr(b,'hashpw',foreign)\n  b2=self.load()\n  b2.hashpw(x,y)\n",'bcrypt',0),
 ('JSPIR-05-unrelated-reimport',loader+"  opaque(other)\n  b2=self.load()\n  b2.hashpw(x,y)\n",'bcrypt',1),
 ('JSPIR-06-direct-alias-escape',loader+"  opaque(b)\n  b.hashpw(x,y)\n",'bcrypt',0),
 ('JSPIR-07-unknown-self-method',loader+"  self.mutate()\n  b2=self.load()\n  b2.hashpw(x,y)\n",'bcrypt',0),
 ('JSPIR-08-container-retention',loader+"  bag=[b]\n  opaque(bag)\n  b2=self.load()\n  b2.hashpw(x,y)\n",'bcrypt',0),
 ('JSPIR-09-other-method-mutation',loader+"  b.hashpw(x,y)\n def mutate(self):\n  c=self.load()\n  c.hashpw=foreign\n",'bcrypt',0),
 ('JSPIR-10-digest-class-positive',digest+"  self.digest(x)\n",'hashlib',1),
 ('JSPIR-11-digest-opaque-reference',digest+"  opaque(self.digest)\n  self.digest(x)\n",'hashlib',0),
 ('JSPIR-12-digest-opaque-alias',digest+"  d=self.digest\n  opaque(d)\n  self.digest(x)\n",'hashlib',0),
 ('JSPIR-13-digest-unknown-self-method',digest+"  self.change()\n  self.digest(x)\n",'hashlib',0),
 ('JSPIR-14-digest-direct-replacement',digest+"  self.digest=foreign\n  self.digest(x)\n",'hashlib',0),
 ('JSPIR-15-digest-container-retention',digest+"  bag=[self.digest]\n  opaque(bag)\n  self.digest(x)\n",'hashlib',0),
]
out=[]
for id,source,provider,want in cases:
 r=extract(source);f=[x for x in r['facts'] if x['provider']==provider]
 ok=len(f)==want and all(x['evidenceTier']=='source-only' and 0<=x['start']<=x['anchorStart']<x['anchorEnd']<=x['end']<=len(source) for x in f)
 out.append({'id':id,'state':'pass' if ok else 'fail','expected':want,'observed':len(f),'status':r['status']})
print(json.dumps({'workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest(),'tests':out,'pass':sum(x['state']=='pass' for x in out),'fail':sum(x['state']=='fail' for x in out)},sort_keys=True))
sys.exit(any(x['state']!='pass' for x in out))
