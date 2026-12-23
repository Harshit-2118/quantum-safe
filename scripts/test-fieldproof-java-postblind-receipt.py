"""Closed receipt consistency adversarial controls for new digest/mode fields."""
import copy,hashlib,importlib.util,json,pathlib,shutil,sys
R=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('java_depth_scan',R/'java-depth-scan.py');A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
source='import java.security.MessageDigest; import javax.crypto.Cipher; class V {void f(int mode)throws Exception{MessageDigest.getInstance("SHA-224"); Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); c.init(mode,key);}}'
raw=source.encode();files=[(hashlib.sha256(raw).hexdigest(),raw,source)]
out=A.scan(files,[],{},shutil.which('java'));receipt={k:out[k] for k in ('version','status','files')}
assert out['status']=='parsed'
rows=receipt['files'][0]['observations'];assert len(rows)==3
assert A.validate_response(receipt,files)==receipt
tests=[]
def reject(id,mut):
 candidate=copy.deepcopy(receipt);mut(candidate['files'][0]['observations'])
 try:A.validate_response(candidate,files);passed=False
 except (A.Invalid,ValueError,TypeError,KeyError):passed=True
 tests.append({'id':id,'state':'pass' if passed else 'fail'})
reject('JPOST-R01',lambda rows:next(r for r in rows if r['api']=='javax.crypto.Cipher.getInstance').update(family='SHA-224'))
reject('JPOST-R02',lambda rows:next(r for r in rows if r['api']=='javax.crypto.Cipher.init').update(certainty='definite'))
reject('JPOST-R03',lambda rows:next(r for r in rows if r['api']=='javax.crypto.Cipher.init')['configuration'].update(direction='encrypt'))
reject('JPOST-R04',lambda rows:next(r for r in rows if r['api']=='java.security.MessageDigest.getInstance')['configuration'].update(directionStatus='unknown'))
reject('JPOST-R05',lambda rows:next(r for r in rows if r['api']=='javax.crypto.Cipher.init')['configuration'].update(directionStatus='SYNTHETIC-FORGED-RAW'))
j={'version':1,'mode':'native JDK receipt + synthetic forged response rejection','pass':sum(x['state']=='pass' for x in tests),'fail':sum(x['state']=='fail' for x in tests),'results':tests}
print(json.dumps(j,sort_keys=True));raise SystemExit(bool(j['fail']))
