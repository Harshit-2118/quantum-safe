"""Actual optional Linux address-space limit; scanner-owned inert children only."""
import argparse,json,pathlib,runpy,sys
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=pathlib.Path);a=p.parse_args();ns=runpy.run_path(str(a.checkout.resolve()/'scripts/depth-inventory.py'));fn=ns['bounded_process'];rows=[]
py=[sys.executable,'-I','-S','-B','-c'];cap=64*1024*1024
try:
 raw,rc=fn(py+['try:\n x=bytearray(96*1024*1024)\n print("allocated")\nexcept MemoryError: print("capped")'],timeout=3,max_address_space=cap)
 good,r0=fn(py+['x=bytearray(1024*1024);print("healthy")'],timeout=3,max_address_space=cap)
 bad=False
 try:fn(py+['pass'],timeout=2,max_address_space=1)
 except ValueError:bad=True
 ok=rc==0 and raw==b'capped\n' and r0==0 and good==b'healthy\n' and bad
 result={'capped':raw==b'capped\n','healthy':good==b'healthy\n','invalidCapRejected':bad,'capBytes':cap,'exits':[rc,r0]}
except (TypeError,ValueError,OSError):ok=False;result={'capContractAvailable':False}
rows.append({'id':'20-17','state':'pass' if ok else 'fail','expected':'optional Linux worker virtual address-space cap rejects >64MiB allocation, accepts 1MiB, invalid cap rejected','observed':str(result),'mode':'native'})
print(json.dumps({'version':1,'results':rows,'counts':{'pass':int(ok),'fail':int(not ok),'skip':0}},sort_keys=True));sys.exit(0 if ok else 1)
