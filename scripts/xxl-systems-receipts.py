"""Validate exact named assertions in scanner-owned intermediate stage receipts.

This does not prove that a command ran; caller supplies actual suite output and
expected identity. Not a replacement for installed strict/release verification.
"""
import hashlib,json,re
DIGEST=re.compile(r'[a-f0-9]{64}\Z')
ID=re.compile(r'[A-Za-z0-9_.:-]{1,128}\Z')
STATES={'pass','fail','skip'}
def _obj(pairs):
 out={}
 for k,v in pairs:
  if k in out:raise ValueError('duplicate key')
  out[k]=v
 return out
def _bad(_):raise ValueError('nonfinite number')
def validate_attempt(raw,expected_ids,tree,suite,stage):
 if type(raw) is not bytes or not 0<len(raw)<=1024*1024:raise ValueError('missing or oversized receipt')
 if type(expected_ids) not in (list,tuple) or not 0<len(expected_ids)<=10000 or len(set(expected_ids))!=len(expected_ids) or any(type(k)is not str or not ID.fullmatch(k) for k in expected_ids):raise ValueError('invalid expected roster')
 if any(type(x)is not str or not DIGEST.fullmatch(x) for x in (tree,suite)) or type(stage)is not str or not ID.fullmatch(stage):raise ValueError('invalid identity')
 try:x=json.loads(raw.decode('utf8','strict'),object_pairs_hook=_obj,parse_constant=_bad)
 except (ValueError,UnicodeError,RecursionError) as e:raise ValueError('invalid receipt') from e
 if type(x)is not dict or set(x)!={'version','stage','tree','suiteSha256','exit','tests','counts'} or type(x['version'])is not int or x['version']!=1 or x['stage']!=stage or x['tree']!=tree or x['suiteSha256']!=suite:raise ValueError('identity mismatch')
 tests=x['tests']
 if type(tests)is not dict or set(tests)!=set(expected_ids) or any(type(v)is not str or v not in STATES for v in tests.values()):raise ValueError('roster or state mismatch')
 totals={s:sum(v==s for v in tests.values()) for s in sorted(STATES)}
 if type(x['counts'])is not dict or any(type(v)is not int for v in x['counts'].values()) or x['counts']!=totals:raise ValueError('contradictory totals')
 state='fail' if totals['fail'] else 'skip' if totals['skip'] else 'pass'
 if type(x['exit']) is not int or x['exit']!={'pass':0,'fail':1,'skip':2}[state]:raise ValueError('contradictory process exit')
 return {'state':state,'exit':x['exit'],'counts':totals,'sha256':hashlib.sha256(raw).hexdigest()}
def validate_attempts(raws,expected_ids,tree,suite,stage):
 if type(raws) not in (list,tuple) or not 1<=len(raws)<=4:raise ValueError('attempt cap')
 records=[validate_attempt(raw,expected_ids,tree,suite,stage) for raw in raws]
 return {'states':[r['state'] for r in records],'first':records[0],'final':records[-1],'attempts':records}
