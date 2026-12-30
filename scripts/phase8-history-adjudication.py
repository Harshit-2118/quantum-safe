"""Historical nonpass reconciliation; never upgrade duplicate cases or adapters."""
import argparse,json,hashlib
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser();p.add_argument('outer',type=Path);p.add_argument('run',type=Path);p.add_argument('alternate',type=Path);p.add_argument('out',type=Path);p.add_argument('--gate-results',type=Path);a=p.parse_args()
rs=lambda p:[json.loads(v) for v in p.read_text().splitlines()]
historical={x['id']:x for x in rs(a.outer/'history/remaining.jsonl')}
actual={x['id']:x for x in rs(a.run/'history-actual.jsonl')}
assert len(historical)==73
alt={x['id']:x for x in json.loads(a.alternate.read_text())['rows']}
nodeweb={x['id']:x for x in json.loads((a.run/'nodeweb.stdout').read_text())['rows']}
assert nodeweb['19-03']['fixture']==nodeweb['19-26']['fixture']
gates={x['id']:x for x in rs(a.gate_results)} if a.gate_results else {}
out=[]
for i,h in sorted(historical.items()):
    b={'id':i,'split':'history','stratum':'phase7','endpoint':'original-residual','originalState':h['state'],'originalReason':h.get('reason')}
    if i in actual:
        v=actual[i]
        b.update(state=v['state'],reason=v['reason'],suite=v['suite'],actualExit=v['exit'],directInitialState=v['state'],directInitialReason=v['reason'],fixtureSha256=v['fixtureSha256'])
        if i in alt:
            z=alt[i];assert z['fixtureSha256']==v['fixtureSha256']
            b.update(state=z['state'],reason=z['reason'],alternateState=z['state'],alternateExit=2,alternateMode='local-require-preserving-parser-adapter',initialReasonChange='disputed-initial-parser-hook-unavailable')
        if i=='19-26':
            b.update(state='partial',reason=h['reason'],fixtureSha256=nodeweb[i]['fixture'],duplicateOf='19-03')
        b['receipt']='residual-before:'+v['suite']+':'+i
    elif i in gates:
        b.update(gates[i]);assert b['id']==i
    else:
        b.update(state='blocked',reason='await original baseline gate receipt',receipt='unavailable-in-this-pass')
    b['historicalStateChanged']=b['state']!=h['state']
    b['historicalReasonChanged']=b['reason']!=h.get('reason')
    out.append(b)
assert len(out)==73
a.out.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in out))
print(json.dumps({'historical':Counter(x['originalState'] for x in out),'actual':Counter(x['state'] for x in out),'reasonChanged':sum(x['historicalReasonChanged'] for x in out),'gateRows':len(gates)},sort_keys=True))
