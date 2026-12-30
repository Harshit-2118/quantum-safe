"""Verify original local browser gate reports unavailable tooling without false passes."""
import argparse,json,pathlib,shutil,subprocess,sys
p=argparse.ArgumentParser();p.add_argument('root');a=p.parse_args();root=pathlib.Path(a.root).resolve()
run=lambda c:subprocess.run(c,cwd=root,capture_output=True,text=True,timeout=30)
node=shutil.which('node');r=run([node,'scripts/test-review-desk-browser.mjs'])
rows=json.loads(r.stdout)['results']; ids={r['id'] for r in rows}
expected={'browser-file-local','browser-restricted','browser-320','browser-zoom','browser-keyboard','browser-reset','browser-parity'}
chromium=shutil.which('chromium')
chromium_exit=run([chromium,'--version']).returncode if chromium else None
ok=r.returncode==2 and ids==expected and len(rows)==7 and all(x['status']=='skip' and x.get('detail') in {'local Playwright package unavailable','local Chromium executable unavailable'} for x in rows)
print(json.dumps({'id':'40-04','expected':'unavailable browser stack explicitly skips every original browser assertion, not treated as a pass','observed':{'originalExit':r.returncode,'skipCount':sum(x['status']=='skip' for x in rows),'actualChromiumVersionExit':chromium_exit,'unavailableReason':sorted({x.get('detail') for x in rows})},'state':'pass' if ok else 'fail'}))
sys.exit(0 if ok else 1)
