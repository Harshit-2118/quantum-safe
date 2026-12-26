"""Isolated tests of the exact shipped advanced output function, no scan/probe.
Compile only selected trusted scanner writer/canonical/guard definitions; never
import advanced-inventory.main or any evaluation/discovery entrypoint.
"""
import argparse,ast,hashlib,json,os,re,secrets,stat,tempfile
from pathlib import Path
def sha(data):return hashlib.sha256(data).hexdigest()
def selected(path,names):
 source=path.read_text(encoding='utf-8');tree=ast.parse(source)
 nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name in names]
 assert {n.name for n in nodes}==set(names)
 return ast.Module(body=nodes,type_ignores=[]),{n.name:sha(ast.get_source_segment(source,n).encode()) for n in nodes}
class Proxy:
 def __init__(self,**overrides):self.__dict__.update(overrides)
 def __getattr__(self,n):return getattr(os,n)
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',required=True,type=Path);p.add_argument('--phase',choices=('baseline','candidate'),required=True);a=p.parse_args()
 root=a.root.resolve();file=root/'scripts/advanced-inventory.py';model=root/'scripts/xxl/inventory_model.py'
 # Only known writer definitions and exact model require/canonical helpers.
 m,mhash=selected(model,['canonical','require']);env={'json':json}
 exec(compile(m,'model-helpers','exec'),env)
 w,whash=selected(file,['excluded','output']);doc=ast.parse(file.read_text(encoding='utf-8'))
 reserved=next(ast.literal_eval(n.value) for n in doc.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=='RESERVED')
 scope={'os':os,'re':re,'stat':stat,'secrets':secrets,'ROOT':root,'RESERVED':reserved,'require':env['require'],'M':{'canonical':env['canonical']}}
 exec(compile(w,'writer-only','exec'),scope);output=scope['output']
 results=[]
 def test(id,fn):
  try:results.append({'id':id,'status':'pass','observed':fn()})
  except Exception as exc:results.append({'id':id,'status':'fail','reason':type(exc).__name__})
 data={'format':'inert-writer-test','n':7,'detail':'no scan'}
 expected=(env['canonical'](data)+'\n').encode()
 with tempfile.TemporaryDirectory(prefix='phase1-python-writer-') as temp:
  base=Path(temp)
  def create():
   dest=base/'new.json';output(dest,data);assert dest.read_bytes()==expected
   assert (dest.stat().st_mode&0o777)==0o600
   try:output(dest,{'different':True})
   except (OSError,ValueError):pass
   else:raise AssertionError('create-only violated')
   assert dest.read_bytes()==expected
   return {'mode':dest.stat().st_mode&0o777,'complete':True,'createOnly':True}
  def interrupted():
   dest=base/'interrupted.json';calls=[]
   if a.phase=='baseline':
    class Interruption:
     def __init__(self,fd):self.fd=fd
     def __enter__(self):return self
     def write(self,blob):
      calls.append('write');os.write(self.fd,blob[:3]);raise OSError('deterministic injected write failure')
     def __exit__(self,*_):os.close(self.fd)
    scope['os']=Proxy(fdopen=lambda fd,*args:Interruption(fd))
   else:
    def interrupted_write(fd,blob):
     calls.append('write')
     if len(calls)==1:return os.write(fd,blob[:3])
     raise OSError('deterministic injected write failure')
    scope['os']=Proxy(write=interrupted_write)
   try:
    try:output(dest,data)
    except (OSError,ValueError):pass
    else:raise AssertionError('expected simulated interruption')
   finally:scope['os']=os
   visible=dest.exists()
   if a.phase=='baseline':assert visible and dest.read_bytes()==expected[:3]
   else:assert not visible and sorted(x.name for x in base.iterdir())==['new.json']
   return{'injectedOnly':True,'visiblePartial':visible,'bytesVisible':dest.stat().st_size if visible else 0,'calls':len(calls),'ownedTempArtifactsRemaining':0 if not visible else None}
  test('python-create-only',create);test('python-interrupted-publication',interrupted)
  if a.phase=='candidate':
   def collision():
    # Candidate token naming is fixed and names are selected only inside owned sandbox.
    old=secrets.token_hex;tokens=iter(['a'*32,'b'*32]);scope['secrets']=type('Fixed',(),{'token_hex':staticmethod(lambda _:next(tokens))})
    sentinel=base/'.qs-private-{}-output.tmp'.format('a'*32);sentinel.write_bytes(b'inert collision')
    dest=base/'collision.json'
    try:output(dest,data)
    finally:scope['secrets']=secrets
    assert dest.read_bytes()==expected and sentinel.read_bytes()==b'inert collision'
    assert not (base/'.qs-private-{}-output.tmp'.format('b'*32)).exists()
    return {'sentinelSurvived':True,'complete':True,'createdTempRemoved':True}
   test('python-collision',collision)
   def same_temporary_name():
    tokens=iter(['c'*32,'d'*32]);scope['secrets']=type('Fixed',(),{'token_hex':staticmethod(lambda _:next(tokens))})
    dest=base/'.qs-private-{}-output.tmp'.format('c'*32)
    try:output(dest,data)
    finally:scope['secrets']=secrets
    assert dest.read_bytes()==expected and not (base/'.qs-private-{}-output.tmp'.format('d'*32)).exists()
    return {'firstTokenTargetWasSkipped':True,'complete':True}
   test('python-temp-target-name',same_temporary_name)
   def modified_temp_mode():
    target=base/'modified-mode.json';prior=sorted(x.name for x in base.iterdir())
    injected=False
    def tampered_stat(path,*args,**kwargs):
     nonlocal injected
     if not injected and isinstance(path,str) and path.startswith('.qs-private-'):
      injected=True
      os.chmod(path,0o644,dir_fd=kwargs.get('dir_fd'))
     return os.stat(path,*args,**kwargs)
    scope['os']=Proxy(stat=tampered_stat,supports_dir_fd=os.supports_dir_fd|{tampered_stat},supports_follow_symlinks=os.supports_follow_symlinks|{tampered_stat})
    try:
     try:output(target,data)
     except (OSError,ValueError):pass
     else:raise AssertionError('nonprivate modified temp published')
    finally:scope['os']=os
    assert injected and not target.exists() and sorted(x.name for x in base.iterdir())==prior
    return {'injectedModeWideningRefused':True,'targetAbsent':True,'newTempsRemaining':0}
   test('python-prepublish-mode',modified_temp_mode)
   def link_failure():
    target=base/'link-fail.json';prior=sorted(x.name for x in base.iterdir())
    def refused_link(*args,**kwargs):raise OSError('injected exclusive publication failure')
    scope['os']=Proxy(link=refused_link,supports_dir_fd=os.supports_dir_fd|{refused_link},supports_follow_symlinks=os.supports_follow_symlinks|{refused_link})
    try:
     try:output(target,data)
     except OSError:pass
     else:raise AssertionError('expected failure')
    finally:scope['os']=os
    assert not target.exists() and sorted(x.name for x in base.iterdir())==prior
    return {'injectedOnly':True,'outputAbsent':True,'newTempsRemaining':0}
   test('python-link-failure',link_failure)
   def close_failure():
    target=base/'close-fail.json';prior=sorted(x.name for x in base.iterdir())
    def refused_close(fd):
     info=os.fstat(fd);os.close(fd)
     if stat.S_ISREG(info.st_mode):raise OSError('injected file close failure')
    scope['os']=Proxy(close=refused_close)
    try:
     try:output(target,data)
     except OSError:pass
     else:raise AssertionError('expected failure')
    finally:scope['os']=os
    assert not target.exists() and sorted(x.name for x in base.iterdir())==prior
    return {'injectedOnly':True,'outputAbsent':True,'newTempsRemaining':0}
   test('python-close-failure',close_failure)
   def linked_parent():
    real=base/'real';real.mkdir(mode=0o700);link=base/'alias';link.symlink_to(real,target_is_directory=True)
    try:output(link/'refused.json',data)
    except (OSError,ValueError):pass
    else:raise AssertionError('linked parent allowed')
    assert not list(real.iterdir());return {'refused':True,'targetUnchanged':True}
   test('python-linked-parent',linked_parent)
   def policy_consumer():
    policy=(root/'scripts/advanced-policy.py').read_text(encoding='utf-8')
    tree=ast.parse(policy)
    assert any(isinstance(n,ast.Call) and isinstance(n.func,ast.Subscript) and isinstance(n.func.value,ast.Name) and n.func.value.id=='A' and isinstance(n.func.slice,ast.Constant) and n.func.slice.value=='output' for n in ast.walk(tree))
    assert 'advanced-inventory.py' in policy
    return {'staticConsumer':True,'consumerSha256':sha(policy.encode()),'noMainImport':True}
   test('python-policy-shared-output',policy_consumer)
 print(json.dumps({'phase':a.phase,'scope':'exact isolated function / real disposable POSIX filesystem, injected write failure','writerDefinitionsSha256':whash,'modelHelpersSha256':mhash,'tests':results},sort_keys=True))
 return int(any(x['status']=='fail' for x in results))
if __name__=='__main__':raise SystemExit(main())
