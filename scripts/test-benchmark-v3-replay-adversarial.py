import copy,hashlib,importlib.util,json,pathlib,tempfile
s=importlib.util.spec_from_file_location('replay',pathlib.Path(__file__).with_name('benchmark-v3-replay.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp); paths={k:root/k for k in ['manifest','split','labels','coverage','base','final','out']};paths['out'].mkdir()
 digest=hashlib.sha256(b'f()\n').hexdigest();f={'id':'R','repo':'repo','path':'a.py','sha256':digest,'length':4,'language':'python','split':'repair','role':'source','status':'parsed','reasons':[],'parserParsed':True,'observations':1}
 manifest=[{'id':'R','repo':'repo','path':'a.py','sha256':digest,'role':'source'}];split=[{'id':'R','repo':'repo','sha256':digest,'split':'repair'}];
 def w(k,v):paths[k].write_text(json.dumps(v))
 w('manifest',manifest);w('split',split)
 rec={'version':1,'split':'repair','mode':'isolated','manifestSha256':m.sha(paths['manifest']),'splitSha256':m.sha(paths['split']),'files':[f],'predictions':[{'id':'P','file':'R','raw':{'ordinal':1,'coordinateSystem':'one-based-utf16','line':1,'column':1,'anchorLine':None,'anchorColumn':None}}]}
 def reset():
  w('labels',{'id':'L','file':'R'});w('coverage',{'file':'R','zeroTargetReason':'synthetic'});w('base',rec);w('final',rec)
 def run():return m.combine(manifest=paths['manifest'],labels=paths['labels'],split_map=paths['split'],coverage=paths['coverage'],split='repair',base=paths['base'],final=paths['final'],destination=paths['out'],mode='isolated')
 reset();print('valid',run()['files'])
 mutations={
  'duplicate-json': lambda:paths['coverage'].write_text('{"file":"R","file":"R","zeroTargetReason":"x"}'),
  'contradictory-status':lambda r:r['files'][0].update(parserParsed=False),
  'dropped-observation':lambda r:r['predictions'].clear(),
  'missing-coordinate-system':lambda r:r['predictions'][0]['raw'].pop('coordinateSystem'),
  'forged-ordinal':lambda r:r['predictions'][0]['raw'].update(ordinal=2),
  'duplicate-prediction':lambda r:r['predictions'].append(copy.deepcopy(r['predictions'][0])),
  'wrong-mode':lambda r:r.update(mode='project'),
  'wrong-manifest':lambda r:r.update(manifestSha256='0'*64),
  'wrong-source-identity':lambda r:r['files'][0].update(sha256='0'*64),
  'negative-observations':lambda r:r['files'][0].update(observations=-1),
 }
 for k,fn in mutations.items():
  reset();altered=copy.deepcopy(rec)
  if k=='duplicate-json':fn()
  else:fn(altered);w('final',altered)
  try:run()
  except (ValueError,TypeError,KeyError) as e:print(k,'REJECTED',str(e))
  else:raise AssertionError(k)
