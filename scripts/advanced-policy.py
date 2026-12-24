"""Opt-in review sidecar for explicit offline inventory and authorized declarations."""
import argparse,json,pathlib,runpy,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
P=runpy.run_path(str(ROOT/'scripts/xxl/policy_evidence.py'))
M=runpy.run_path(str(ROOT/'scripts/xxl/inventory_model.py'))
# Reuse scanner-owned admission and exclusive-output policy; no target
# imports or execution, this loads only trusted local scanner modules.
A=runpy.run_path(str(ROOT/'scripts/advanced-inventory.py'))
def read(p,limit):
 return A['D']['strict'](A['read_bounded_file'](p,limit))
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--inventory',type=pathlib.Path,required=True);ap.add_argument('--declarations',type=pathlib.Path,required=True);ap.add_argument('--output',type=pathlib.Path,required=True);ap.add_argument('--local',action='store_true');a=ap.parse_args()
 try:
  i=read(a.inventory,16*1024*1024);d=read(a.declarations,1024*1024)
  if type(i)is dict and i.get('kind')=='quantumsafe-native-cbom':i=M['read_cbom'](i)['inventory']
  x=P['policy_declarations'](i,d,restricted=not a.local,model_api=M)
  A['output'](a.output,x)
  return 0 if i['status']=='complete' else 2
 except (OSError,ValueError,TypeError,KeyError,AttributeError,UnicodeError,RecursionError,OverflowError):sys.stderr.write('invalid or unusable policy evidence request\n');return 1
if __name__=='__main__':raise SystemExit(main())
