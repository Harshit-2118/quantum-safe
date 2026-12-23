"""Original deterministic development-only fixture generator; no fixture execution."""
import json
from pathlib import Path
URL="'https://owner:REL_DEV_CANARY@example.invalid/?query=REL_DEV_CANARY'"
H="import requests as r\ndef fetch(url, flag=True):\n    return r.get(url, verify=flag)\n"
D=f"import requests\nrequests.get({URL},verify=True)\n"
cases=[]
def case(id,category,files,expected=(),forbid=False,partial=False,description="",**options):
    cases.append(dict(id=id,language="python",category=category,description=description,files=files,
      truth=[dict(provider=x[0],caller=x[1],line=x[2],column=x[3],setting=x[4],value=x[5]) for x in expected],
      forbidDisabled=forbid,partial=partial,**options))
def req(id,files,**kw):case(id,"namespace-authority",files,**kw)
def pos(prov,caller,line=2,col=1,v="disabled"):return (prov,caller,line,col,"trust-chain",v)
for i,(a,b,c) in enumerate([("app","client","net"),("service","gateway","wire"),("billing","transport","api"),("catalog","edge","relay"),("jobs","agent","core"),("search","bridge","endpoint")],1):
    # Different mini-app layouts and semantics, not parameter permutations.
    parent=a+"/__init__.py"; helper=f"{a}/{b}.py"; main=f"{a}/main.py"; leaf=f"{a}/{c}.py"
    files={parent:"",helper:H,"independent.py":D}
    expected=[pos(helper,main)]
    if i==1:
        files[main]=f"from .{b} import fetch\nfetch({URL},False)\n"
    elif i==2:
        files[main]=f"from .{b} import fetch\nfetch({URL},False)\nfetch({URL},True)\n"
        expected+=[pos(helper,main,3,1,"enabled")]
    elif i==3:
        files[parent]=f"from .{b} import fetch as forward\n"
        files[main]=f"from {a} import forward\nforward({URL},False)\n"
    elif i==4:
        files[main]=f"import {a}.{b} as gw\ngw.fetch({URL},False)\n"
        files[f"{a}/requests.py"]="def get(*a,**kw): return None\n"
    elif i==5:
        files[main]=f"from .{b} import forward\nforward({URL},flag=False)\n"
        files[helper]=f"from .{c} import fetch\ndef forward(url,*,flag=True):\n    return fetch(url,flag)\n"
        files[leaf]=H; expected=[pos(leaf,main)]
    else:
        files[main]=f"from .{b} import fetch\n'🧪';fetch({URL},False)\n".replace("\n","\r\n")
        expected=[pos(helper,main,2,6)]
    req(f"RAP{i:02}",files,expected=expected,description=["package client","opposite same-site policies","package public alias","absolute qualified with sibling provider lookalike","forwarded keyword-only policy","CRLF UTF-16 call point"][i-1])
def negative(id,entry,other,desc,partial=True,**kwargs):
    req(id,{"pkg/__init__.py":"","pkg/main.py":entry,"independent.py":D,**other},forbid=True,partial=partial,description=desc,**kwargs)
negative("RNA01",f"from .helper import fetch\nfetch({URL},False)\n",{},"missing relative dependency")
negative("RNA02",f"from ...helper import fetch\nfetch({URL},False)\n",{"helper.py":H},"relative root escape")
negative("RNA03",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H,"pkg/helper/__init__.py":"fetch=opaque\n"},"file/package competition")
negative("RNA04",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H,"pkg\\helper.py":"fetch=opaque\n"},"normalized duplicate")
negative("RNA05",f"from .helper import *\nfetch({URL},False)\n",{"pkg/helper.py":H},"wildcard unsupported")
negative("RNA06",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H+"fetch=replacement()\n"},"effectful exported replacement")
negative("RNA07",f"import pkg.helper\npkg.helper.fetch=replacement\npkg.helper.fetch({URL},False)\n",{"pkg/helper.py":H},"qualified namespace write")
negative("RNA08",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H.replace("def fetch","@wrap\ndef fetch")},"decoration")
negative("RNA09",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H+"def poison(x=opaque(r)):\n    pass\n"},"definition-time provider escape")
negative("RNA10",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":"from .main import unrelated\n"+H},"import cycle")
negative("RNA11",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H,"requests.py":"def get(*a,**kw): return None\n"},"project-wide provider lookalike")
negative("RNA12",f"from .HELPER import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H},"case-sensitive import")
negative("RNA13",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":H+"__name__='__main__'\nif __name__ == '__main__':\n    fetch=opaque\n"},"special-module rebinding")
negative("RNA14",f"from .bad import x\nfrom .helper import fetch\nfetch({URL},False)\n",{"pkg/bad.py":"opaque()\n","pkg/helper.py":H+"fetch=replacement()\n"},"repeated identical error cannot resurrect exports")
negative("RNA15",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":"def invalid(:\n"},"partially parsed graph")
negative("RNA16",f"from .helper import fetch\nfetch({URL},False)\n",{"pkg/helper.py":"if flag:\n    from .leaf import fetch\n","pkg/leaf.py":H},"conditional initializer")
negative("RNA17",f"fetch({URL},False)\nfrom .helper import fetch\n",{"pkg/helper.py":H},"import after use",partial=False)
negative("RNA18",f"from .helper import fetch\nfetch({URL},False)\n",{},"skipped relative dependency",skipped=["pkg/helper.py"])
req("RNA19",{"pkg/main.py":f"from .helper import fetch\nfetch({URL},False)\n","pkg/helper.py":H},
    description="namespace-only relative link authority policy control",namespacePolicy=True)
req("RNA20",{"pkg/main.py":f"from .helper import fetch\nfetch({URL},False)\n","pkg/helper.py":H,"pkg.py":"unrelated=1\n"},
    forbid=True,partial=True,description="namespace parent vs concrete module")
case("RAD01","admission",{"00.py":D,**{f"z{i:03}.py":"x=0\n" for i in range(70)}},partial=True,description="admitted raw above project graph cap preserves direct",retainDirect="00.py")
case("RAD02","admission",{"00.py":D,"bad-name.py":D},partial=True,description="invalid import identifier cannot stop unrelated direct",retainDirect="00.py")
case("RAD03","admission",{"00.py":D,"../unsafe.py":H,"C:/unsafe.py":H,"//host/share/unsafe.py":H},partial=True,description="hostile labels cannot stop unrelated admitted direct",retainDirect="00.py")
case("RAD04","admission",{"00.py":D,"opaque.py":"x = 'é' * 3\n"+"#"+("é"*270000)},partial=True,description="oversized byte input preserves unrelated direct",retainDirect="00.py")
case("RAD05","admission",{"a.py":f"from helper import fetch\nfetch({URL},False)\n","helper.py":H,"broken.py":"def broken(:\n"},expected=[pos("helper.py","a.py")],partial=True,description="bad disconnected syntax retains valid cross-file call")
case("RAD06","admission",{"a.py":f"from helper import fetch\nfetch({URL},False)\n","helper.py":H},expected=[pos("helper.py","a.py")],description="valid graph stable under input permutation",reverse=True)
if __name__ == "__main__":
    print(json.dumps(cases,ensure_ascii=False,indent=2))
