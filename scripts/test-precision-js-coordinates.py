"""Pure coordinate-contract controls; no parser or scanner execution."""
import json,runpy
from pathlib import Path
LOC=runpy.run_path(str(Path(__file__).resolve().with_name("closure-location.py")))
normalize=LOC["normalize_position"]; pair=LOC["location_pair"]
controls=[
 ("ascii","alpha",1,3,"utf16",3),
 ("astral-codepoint","a🙂b",1,3,"codepoint",4),
 ("astral-utf8","a🙂b",1,6,"utf8-byte",4),
 ("multibyte","é漢x",1,6,"utf8-byte",3),
 ("tab","\ta",1,2,"utf16",2),
 ("crlf","x\r\n🙂a",2,2,"codepoint",3),
 ("multiline","first\nsecond\n",2,1,"utf16",1),
 ("end-column","🙂",1,3,"utf16",3),
 ("reject-mid-surrogate","a🙂b",1,3,"utf16",None),
 ("reject-mid-byte","é",1,2,"utf8-byte",None),
 ("reject-line","x",2,1,"utf16",None),
 ("reject-column","x",1,3,"utf16",None),
]
rows=[]
for id,source,line,column,encoding,want in controls:
    actual=None
    try:actual=normalize(source,line,column,encoding)["column"]
    except ValueError:pass
    assert actual==want,id
    rows.append({"id":"PRECISION-COORD-"+id,"state":"pass","fidelity":"pure-coordinate-contract"})
source="\t🙂c.createHash(\r\n  'sha256'\r\n);"
actual=pair(source,{"line":2,"column":4},{"line":1,"column":4})
assert actual["display"]=={"line":2,"column":4} and actual["anchor"]=={"line":1,"column":4} and not actual["same"]
assert actual["identityPolicy"]=="preserve-legacy-display"
rows.append({"id":"PRECISION-COORD-distinct-display-anchor","state":"pass","fidelity":"pure-coordinate-contract"})
print(json.dumps({"rows":rows,"summary":{"pass":len(rows),"fail":0,"skip":0},"nativeParserCredit":0},sort_keys=True))
