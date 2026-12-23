// Supplemental post-discovery paired controls; source strings remain inert parser data.
import {fileURLToPath} from "node:url";
globalThis.__dirname=fileURLToPath(new URL("../src/lib/",import.meta.url));
const {scanText}=await import("../src/lib/scanner.ts");
const {annotatePython}=await import("../src/lib/python-source-context.ts");
const python=process.argv[2];
if(!python)throw Error("explicit Python interpreter required");
const cases=[
 ["PC-NEW01","import hashlib as h\na=h.new(data=other.sha1(data), name='sha1')\n",["h.new(",0],["sha1",1],"SHA-1"],
 ["PC-NEW02","import hashlib as h\nselected='sha1'; a=h.new(data=other.sha1(data), name=selected)\n",["h.new(",0],["h.new(",0],"SHA-1"],
 ["PC-NEW03","import hashlib as h\na=h.new('sha1', data)\n",["h.new(",0],["sha1",0],"SHA-1"],
 ["PC-NEW04","import hashlib as h\na=h.new(data=other.sha1(data), name=unknown)\n",null,null,null],
 ["PC-NEW05","import hashlib as h\na=h.new('sha1', name='sha1')\n",null,null,null],
 ["PC-NEW06","import hashlib as h\na=h.new('sha'+'1',data=other.sha1(data))\n",["h.new(",0],["h.new(",0],"SHA-1"],
 ["PC-HMAC01","import hmac, hashlib\na=hmac.new(key,msg='HMAC-MD5',digestmod=hashlib.md5)\n",["hmac.new(",0],["hmac.new(",0],"HMAC-MD5"],
 ["PC-HMAC02","import hmac, hashlib\na=hmac.new(key,msg=data,digestmod=hashlib.md5)\n",["hmac.new(",0],["hmac.new(",0],"HMAC-MD5"],
 ["PC-HMAC03","import hmac\na=hmac.new(key,msg='HMAC-MD5',digestmod=unknown)\n",null,null,null],
];
function coord(source, token){
 let pos=-1;for(let i=0;i<=token[1];i++)pos=source.indexOf(token[0],pos+1);
 if(pos<0)throw Error("fixture coordinate not found");const lines=source.slice(0,pos).split("\n");return [lines.length,lines.at(-1).length+1];
}
const results=[];
for(const [id,source,anchorToken,displayToken,rule] of cases){
 const res=await annotatePython(source,python,scanText(source,"fixture.py"),"fixture.py");
 const hits=res.findings.flatMap((f,i)=>f.dataFlow?[{rule:f.rule.name,display:[f.line,f.column],anchor:res.boundSourceSites?.find(x=>x.ordinal===i+1)}]:[]);
 const rows=hits.map(x=>({rule:x.rule,display:x.display,anchor:x.anchor?[x.anchor.line,x.anchor.column]:null}));
 const expected=rule?[{rule,display:coord(source,displayToken),anchor:coord(source,anchorToken)}]:[];
 results.push({id,status:res.status==="parsed"&&JSON.stringify(rows)===JSON.stringify(expected)?"pass":"fail",expected,actual:rows,parser:res.status});
}
console.log(JSON.stringify({version:1,fidelity:"native-cpython-ast-and-node-typestrip-projection",results,summary:{pass:results.filter(r=>r.status==="pass").length,fail:results.filter(r=>r.status==="fail").length}}));
process.exitCode=results.some(r=>r.status==="fail")?1:0;
