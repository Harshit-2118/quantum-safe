// Closed JSON-Schema subset used by the bundled schemas; unknown keywords fail closed.
export function shape(value,schema){
 if(typeof schema==='boolean')return schema;
 if(!schema||typeof schema!=='object'||Array.isArray(schema))return false;
 const allowed=new Set(['$schema','title','type','const','enum','anyOf','oneOf','additionalProperties','required','properties','items','maxItems','minItems','uniqueItems','minimum','maximum','pattern','allOf','not','if','then','else','contains']);
 if(Object.keys(schema).some(k=>!allowed.has(k)))return false;
 const same=(a,b)=>stable(a)===stable(b);
 if('const'in schema&&!same(value,schema.const))return false;
 if(schema.enum&&!schema.enum.some(v=>same(value,v)))return false;
 if(schema.anyOf&&!schema.anyOf.some(s=>shape(value,s)))return false;
 if(schema.oneOf&&schema.oneOf.filter(s=>shape(value,s)).length!==1)return false;
 if(schema.allOf&&!schema.allOf.every(s=>shape(value,s)))return false;
 if('not'in schema&&shape(value,schema.not))return false;
 if('if'in schema){const branch=shape(value,schema.if)?schema.then:schema.else;if(branch!==undefined&&!shape(value,branch))return false;}
 if(schema.type==='object'||schema.type===undefined&&value&&typeof value==='object'&&!Array.isArray(value)&&(schema.properties||schema.required||schema.additionalProperties!==undefined)){
  if(!value||typeof value!=='object'||Array.isArray(value))return false;
  if(schema.required?.some(k=>!Object.hasOwn(value,k)))return false;
  for(const k of Object.keys(value)){if(!Object.hasOwn(schema.properties??{},k)){if(schema.additionalProperties===false)return false;}else if(!shape(value[k],schema.properties[k]))return false;}
 }else if(schema.type==='array'||schema.type===undefined&&Array.isArray(value)&&(schema.items||schema.contains||schema.maxItems!==undefined||schema.uniqueItems)){
  if(!Array.isArray(value)||schema.maxItems!==undefined&&value.length>schema.maxItems||schema.minItems!==undefined&&value.length<schema.minItems||schema.uniqueItems&&new Set(value.map(stable)).size!==value.length||schema.items&&value.some(v=>!shape(v,schema.items))||schema.contains&&!value.some(v=>shape(v,schema.contains)))return false;
 }else if(schema.type==='integer'){if(!Number.isSafeInteger(value)||schema.minimum!==undefined&&value<schema.minimum||schema.maximum!==undefined&&value>schema.maximum)return false;}
 else if(schema.type==='string'){if(typeof value!=='string'||schema.pattern&&!new RegExp(schema.pattern,'u').test(value))return false;}
 else if(schema.type==='null'){if(value!==null)return false;}
 else if(schema.type==='boolean'){if(typeof value!=='boolean')return false;}
 else if(schema.type!==undefined)return false;
 return true;
}
function stable(v){if(v===null||typeof v!=='object')return JSON.stringify(v);if(Array.isArray(v))return '['+v.map(stable).join(',')+']';return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+stable(v[k])).join(',')+'}';}
export function strictViewerJson(raw){
 if(typeof raw!=='string'||raw.length>16*1024*1024)throw Error('report budget');let i=0,tokens=0;
 const ws=()=>{while(i<raw.length&&/[ \t\r\n]/.test(raw[i]))i++;};
 const string=()=>{const start=i++;while(i<raw.length){const ch=raw[i++];if(ch==='\\'){i++;continue;}if(ch==='"')return JSON.parse(raw.slice(start,i));}throw Error('invalid string');};
 function value(depth){
  if(depth>64||++tokens>2000000)throw Error('report nesting/budget');ws();const ch=raw[i];
  if(ch==='"'){string();return;}
  if(ch==='{'){i++;ws();const seen=new Set();if(raw[i]==='}'){i++;return;}for(;;){ws();if(raw[i]!=='"')throw Error('invalid key');const k=string();if(seen.has(k))throw Error('duplicate member');seen.add(k);ws();if(raw[i++]!==':')throw Error('invalid object');value(depth+1);ws();const c=raw[i++];if(c==='}')return;if(c!==',')throw Error('invalid object');}}
  if(ch==='['){i++;ws();if(raw[i]===']'){i++;return;}for(;;){value(depth+1);ws();const c=raw[i++];if(c===']')return;if(c!==',')throw Error('invalid array');}}
  const start=i;while(i<raw.length&&!/[ \t\r\n,}\]]/.test(raw[i]))i++;if(i===start)throw Error('invalid token');
 }
 value(0);ws();if(i!==raw.length)throw Error('trailing content');return JSON.parse(raw);
}
export function restrictedCbom(inv,reader,invSchema,cbomSchema){
 const x=structuredClone(reader.readAdvancedInventory(inv,v=>shape(v,invSchema)));x.disclosure='restricted';x.sourceIdentity=null;
 for(const c of x.components){if(Object.hasOwn(c,'position'))c.position=null;if(c.kind==='service')c.ordinal=null;}
 return reader.readNativeCbom({version:1,kind:'quantumsafe-native-cbom',inventory:x,interop:{cycloneDX:'not-claimed',unmapped:['external-standard-schema','runtime-provider-version','deployed-protection']}},v=>shape(v,cbomSchema),v=>shape(v,invSchema));
}
export function startAdvancedViewer(doc,win,reader,invSchema,cbomSchema){
 const by=id=>doc.getElementById(id),file=by('file'),status=by('status'),section=by('report'),summary=by('summary'),tbody=by('rows'),filter=by('filter');
 let current=null,generation=0,zoom=100;
 const clear=(message='No inventory loaded.')=>{generation++;current=null;section.hidden=true;tbody.replaceChildren();summary.textContent='';filter.value='all';status.textContent=message;};
 const render=()=>{tbody.replaceChildren();if(!current)return;const rows=current.components.filter(r=>r.kind==='operation'&&(filter.value==='all'||r.evidence===filter.value));for(const r of rows.slice(0,2000)){const tr=doc.createElement('tr');for(const value of [r.family+(r.parameter?' / '+r.parameter:''),r.operation,r.provider,r.evidence,r.reason??'not assessed at runtime']){const td=doc.createElement('td');td.textContent=value;tr.appendChild(td);}tbody.appendChild(tr);}status.textContent=rows.length>2000?'Showing first 2,000 of '+rows.length+' matching operations.':'Showing '+rows.length+' inventory records.';};
 file.addEventListener('change',async()=>{clear('Loading inventory…');const token=generation;const f=file.files?.[0];if(!f){clear();return;}try{if(f.size>16*1024*1024)throw Error('size');const data=strictViewerJson(await f.text());if(token!==generation)return;current=data?.kind==='quantumsafe-native-cbom'?reader.readNativeCbom(data,v=>shape(v,cbomSchema),v=>shape(v,invSchema)).inventory:reader.readAdvancedInventory(data,v=>shape(v,invSchema));section.hidden=false;summary.textContent=current.status+' • '+current.coverage.length+' admitted records • '+current.components.length+' components • '+current.relationships.length+' relationships. Human review pending.';render();}catch{if(token===generation)clear('Invalid or unsupported inventory. No report loaded.');}});
 by('clear').addEventListener('click',()=>{file.value='';clear();});filter.addEventListener('change',render);
 const adjust=d=>{zoom=Math.min(200,Math.max(80,zoom+d));doc.documentElement.style.setProperty('--scale',String(zoom/100));};
 by('zoom-out').addEventListener('click',()=>adjust(-10));by('zoom-in').addEventListener('click',()=>adjust(10));
 by('download').addEventListener('click',()=>{if(!current)return;try{const data=restrictedCbom(current,reader,invSchema,cbomSchema);const uri=win.URL.createObjectURL(new Blob([stable(data)+'\n'],{type:'application/json'}));try{const a=doc.createElement('a');a.href=uri;a.download='quantumsafe-restricted-cbom.json';a.click();}finally{setTimeout(()=>win.URL.revokeObjectURL(uri),0);}}catch{status.textContent='Restricted export unavailable.';}});
 const copy=by('copy-summary');
 if(copy)copy.addEventListener('click',async()=>{if(!current)return;const token=generation;try{
  const x=restrictedCbom(current,reader,invSchema,cbomSchema).inventory;
  const operations=x.components.filter(c=>c.kind==='operation').length;
  const text='QuantumSafe source inventory: '+x.status+'; '+x.coverage.length+' admitted records; '+operations+' operations. Human review pending; deployment evidence not collected.';
  if(!win.navigator?.clipboard?.writeText)throw Error('clipboard unavailable');
  await win.navigator.clipboard.writeText(text);if(token===generation)status.textContent='Restricted summary copied.';
 }catch{if(token===generation)status.textContent='Clipboard unavailable. No summary copied.';}});
 clear();
}
