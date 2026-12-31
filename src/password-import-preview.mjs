// Native validation helper only; deliberately no import/store/CLI integration.
// Preview emits counts, never URL, username, password, file contents or hashes.
const MAX_BYTES=1024*1024, MAX_ROWS=1000;
function parse(text){
 if(typeof text!=='string'||Buffer.byteLength(text)>MAX_BYTES)throw Error('invalid_csv');
 const rows=[];let row=[],field='',quoted=false,closed=false;
 const push=()=>{row.push(field);field='';closed=false;};
 const line=()=>{push();rows.push(row);row=[];if(rows.length>MAX_ROWS+1)throw Error('too_many_rows');};
 for(let i=0;i<text.length;i++){
  const c=text[i];
  if(quoted){if(c==='"'){if(text[i+1]==='"'){field+='"';i++;}else{quoted=false;closed=true;}}else field+=c;continue;}
  if(c===','){push();continue;}
  if(c==='\r'||c==='\n'){if(c==='\r'&&text[i+1]==='\n')i++;line();continue;}
  if(closed)throw Error('invalid_csv');
  if(c==='"'){if(field)throw Error('invalid_csv');quoted=true;continue;}
  field+=c;
 }
 if(quoted)throw Error('invalid_csv');
 if(field||row.length||closed)line();
 return rows;
}
function httpsOrigin(value){
 if(!/^https:\/\/[^/?#]+/i.test(value)||/[\s\\\u0000-\u001f\u007f]/u.test(value))return null;
 try{const url=new URL(value);if(url.username||url.password||url.protocol!=='https:'||!url.hostname||/%|@|\*/.test(value.match(/^https:\/\/([^/?#]+)/i)[1]))return null;return url.origin;}catch{return null;}
}
/** Existing key matches must be supplied by the trusted local owner; no
 * actual store reads or password import are provided by this module. */
export function previewPasswordCsv(text,{existing=[]}={}){
 const empty={accepted:0,invalid:0,duplicates:0,collisions:0,rows:0};
 try{
  if(!Array.isArray(existing)||existing.length>MAX_ROWS||existing.some(r=>typeof r?.origin!=='string'||typeof r?.username!=='string'))throw Error('invalid_existing_index');
  const rows=parse(typeof text==='string'?text.replace(/^\uFEFF/,''):text);
  const header=rows.shift();if(!header||new Set(header).size!==header.length||!['name','url','username','password'].every(k=>header.includes(k))||header.some(k=>!['name','url','username','password','note'].includes(k)))throw Error('invalid_header');
  const idx=Object.fromEntries(header.map((v,i)=>[v,i]));
  const keys=new Set(existing.map(r=>JSON.stringify([r.origin,r.username])));
  const seen=new Set();const counts={...empty,rows:rows.length};
  for(const row of rows){
   if(row.length!==header.length){counts.invalid++;continue;}
   const origin=httpsOrigin(row[idx.url]),u=row[idx.username],p=row[idx.password];
   if(!origin||!u||!p||u.length>512||p.length>8192||/[\u0000]/.test(u+p)){counts.invalid++;continue;}
   const key=JSON.stringify([origin,u]);
   if(seen.has(key)){counts.duplicates++;continue;}seen.add(key);
   if(keys.has(key)){counts.collisions++;continue;}
   counts.accepted++;
  }
  return {ok:true,mode:'preview-only',importEnabled:false,...counts};
 }catch{return {ok:false,code:'invalid_csv',mode:'preview-only',importEnabled:false,...empty};}
}
