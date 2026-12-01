"use strict";
// Strict JSON parser that preserves number text (big integers, 1.0, 1e5) and avoids prototype pitfalls (null-prototype objects).
class JNum{constructor(raw){this.raw=raw}}
const jparse=text=>{let i=0;const n=text.length,STR=/"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y,NUM=/-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const err=m=>{const pre=text.slice(0,i);throw Error(m+' (line '+pre.split('\n').length+', column '+(i-pre.lastIndexOf('\n'))+')')};
const ws=()=>{while(i<n&&' \n\r\t'.includes(text[i]))i++};
const str=()=>{STR.lastIndex=i;const m=STR.exec(text);if(!m)err('Invalid or unterminated string');i+=m[0].length;return JSON.parse(m[0])};
const val=d=>{if(d>200)err('Nesting deeper than 200 levels');ws();if(i>=n)err('Unexpected end of input');const c=text[i];
if(c==='{'){i++;const o=Object.create(null);ws();if(text[i]==='}'){i++;return o}for(;;){ws();if(text[i]!=='"')err('Expected a string key');const k=str();ws();if(text[i]!==':')err('Expected ":"');i++;o[k]=val(d+1);ws();if(text[i]===','){i++;continue}if(text[i]==='}'){i++;return o}err('Expected "," or "}"')}}
if(c==='['){i++;const a=[];ws();if(text[i]===']'){i++;return a}for(;;){a.push(val(d+1));ws();if(text[i]===','){i++;continue}if(text[i]===']'){i++;return a}err('Expected "," or "]"')}}
if(c==='"')return str();
for(const[w,v]of[['true',true],['false',false],['null',null]])if(text.startsWith(w,i)){i+=w.length;return v}
NUM.lastIndex=i;const m=NUM.exec(text);if(m){i+=m[0].length;return String(Number(m[0]))===m[0]?Number(m[0]):new JNum(m[0])}
err('Unexpected character '+JSON.stringify(c))};
const v=val(0);ws();if(i<n)err('Unexpected data after the JSON value');return v};
const jstr=(v,ind,pad='')=>{if(v instanceof JNum)return v.raw;if(v===null||typeof v!=='object')return JSON.stringify(v);const nl=ind?'\n':'',inner=ind?pad+ind:'',end=ind?pad:'';
if(Array.isArray(v))return v.length?'['+nl+v.map(x=>inner+jstr(x,ind,inner)).join(','+nl)+nl+end+']':'[]';
const ks=Object.keys(v);return ks.length?'{'+nl+ks.map(k=>inner+JSON.stringify(k)+(ind?': ':':')+jstr(v[k],ind,inner)).join(','+nl)+nl+end+'}':'{}'};
const jsort=v=>{if(Array.isArray(v))return v.map(jsort);if(v&&typeof v==='object'&&!(v instanceof JNum)){const o=Object.create(null);Object.keys(v).sort().forEach(k=>{o[k]=jsort(v[k])});return o}return v};
const jkind=v=>v===null?'null':v instanceof JNum?'number':Array.isArray(v)?'array':typeof v;
const jscalar=v=>v instanceof JNum?v.raw:typeof v==='number'?String(v):JSON.stringify(v);
const jdiff=(a,b,path='')=>{const ka=jkind(a),kb=jkind(b),P=path||'(root)';if(ka!==kb)return['~ '+P+': '+jstr(a)+' -> '+jstr(b)];const out=[];
if(ka==='array'){for(let i=0;i<Math.max(a.length,b.length);i++){const p=path+'['+i+']';if(i>=a.length)out.push('+ '+p+': '+jstr(b[i]));else if(i>=b.length)out.push('- '+p+': '+jstr(a[i]));else out.push(...jdiff(a[i],b[i],p))}return out}
if(ka==='object'){for(const k of uniq([...Object.keys(a),...Object.keys(b)])){const p=path?path+'.'+k:k,ia=Object.hasOwn(a,k),ib=Object.hasOwn(b,k);if(!ia)out.push('+ '+p+': '+jstr(b[k]));else if(!ib)out.push('- '+p+': '+jstr(a[k]));else out.push(...jdiff(a[k],b[k],p))}return out}
return jscalar(a)===jscalar(b)?[]:['~ '+P+': '+jstr(a)+' -> '+jstr(b)]};
// JSONPath subset: $  .key  ['key']  [n]  [*]  .*  ..key  ..*   (no filters or slices)
const jpTokens=p=>{const t=[];let i=0;p=p.trim();if(p[0]==='$')i=1;while(i<p.length){const r=p.slice(i);
if(r.startsWith('..')){i+=2;if(p[i]==='*'){t.push({d:1,w:1});i++}else{const m=/^[^.[\s*]+/.exec(p.slice(i));if(!m)throw Error('Expected a name after ".." at position '+i);t.push({d:1,k:m[0]});i+=m[0].length}}
else if(p[i]==='.'){i++;if(p[i]==='*'){t.push({w:1});i++}else{const m=/^[^.[\s]+/.exec(p.slice(i));if(!m)throw Error('Expected a name after "." at position '+i);t.push({k:m[0]});i+=m[0].length}}
else if(p[i]==='['){const j=p.indexOf(']',i);if(j<0)throw Error('Missing "]"');const s=p.slice(i+1,j).trim();i=j+1;if(s==='*')t.push({w:1});else if(/^\d+$/.test(s))t.push({k:+s,idx:1});else if(/^(['"]).*\1$/.test(s))t.push({k:s.slice(1,-1)});else throw Error('Unsupported bracket expression ['+s+'] (supported: [n], [*], ["key"])')}
else if(!t.length&&i===0){const m=/^[^.[\s]+/.exec(r);t.push({k:m[0]});i+=m[0].length}
else throw Error('Unexpected character '+JSON.stringify(p[i])+' at position '+i)}return t};
const jpEval=(root,toks)=>{let cur=[{p:'$',v:root}];const kids=n=>jkind(n.v)==='array'?n.v.map((v,i)=>({p:n.p+'['+i+']',v})):jkind(n.v)==='object'?Object.keys(n.v).map(k=>({p:n.p+'['+JSON.stringify(k)+']',v:n.v[k]})):[],desc=n=>[n,...kids(n).flatMap(desc)];
for(const t of toks){const base=t.d?cur.flatMap(desc):cur,nx=[];for(const n of base){const k=jkind(n.v);
if(t.w)nx.push(...kids(n));else if(t.idx||(typeof t.k==='string'&&k==='array'&&/^\d+$/.test(t.k))){const ix=+t.k;if(k==='array'&&ix<n.v.length)nx.push({p:n.p+'['+ix+']',v:n.v[ix]})}
else if(k==='object'&&Object.hasOwn(n.v,t.k))nx.push({p:n.p+'['+JSON.stringify(t.k)+']',v:n.v[t.k]})}
cur=nx;if(cur.length>10000)throw Error('More than 10,000 matches; narrow the path')}return cur};
const JMODES=[{v:'format2',l:'Format (2 spaces)'},{v:'format4',l:'Format (4 spaces)'},{v:'minify',l:'Minify'},{v:'sort',l:'Format with keys sorted'}];
add('json','api','JSON Formatter / Minifier','Validate JSON, then pretty-print, minify or sort keys. Large integers and number formatting (1.0, 1e5) are preserved exactly.',(s,v)=>{const x=jparse(s);return v.mode==='minify'?jstr(x,''):jstr(v.mode==='sort'?jsort(x):x,v.mode==='format4'?'    ':'  ')},{fields:[{id:'mode',label:'Mode',type:'select',options:JMODES}],ex:'{"a":1,"b":[1,2,{"c":null}],"id":12345678901234567890}',kw:'pretty print beautify validate minify'});
add('jpe','api','JSON Path Explorer','Query JSON with a JSONPath subset and list each match with its full path.',(s,o)=>{const d=jparse(s),p=o.trim();if(!p)return jstr(d,'  ');const m=jpEval(d,jpTokens(p));if(!m.length)return'No match for '+p;return m.slice(0,500).map(x=>x.p+' = '+jstr(x.v,'')).join('\n')+(m.length>500?'\n… '+(m.length-500)+' more':'')},{opt:'Path, e.g. $.user.roles[0], $..id, $.items[*].name (empty = whole document)',ex:'{"user":{"name":"a","roles":["admin","dev"]},"items":[{"id":1},{"id":2}]}',note:'Supported: $ .key [\'key\'] [n] [*] .* ..key ..*. Filters and slices are not supported. Only own properties are read.'});
