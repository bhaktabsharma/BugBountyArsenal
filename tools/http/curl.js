"use strict";
// cURL <-> request conversion. Parsing only: nothing is executed.
const shq=s=>"'"+String(s).replace(/'/g,"'\\''")+"'";
const shellSplit=src=>{const s=src.replace(/\\\r?\n/g,' '),n=s.length,out=[];let i=0,cur='',has=false;
while(i<n){const c=s[i];
if(c===' '||c==='\t'||c==='\n'||c==='\r'){if(has){out.push(cur);cur='';has=false}i++;continue}
has=true;
if(c==="'"){const j=s.indexOf("'",i+1);if(j<0)throw Error("Unterminated single quote");cur+=s.slice(i+1,j);i=j+1;continue}
if(c==='$'&&s[i+1]==="'"){let j=i+2,v='';while(j<n&&s[j]!=="'"){if(s[j]==='\\'&&j+1<n){const d=s[j+1];j+=2;if(d==='n')v+='\n';else if(d==='t')v+='\t';else if(d==='r')v+='\r';else if(d==='x'){const m=/^[0-9a-fA-F]{1,2}/.exec(s.slice(j,j+2));if(m){v+=String.fromCharCode(parseInt(m[0],16));j+=m[0].length}else v+='x'}else if(d==='u'){const m=/^[0-9a-fA-F]{1,4}/.exec(s.slice(j,j+4));if(m){v+=String.fromCharCode(parseInt(m[0],16));j+=m[0].length}else v+='u'}else v+=d}else{v+=s[j];j++}}
if(j>=n)throw Error("Unterminated $'...' string");cur+=v;i=j+1;continue}
if(c==='"'){let j=i+1,v='';while(j<n&&s[j]!=='"'){if(s[j]==='\\'&&j+1<n&&'"\\$`\n'.includes(s[j+1])){v+=s[j+1];j+=2}else{v+=s[j];j++}}if(j>=n)throw Error('Unterminated double quote');cur+=v;i=j+1;continue}
if(c==='\\'&&i+1<n){cur+=s[i+1];i+=2;continue}
cur+=c;i++}
if(has)out.push(cur);return out};
const CURL_ARG_SHORT=new Set('XHdubAeoFmxwTEK'.split('')),CURL_FLAG_SHORT=new Set('LsSvifgOkGIj01234'.split(''));
const CURL_ARG_LONG=new Set(['--request','--header','--data','--data-raw','--data-binary','--data-ascii','--data-urlencode','--json','--user','--cookie','--user-agent','--referer','--url','--form','--form-string','--output','--max-time','--connect-timeout','--proxy','--cacert','--cert','--key','--retry','--resolve','--write-out','--limit-rate','--upload-file']);
const curlParse=text=>{const tk=shellSplit(text.trim());if(!tk.length)throw Error('Paste a curl command.');let i=0;if(tk[0]==='$')i++;if(tk[i]!=='curl')throw Error('The command must start with "curl".');i++;
const r={method:null,url:'',headers:[],cookies:[],data:[],user:null,head:false,get:false},warn=[],hv=(name,v)=>{const c=v.indexOf(':');if(c<0){if(!v.endsWith(';'))warn.push('Ignored header without a colon: '+v.slice(0,40));return}
const k=v.slice(0,c).trim(),x=v.slice(c+1).trim();if(!k)return;if(k.toLowerCase()==='cookie')ck(x);else r.headers.push({on:true,k,v:x})},
ck=s=>s.split(';').map(x=>x.trim()).filter(Boolean).forEach(p=>{const e=p.indexOf('=');r.cookies.push({on:true,k:e<0?p:p.slice(0,e),v:e<0?'':p.slice(e+1)})});
const apply=(o,val)=>{switch(o){
case'-X':case'--request':r.method=val.toUpperCase();break;
case'-H':case'--header':hv(o,val);break;
case'-d':case'--data':case'--data-raw':case'--data-binary':case'--data-ascii':if(val.startsWith('@')&&o!=='--data-raw'){warn.push('Reading request data from a file ('+val.slice(0,30)+') is not supported; the body was left empty.')}else r.data.push(val);break;
case'--data-urlencode':r.data.push(val);warn.push('--data-urlencode: the value was used as-is without encoding.');break;
case'--json':r.data.push(val);if(!r.headers.some(h=>h.k.toLowerCase()==='content-type'))r.headers.push({on:true,k:'Content-Type',v:'application/json'});if(!r.headers.some(h=>h.k.toLowerCase()==='accept'))r.headers.push({on:true,k:'Accept',v:'application/json'});break;
case'-u':case'--user':r.user=val;break;
case'-b':case'--cookie':if(val.includes('='))ck(val);else warn.push('Cookie file ignored.');break;
case'-A':case'--user-agent':r.headers.push({on:true,k:'User-Agent',v:val});break;
case'-e':case'--referer':r.headers.push({on:true,k:'Referer',v:val});warn.push('Referer cannot be set by a browser; it stays in the cURL export only.');break;
case'-I':case'--head':r.head=true;break;case'-G':case'--get':r.get=true;break;
case'--url':r.url=val;break;
case'-F':case'--form':case'--form-string':warn.push('Multipart forms (-F) are not supported; build the body manually.');break;
case'-k':case'--insecure':warn.push('-k ignored: a browser cannot skip TLS certificate checks.');break;
default:if(val!==undefined&&(CURL_ARG_SHORT.has(o.replace('-',''))||CURL_ARG_LONG.has(o)))warn.push('Ignored option '+o+' '+String(val).slice(0,30));else warn.push('Ignored option '+o)}};
for(;i<tk.length;i++){const t=tk[i];
if(t.startsWith('--')){const eq=t.indexOf('='),name=eq<0?t:t.slice(0,eq);if(CURL_ARG_LONG.has(name)){const v=eq<0?tk[++i]:t.slice(eq+1);if(v===undefined)throw Error('Option '+name+' needs a value');apply(name,v)}else apply(name,undefined)}
else if(t.length>1&&t[0]==='-'){for(let j=1;j<t.length;j++){const ch=t[j];if(CURL_ARG_SHORT.has(ch)){const v=t.slice(j+1)||tk[++i];if(v===undefined)throw Error('Option -'+ch+' needs a value');apply('-'+ch,v);break}else apply('-'+ch,undefined)}}
else if(!r.url)r.url=t;else warn.push('Ignored extra argument: '+t.slice(0,40))}
if(!r.url)throw Error('No URL found in the curl command.');
let data=r.data.join('&'),method=r.method||(r.head?'HEAD':r.get?'GET':data?'POST':'GET'),url=r.url;
if(r.get&&data){url+=(url.includes('?')?'&':'?')+data;data=''}
let auth={type:'none',a:'',b:''};if(r.user!==null){const c=r.user.indexOf(':');auth={type:'basic',a:c<0?r.user:r.user.slice(0,c),b:c<0?'':r.user.slice(c+1)};if(c<0)warn.push('-u had no password; the password field is empty.')}
const ai=r.headers.findIndex(h=>h.k.toLowerCase()==='authorization'&&/^bearer\s+/i.test(h.v));if(ai>=0&&auth.type==='none'){auth={type:'bearer',a:r.headers[ai].v.replace(/^bearer\s+/i,''),b:''};r.headers.splice(ai,1)}
const ct=(r.headers.find(h=>h.k.toLowerCase()==='content-type')||{v:''}).v.toLowerCase(),type=!data?'none':/json/.test(ct)?'json':(/x-www-form-urlencoded/.test(ct)||!ct)?'form':'raw';
return{warnings:warn,tab:{method,url,headers:r.headers.length?r.headers:[{on:true,k:'',v:''}],cookies:r.cookies,auth,body:{type,text:data,ctype:''}}}};
// req: {method,url,headers:[[k,v]],cookie,body}
const curlBuild=r=>{const p=['curl'];if(r.method==='HEAD')p.push('--head');else if(r.method!=='GET')p.push('-X '+r.method);p.push(shq(r.url));r.headers.forEach(([k,v])=>p.push('-H '+shq(k+': '+v)));if(r.cookie)p.push('-b '+shq(r.cookie));if(r.body!=null&&r.body!=='')p.push('--data-raw '+shq(r.body));return p.join(' \\\n  ')};
// Raw query-string helpers: values are kept exactly as typed (no automatic encoding), which matters when testing payloads.
const urlParts=u=>{const hi=u.indexOf('#'),hash=hi<0?'':u.slice(hi),b=hi<0?u:u.slice(0,hi),qi=b.indexOf('?');return{base:qi<0?b:b.slice(0,qi),query:qi<0?'':b.slice(qi+1),hash}};
const paramRows=u=>{const q=urlParts(u).query;return q?q.split('&').map(p=>{const e=p.indexOf('=');return e<0?{k:p,v:'',eq:false}:{k:p.slice(0,e),v:p.slice(e+1),eq:true}}):[]};
const withQuery=(u,rows)=>{const p=urlParts(u),qs=rows.filter(r=>r.k!==''||r.v!=='').map(r=>r.v===''&&r.eq===false?r.k:r.k+'='+r.v).join('&');return p.base+(qs?'?'+qs:'')+p.hash};
