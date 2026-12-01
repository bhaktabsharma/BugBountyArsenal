"use strict";
// Comparison engine: line diff, key/value diff, JSON diff, response/request comparison. Pure functions + a safe renderer.
const lineDiff=(a,b)=>{let p=0;while(p<a.length&&p<b.length&&a[p]===b[p])p++;let s=0;while(s<a.length-p&&s<b.length-p&&a[a.length-1-s]===b[b.length-1-s])s++;
const A=a.slice(p,a.length-s),B=b.slice(p,b.length-s),out=a.slice(0,p).map(x=>({t:' ',s:x}));
if(A.length*B.length>4e6){out.push({t:'!',s:'Too many differing lines to align ('+A.length+' vs '+B.length+'); showing the first 50 of each.'});A.slice(0,50).forEach(x=>out.push({t:'-',s:x}));B.slice(0,50).forEach(x=>out.push({t:'+',s:x}))}
else{const n=A.length,m=B.length,w=m+1,dp=new Uint32Array((n+1)*w);for(let i=n-1;i>=0;i--)for(let j=m-1;j>=0;j--)dp[i*w+j]=A[i]===B[j]?dp[(i+1)*w+j+1]+1:Math.max(dp[(i+1)*w+j],dp[i*w+j+1]);
let i=0,j=0;while(i<n&&j<m){if(A[i]===B[j]){out.push({t:' ',s:A[i]});i++;j++}else if(dp[(i+1)*w+j]>=dp[i*w+j+1]){out.push({t:'-',s:A[i++]})}else out.push({t:'+',s:B[j++]})}
while(i<n)out.push({t:'-',s:A[i++]});while(j<m)out.push({t:'+',s:B[j++]})}
a.slice(a.length-s).forEach(x=>out.push({t:' ',s:x}));return out};
const condense=(d,ctx=3)=>{const keep=new Array(d.length).fill(false);d.forEach((x,i)=>{if(x.t!==' ')for(let k=Math.max(0,i-ctx);k<=Math.min(d.length-1,i+ctx);k++)keep[k]=true});const o=[];let skipped=0;d.forEach((x,i)=>{if(keep[i]){if(skipped){o.push({t:'!',s:'… '+skipped+' unchanged line(s) …'});skipped=0}o.push(x)}else skipped++});if(skipped&&o.length)o.push({t:'!',s:'… '+skipped+' unchanged line(s) …'});return o};
const clip=(v,n=120)=>{v=String(v);return v.length>n?v.slice(0,n)+'…':v};
// a,b: arrays of [key,value]; ci = case-insensitive keys
const kvDiff=(a,b,ci)=>{const nk=k=>ci?k.toLowerCase():k,ma=new Map(),mb=new Map();a.forEach(([k,v])=>ma.set(nk(k),[k,v]));b.forEach(([k,v])=>mb.set(nk(k),[k,v]));const o=[];
for(const[k,[kk,v]]of ma){if(!mb.has(k))o.push({t:'-',s:kk+': '+clip(v)});else if(mb.get(k)[1]!==v)o.push({t:'~',s:kk+': '+clip(v)+'  ->  '+clip(mb.get(k)[1])})}
for(const[k,[kk,v]]of mb)if(!ma.has(k))o.push({t:'+',s:kk+': '+clip(v)});return o};
const jsonLines=(a,b)=>jdiff(jparse(a),jparse(b)).map(x=>({t:x[0],s:x.slice(2)}));
const bodyDiff=(a,b)=>{if(a===b)return[{t:' ',s:'(identical)'}];if(a.trim()&&b.trim()){try{const d=jsonLines(a,b);return d.length?d:[{t:' ',s:'(JSON identical; only formatting differs)'}]}catch(e){}}return condense(lineDiff(a.split('\n'),b.split('\n')))};
const sizeFmt=n=>n>=1048576?(n/1048576).toFixed(1)+' MB':n>=1024?(n/1024).toFixed(1)+' KB':n+' B';
const cmpResponses=(A,B)=>[
{title:'Status',lines:[A.status===B.status&&A.statusText===B.statusText?{t:' ',s:A.status+' '+A.statusText+' (unchanged)'}:{t:'~',s:A.status+' '+A.statusText+'  ->  '+B.status+' '+B.statusText}]},
{title:'Size and timing',lines:[{t:A.size===B.size?' ':'~',s:'body '+sizeFmt(A.size)+(A.size===B.size?' (same)':'  ->  '+sizeFmt(B.size))},{t:' ',s:'time to headers '+Math.round(A.ms.head)+' ms  ->  '+Math.round(B.ms.head)+' ms (timing differences are informational, not evidence)'}]},
{title:'Headers',lines:(d=>d.length?d:[{t:' ',s:'(identical)'}])(kvDiff(A.headers,B.headers,true))},
{title:'Body',lines:bodyDiff(A.bodyText,B.bodyText)}];
const authMask=a=>a.type==='none'?'none':a.type+': '+((a.a||'')+(a.b?':'+a.b:'')).slice(0,8)+(((a.a||'')+(a.b?':'+a.b:'')).length>8?'…('+((a.a||'')+(a.b?':'+a.b:'')).length+' chars)':'');
const cmpRequests=(A,B)=>{const en=r=>r.filter(x=>x.on&&x.k.trim()).map(x=>[x.k.trim(),x.v]),pa=u=>paramRows(u).map(r=>[r.k,r.v]);
const ua=urlParts(A.url),ub=urlParts(B.url),same=(d,m)=>d.length?d:[{t:' ',s:m}];
return[{title:'Method and URL',lines:[A.method===B.method?{t:' ',s:A.method+' (same method)'}:{t:'~',s:A.method+'  ->  '+B.method},ua.base===ub.base?{t:' ',s:ua.base+' (same path)'}:{t:'~',s:ua.base+'  ->  '+ub.base}]},
{title:'Query parameters',lines:same(kvDiff(pa(A.url),pa(B.url),false),'(identical)')},
{title:'Headers',lines:same(kvDiff(en(A.headers),en(B.headers),true),'(identical)')},
{title:'Cookies',lines:same(kvDiff(en(A.cookies),en(B.cookies),false),'(identical)')},
{title:'Authentication',lines:[authMask(A.auth)===authMask(B.auth)?{t:' ',s:authMask(A.auth)+' (same)'}:{t:'~',s:authMask(A.auth)+'  ->  '+authMask(B.auth)}]},
{title:'Body',lines:A.body.type==='none'&&B.body.type==='none'?[{t:' ',s:'(no body)'}]:bodyDiff(A.body.text||'',B.body.text||'')}]};
const renderSections=secs=>{const f=document.createDocumentFragment(),cls={'+':'df-add','-':'df-del','~':'df-chg','!':'df-note',' ':'df-same'};
secs.forEach(s=>{f.append(el('h3',{class:'df-h'},s.title),el('div',{class:'df-box'},s.lines.map(l=>el('div',{class:'df '+(cls[l.t]||'df-same')},(l.t===' '?'  ':l.t==='!'?'':l.t+' ')+l.s))))});return f};
const sectionsText=secs=>secs.map(s=>s.title.toUpperCase()+'\n'+s.lines.map(l=>(l.t===' '?'  ':l.t==='!'?'':l.t+' ')+l.s).join('\n')).join('\n\n');
// paste-friendly parsers for the standalone comparison tool
const parseHeaderPairs=t=>lines(t).filter(l=>l.includes(':')).map(l=>{const i=l.indexOf(':');return[l.slice(0,i).trim(),l.slice(i+1).trim()]});
const COOKIE_ATTR=/^(path|domain|expires|max-age|secure|httponly|samesite|priority|partitioned)(=|$)/i;
const parseCookiePairs=t=>{const o=[];lines(t).forEach(l0=>{const req=/^cookie:/i.test(l0),l=l0.replace(/^(?:set-)?cookie:\s*/i,''),parts=l.split(';').map(x=>x.trim()).filter(Boolean);if(!parts.length)return;
if(req||!parts.slice(1).some(p=>COOKIE_ATTR.test(p)))parts.forEach(p=>{const e=p.indexOf('=');o.push([e<0?p:p.slice(0,e),e<0?'':p.slice(e+1)])});
else{const e=parts[0].indexOf('=');o.push([e<0?parts[0]:parts[0].slice(0,e),(e<0?'':parts[0].slice(e+1))+parts.slice(1).map(p=>'; '+(p.includes('=')?p.slice(0,p.indexOf('=')).toLowerCase()+p.slice(p.indexOf('=')):p.toLowerCase())).join('')])}});return o};
const parseHttpResponse=t=>{const norm=t.replace(/\r\n/g,'\n'),i=norm.indexOf('\n\n'),head=(i<0?norm:norm.slice(0,i)).split('\n'),body=i<0?'':norm.slice(i+2),m=/^HTTP\/[\d.]+\s+(\d{3})\s*(.*)$/i.exec(head[0]||'');
return{status:m?+m[1]:0,statusText:m?m[2].trim():'(no status line)',headers:parseHeaderPairs(head.slice(m?1:0).join('\n')),bodyText:body,size:enc(body).length,ms:{head:0,total:0}}};
