"use strict";
// JavaScript Source Inspector: pattern-based review of JS you paste or upload. Nothing is fetched or executed.
const JSI_CAP=150;
const jsiLineAt=(starts,i)=>{let lo=0,hi=starts.length-1;while(lo<hi){const m=(lo+hi+1)>>1;if(starts[m]<=i)lo=m;else hi=m-1}return lo+1};
const jsiSnip=(s,i,len)=>s.slice(Math.max(0,i-30),i+Math.min(len,90)).replace(/\s+/g,' ').trim().slice(0,120);
const jsiMask=v=>v.length<=8?'*'.repeat(v.length):v.slice(0,4)+'…'+v.slice(-2)+' ('+v.length+' chars)';
// Collect matches of a global regex as {line,idx,m}. Matches are capped so huge inputs stay responsive.
const jsiScan=(s,starts,re,cap=JSI_CAP*3)=>{const o=[];re.lastIndex=0;let m;while((m=re.exec(s))&&o.length<cap){if(m[0]==='')re.lastIndex++;o.push({line:jsiLineAt(starts,m.index),idx:m.index,m})}return o};
const JSI_SECRETS=[
['AWS access key ID',/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
['Google API key',/\bAIza[0-9A-Za-z_-]{35}\b/g],
['GitHub token',/\bgh[pousr]_[0-9A-Za-z]{36,}\b/g],
['Slack token',/\bxox[abprs]-[0-9A-Za-z-]{10,}\b/g],
['Stripe live secret key',/\b[sr]k_live_[0-9A-Za-z]{16,}\b/g],
['Private key block',/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g],
['JSON Web Token',/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g]];
const JSI_ASSIGN=/\b([\w$]{0,40}(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|auth)[\w$]{0,40})["']?\s*[:=]\s*(["'`])([^"'`\s\\]{8,200})\2/gi;
const JSI_PLACEHOLDER=/^(?:x+|\*+|\.+|0+|(.)\1+|example|your[-_ ]?|change[-_ ]?me|placeholder|<|\{\{|\$\{|process\.env|null$|undefined$|true$|false$|function)/i;
const JSI_SINKS=[
['innerHTML assignment',/\.innerHTML\s*\+?=(?!=)/g],['outerHTML assignment',/\.outerHTML\s*=(?!=)/g],['insertAdjacentHTML()',/\binsertAdjacentHTML\s*\(/g],
['document.write()',/\bdocument\.write(?:ln)?\s*\(/g],
['iframe srcdoc assignment',/\.srcdoc\s*=(?!=)/g],
['jQuery .html()/.append() with a value',/\.(?:html|append|prepend|after|before)\s*\(\s*[^)\s]/g],['location assignment',/\b(?:window\.|document\.|top\.)?location(?:\.href)?\s*=(?!=)/g],
['location.assign()/replace()',/\blocation\.(?:assign|replace)\s*\(/g],['React dangerouslySetInnerHTML',/\bdangerouslySetInnerHTML\b/g],['Vue v-html',/\bv-html\b/g],['Angular bypassSecurityTrust*',/\bbypassSecurityTrust\w+\s*\(/g]];
const JSI_DYN=[['eval()',/(?<![.\w$])eval\s*\(/g],['new Function()',/(?<![.\w$])new\s+Function\s*\(/g],['Function() constructor call',/(?<!\bnew\s+)(?<![.\w$])Function\s*\(\s*["'`]/g],['setTimeout/setInterval with a string',/\bset(?:Timeout|Interval)\s*\(\s*(?:"|'|`)/g],['dynamic import() with a non-literal',/\bimport\s*\(\s*(?!["'`])/g],['WebAssembly.compile/instantiate',/\bWebAssembly\.(?:compile|instantiate)\s*\(/g]];
const JSI_SOURCES=/\b(?:location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|referrer|cookie)|window\.name)\b/g;
const jsiSecrets=(s,st)=>{const o=[];for(const[n,re]of JSI_SECRETS)for(const h of jsiScan(s,st,re))o.push('L'+h.line+'  '+n+'  '+(n==='Private key block'?'(header only; value not shown)':jsiMask(h.m[0])));
for(const h of jsiScan(s,st,JSI_ASSIGN)){const v=h.m[3];if(JSI_PLACEHOLDER.test(v))continue;o.push('L'+h.line+'  assignment to "'+h.m[1]+'"  '+jsiMask(v)+'  (name-based guess)')}
return o};
const jsiSinks=(s,st)=>{const o=[];for(const[n,re]of JSI_SINKS)for(const h of jsiScan(s,st,re))o.push({line:h.line,t:'L'+h.line+'  '+n+'  '+jsiSnip(s,h.idx,90)});o.sort((a,b)=>a.line-b.line);
const src=jsiScan(s,st,JSI_SOURCES).map(h=>'L'+h.line+'  '+h.m[0]);return{sinks:o.map(x=>x.t),src}};
const jsiDynamic=(s,st)=>{const o=[];for(const[n,re]of JSI_DYN)for(const h of jsiScan(s,st,re))o.push({line:h.line,t:'L'+h.line+'  '+n+'  '+jsiSnip(s,h.idx,90)});return o.sort((a,b)=>a.line-b.line).map(x=>x.t)};
const jsiPost=(s,st)=>{const o=[],ls=jsiScan(s,st,/\baddEventListener\s*\(\s*(["'`])message\1|\bon(?:message)\s*=(?!=)/g);for(let i=0;i<ls.length;i++){const h=ls[i],body=s.slice(h.idx,Math.min(h.idx+1200,i+1<ls.length?ls[i+1].idx:Infinity)),oc=/\.origin\b|\.source\b/.test(body);o.push({line:h.line,t:'L'+h.line+'  message listener  '+(oc?'origin/source is referenced in the handler (up to ~1200 characters, stopping at the next listener); check that it is compared against an allow-list)':'NO origin/source check seen in the handler (up to ~1200 characters, stopping at the next listener)')})}
for(const h of jsiScan(s,st,/\.postMessage\s*\(/g)){const tail=s.slice(h.idx,h.idx+400),w=/,\s*(["'`])\*\1\s*[,)]/.test(tail);o.push({line:h.line,t:'L'+h.line+'  postMessage() call  '+(w?'target origin "*" (any recipient origin can receive the data)':'target origin not "*" in the first 400 characters')})}
return o.sort((a,b)=>a.line-b.line).map(x=>x.t)};
const JSI_SENS=/token|auth|session|passw|secret|jwt|credential|bearer|apikey|api_key/i;
const jsiStorage=(s,st)=>{const o=[];for(const h of jsiScan(s,st,/\b(localStorage|sessionStorage)\s*(?:\.\s*(setItem|getItem|removeItem)\s*\(\s*(?:(["'`])([^"'`\n]{1,80})\3)?|\[\s*(["'`])([^"'`\n]{1,80})\5\s*\]|\.(?!setItem|getItem|removeItem|clear|key|length)([A-Za-z_$][\w$]*))/g)){const m=h.m,key=m[4]||m[6]||m[7]||null,act=m[2]||'property access';o.push('L'+h.line+'  '+m[1]+'.'+act+(key?'  key "'+key+'"':'  (dynamic or non-literal key)')+(key&&JSI_SENS.test(key)?'  <- sensitive-looking name: data here is readable by any script on the origin (XSS impact)':''))}
for(const h of jsiScan(s,st,/\bdocument\.cookie\s*=(?!=)/g))o.push('L'+h.line+'  document.cookie write  '+jsiSnip(s,h.idx,90)+'  (cookies set from JS cannot be HttpOnly)');
for(const h of jsiScan(s,st,/\bindexedDB\.open\s*\(\s*(["'`])([^"'`\n]{1,60})\1/g))o.push('L'+h.line+'  indexedDB.open  database "'+h.m[2]+'"');
return o};
const jsiSec=(title,arr,none)=>title+' ('+arr.length+')\n'+(arr.length?arr.slice(0,JSI_CAP).map(x=>'  '+x).join('\n')+(arr.length>JSI_CAP?'\n  … '+(arr.length-JSI_CAP)+' more':''):'  '+none);
add('jsi','js','JavaScript Source Inspector','Static review of pasted or uploaded JavaScript: hardcoded secret candidates, risky DOM sinks, eval and dynamic code, postMessage handling and browser storage use.',(s,v)=>{
const st=[0];for(let i=s.indexOf('\n');i>=0;i=s.indexOf('\n',i+1))st.push(i+1);const m=v.mode,all=m==='all',o=[];
if(all||m==='secrets')o.push(jsiSec('SECRET CANDIDATES (values are masked)',jsiSecrets(s,st),'No known key formats or suspicious assignments found.'));
if(all||m==='sinks'){const r=jsiSinks(s,st);o.push(jsiSec('DOM SINKS',r.sinks,'No known dangerous sink patterns found.'));o.push(jsiSec('Attacker-influenced sources referenced',r.src,'None found.'))}
if(all||m==='dynamic')o.push(jsiSec('DYNAMIC CODE EXECUTION',jsiDynamic(s,st),'No eval-style patterns found.'));
if(all||m==='postmessage')o.push(jsiSec('POSTMESSAGE',jsiPost(s,st),'No postMessage usage found.'));
if(all||m==='storage')o.push(jsiSec('BROWSER STORAGE',jsiStorage(s,st),'No localStorage, sessionStorage, cookie or IndexedDB usage found.'));
return o.join('\n\n')+'\n\nStatic-analysis limits: these are text-pattern matches, not data-flow or taint analysis. A sink only matters if untrusted data reaches it, and eval-style code is sometimes legitimate. Matches inside comments and strings are included, obfuscated or dynamically built code and code in other files are not seen, and a missing origin check may sit outside the scanned window. Secret candidates can be public keys or test values. Treat every line as a lead to verify, not a confirmed vulnerability.'},
{fields:[{id:'mode',label:'Inspect',type:'select',options:[{v:'all',l:'Everything'},{v:'secrets',l:'Secret candidates'},{v:'sinks',l:'DOM sinks'},{v:'dynamic',l:'eval and dynamic code'},{v:'postmessage',l:'postMessage'},{v:'storage',l:'Browser storage'}]}],
ex:'const apiKey="AIzaSyA1234567890abcdefghijklmnopqrstuv";\nwindow.addEventListener("message",e=>{el.innerHTML=e.data.html});\nparent.postMessage({token:t},"*");\nlocalStorage.setItem("authToken",t);\nfetch(location.hash.slice(1));eval(userInput);',kw:'javascript js source secret key token dom sink eval dynamic code postmessage localstorage sessionstorage cookie indexeddb',
note:'Runs locally on text you supply: nothing is fetched, executed or sent anywhere. Minified code works, but line numbers then refer to the minified lines.'});
