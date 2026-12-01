"use strict";
// Content-Security-Policy parser and analyzer. Findings describe how a policy weakens or strengthens protection; they are not confirmed vulnerabilities.
const CSP_FETCH=['default-src','script-src','script-src-elem','script-src-attr','style-src','style-src-elem','style-src-attr','img-src','font-src','connect-src','media-src','object-src','prefetch-src','child-src','frame-src','worker-src','manifest-src'];
const CSP_OTHER=['base-uri','form-action','frame-ancestors','sandbox','report-uri','report-to','upgrade-insecure-requests','block-all-mixed-content','require-trusted-types-for','trusted-types','plugin-types','referrer','require-sri-for','navigate-to'];
const CSP_OLD={'block-all-mixed-content':'deprecated: browsers upgrade or block mixed content by default; upgrade-insecure-requests covers the remaining cases','plugin-types':'obsolete (plugins are gone): use object-src \'none\'','referrer':'obsolete: use the Referrer-Policy header','require-sri-for':'removed from browsers','navigate-to':'removed from the specification','prefetch-src':'removed from the specification','report-uri':'deprecated in favour of report-to (still widely honoured)'};
const CSP_KW=["'self'","'none'","'unsafe-inline'","'unsafe-eval'","'unsafe-hashes'","'strict-dynamic'","'wasm-unsafe-eval'","'report-sample'","'unsafe-allow-redirects'","'inline-speculation-rules'"];
const cspParse=txt=>{const dirs=new Map(),dups=[],bad=[];for(const part of txt.split(';')){const t=part.trim();if(!t)continue;const tok=t.split(/[ \t\r\n\f]+/),name=tok[0].toLowerCase();
if(!/^[a-z0-9-]+$/.test(name)){bad.push('directive name "'+tok[0].slice(0,40)+'" contains characters that are not allowed in a directive name');continue}
if(dirs.has(name)){dups.push(name);continue}dirs.set(name,{name,vals:tok.slice(1)})}return{dirs,dups,bad}};
// Classify one source expression.
const cspSrc=v=>{const l=v.toLowerCase();
if(v[0]==="'"){if(CSP_KW.includes(l))return{t:'kw',k:l};if(/^'nonce-[A-Za-z0-9+/_-]+={0,2}'$/i.test(v))return{t:'nonce',len:v.length-9};if(/^'sha(?:256|384|512)-[A-Za-z0-9+/_-]+={0,2}'$/i.test(v))return{t:'hash'};return{t:'bad',why:'unrecognized or malformed quoted expression '+v.slice(0,40)}}
if(/^(?:self|none|unsafe-inline|unsafe-eval|strict-dynamic|unsafe-hashes)$/i.test(v))return{t:'bad',why:'"'+v+'" is missing its single quotes, so browsers treat it as a host name, not a keyword'};
if(v==='*')return{t:'star'};if(/^[a-z][a-z0-9+.-]*:$/i.test(v))return{t:'scheme',s:l};
if(/^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*(?::(?:\d{1,5}|\*))?(?:\/\S*)?$/i.test(v)||/^(?:[a-z][a-z0-9+.-]*:\/\/)\*(?::(?:\d{1,5}|\*))?(?:\/\S*)?$/i.test(v))return{t:'host',h:l,http:/^http:\/\//i.test(v),wild:/^(?:[a-z][a-z0-9+.-]*:\/\/)?\*\./i.test(v)};
return{t:'bad',why:'"'+v.slice(0,50)+'" is not a valid source expression'}};
const cspFindings=(p,mode)=>{const R=[],add=(l,a,m,f)=>R.push(fnd(l,a,m,f)),D=n=>p.dirs.has(n)?p.dirs.get(n).vals:null,ro=mode==='report',S=n=>(D(n)||[]).map(cspSrc);
p.bad.forEach(b=>add('weak','syntax',b));p.dups.forEach(n=>add('review','duplicate directive','"'+n+'" appears more than once. Browsers apply only the first occurrence and ignore the rest, so later values have no effect.','Merge the values into a single directive.'));
for(const[n,d]of p.dirs){if(![...CSP_FETCH,...CSP_OTHER].includes(n)){add('review','unknown directive','"'+n+'" is not a known CSP directive and is ignored by browsers (possible typo).','Check the spelling against the CSP specification.');continue}
if(CSP_OLD[n])add('info','deprecated directive',n+': '+CSP_OLD[n]+'.');
const ss=d.vals.map(cspSrc);ss.forEach((s,i)=>{if(s.t==='bad')add('weak','invalid value',n+': '+s.why+'.','Correct or remove the value.')});
if(ss.some(s=>s.k==="'none'")&&d.vals.length>1)add('review','conflicting values',n+": 'none' is combined with other sources. 'none' only works on its own and is ignored when other sources are listed.","Use 'none' alone, or remove it.");
if(CSP_FETCH.includes(n)&&!d.vals.length)add('info','empty list',n+' has no values, which blocks everything it governs (same as \'none\').');
if(['upgrade-insecure-requests','block-all-mixed-content'].includes(n)&&d.vals.length)add('info','unexpected value',n+' takes no value; the extra text is ignored.')}
const sName=D('script-src')?'script-src':D('default-src')?'default-src':null,sc=sName?S(sName):null,has=(a,f)=>a.some(f),hasN=sc&&has(sc,s=>s.t==='nonce'||s.t==='hash'),strict=sc&&has(sc,s=>s.k==="'strict-dynamic'");
if(!sc)add('weak','script sources','Neither script-src nor default-src is set, so this policy does not restrict where scripts load from.',"Set script-src (or default-src) to a nonce- or hash-based policy.");
else{const wk=(a,nm)=>{
if(has(a,s=>s.k==="'unsafe-inline'")){if(has(a,s=>s.t==='nonce'||s.t==='hash'))add('info',nm+" 'unsafe-inline'","Ignored by browsers that support nonces or hashes (CSP2+); it only matters as a fallback for old browsers.");else add('weak',nm+" 'unsafe-inline'","Allows inline scripts and event-handler attributes, so markup injected into a page can run script. This removes most of the protection CSP gives against XSS.",'Move scripts to files or use per-response nonces / hashes (with \'strict-dynamic\').')}
if(has(a,s=>s.k==="'unsafe-eval'"))add('weak',nm+" 'unsafe-eval'","Allows eval(), new Function() and string timers, which turn some injected strings into running code.","Remove it, or use 'wasm-unsafe-eval' if only WebAssembly needs it.");
if(has(a,s=>s.k==="'unsafe-hashes'"))add('review',nm+" 'unsafe-hashes'","Allows specific inline event handlers by hash. Narrower than 'unsafe-inline', but inline handlers remain.");
if(has(a,s=>s.t==='star'))add('weak',nm+' *',"A bare * allows scripts from any host (data:, blob: and similar schemes are still excluded).",'List the specific hosts you need, or use nonces/hashes.');
for(const s of a){if(s.t==='scheme'&&s.s==='data:')add('weak',nm+' data:','data: allows script to run from data: URLs.','Remove data: from the script policy.');
else if(s.t==='scheme'&&s.s==='blob:')add('review',nm+' blob:','blob: lets any script that can create a Blob URL run.');
else if(s.t==='scheme'&&(s.s==='https:'||s.s==='http:'))add(s.s==='http:'?'weak':'review',nm+' '+s.s,'The '+s.s+' scheme alone allows scripts from any '+(s.s==='http:'?'HTTP or HTTPS':'HTTPS')+' host.','Name specific hosts instead of a scheme.');
else if(s.t==='host'&&s.http)add('review',nm+' '+s.h,'Allows script over plain HTTP, which a network attacker can modify.','Use https:// sources.');
else if(s.t==='host'&&s.wild)add('info',nm+' '+s.h,'Wildcard host: every subdomain is trusted, including any that host user content or are not under your control.')}
if(a.some(s=>s.t==='host')&&!has(a,s=>s.t==='nonce'||s.t==='hash'))add('info',nm+' host allow-list','Host allow-lists can be bypassed when an allowed host serves attacker-influenced content (JSONP endpoints, user uploads, redirects). Nonce/hash policies with \'strict-dynamic\' are more robust.')};
wk(sc,sName);for(const n of['script-src-elem'])if(D(n))wk(S(n),n);
if(strict&&!hasN)add('review',"'strict-dynamic'","'strict-dynamic' has no effect without a nonce or hash in the same directive.");
if(hasN){const nn=sc.filter(s=>s.t==='nonce');add('good','nonce/hash script policy',"Only scripts carrying a matching nonce, or whose content hash is listed, run."+(strict?" With 'strict-dynamic', scripts they load may load more scripts, and host/'self' entries and 'unsafe-inline' are ignored by supporting browsers.":'')+" A nonce must be unpredictable and different on every response (at least 128 bits); a single pasted header cannot show whether it is reused.");
if(nn.some(s=>s.len<22))add('review','nonce length','A nonce value is shorter than 22 Base64 characters (128 bits).','Generate at least 16 random bytes per response.')}}
const st=D('style-src')?S('style-src'):D('default-src')?S('default-src'):null;if(st&&has(st,s=>s.k==="'unsafe-inline'")&&!has(st,s=>s.t==='nonce'||s.t==='hash'))add('review',"style-src 'unsafe-inline'",'Inline styles are allowed. Style injection is a lower risk than script injection, but it can still alter or hide page content.');
if(!D('object-src')&&!D('default-src'))add('review','object-src','Not set and no default-src fallback, so plugin content (<object>, <embed>) is unrestricted.',"Add object-src 'none'.");
else if(D('object-src')){const o=S('object-src');if(!(o.length===1&&o[0].k==="'none'"))add('info','object-src','Set, but not \'none\'. Plugins are obsolete, so \'none\' is the usual choice.',"Use object-src 'none'.");else add('good','object-src',"'none' blocks <object>, <embed> and <applet>.")}
if(!D('base-uri'))add('review','base-uri','Not set, and default-src does not cover it. An injected <base> tag could change how relative URLs resolve.',"Add base-uri 'none' (or 'self').");else add('good','base-uri','Restricts which URLs <base> may use: '+D('base-uri').join(' ')+'.');
const fa=D('frame-ancestors');if(!fa)add('review','frame-ancestors',"Not set (and default-src does not cover it), so this policy does not control who may frame the page. X-Frame-Options may still apply.","Add frame-ancestors 'self' or 'none' for pages that must not be embedded.");
else{const f=fa.map(cspSrc);if(f.some(s=>s.t==='star'))add('weak','frame-ancestors','* lets any site embed this page.','Restrict to \'self\' or named origins.');else if(f.some(s=>s.t==='scheme'&&(s.s==='https:'||s.s==='http:')))add('review','frame-ancestors','A bare '+f.find(s=>s.t==='scheme'&&/^https?:$/.test(s.s)).s+' scheme lets any such site embed this page.');
else add('good','frame-ancestors',(f.length===1&&f[0].k==="'none'"?"'none': the page cannot be framed.":f.length===1&&f[0].k==="'self'"?"'self': only same-origin pages may frame it.":'Only these origins may frame it: '+fa.join(' ')+'.')+' Not available in a <meta> tag.')}
if(!D('form-action'))add('info','form-action',"Not set; default-src does not cover it. It limits where forms may submit.");
if(!D('report-uri')&&!D('report-to')&&ro)add('info','reporting','Report-Only without report-uri or report-to: violations appear only in the browser console, so nothing collects them.');
if(D('require-trusted-types-for'))add('good','Trusted Types','require-trusted-types-for is set, which constrains DOM XSS sinks in supporting browsers.');
if(!p.dirs.size&&!p.bad.length)add('info','empty policy','No directives found.');
return R};
// Input: "Content-Security-Policy: ..." and "...-Report-Only: ..." lines, or a bare policy (treated as enforced). Commas separate multiple policies.
const cspInput=s=>{const out=[],hl=hdrList(s),named=hl.filter(([k])=>k==='content-security-policy'||k==='content-security-policy-report-only');
const add=(mode,txt)=>txt.split(',').forEach(x=>{if(x.trim())out.push({mode,text:x.trim()})});
if(named.length)named.forEach(([k,v])=>add(k.endsWith('report-only')?'report':'enforce',v));else if(s.trim())add('enforce',lines(s).join(' '));return out};
const cspAnalyze=s=>{const pol=cspInput(s);if(!pol.length)fail('Paste a Content-Security-Policy or Content-Security-Policy-Report-Only header value.');
return pol.map(x=>{const p=cspParse(x.text);return Object.assign(x,{dirs:[...p.dirs.values()],findings:fsort(cspFindings(p,x.mode))})})};
const CSP_EX="Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com; style-src 'self' 'unsafe-inline'; img-src * data:\nContent-Security-Policy-Report-Only: script-src 'nonce-R2hvc3RlZEJ5Q2xhdWRl' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; report-to csp";
add('csp','http','CSP Analyzer','Parse Content-Security-Policy and Report-Only headers: directives, unsafe keywords, wildcards, missing directives, duplicates and invalid values, with remediation.',(s,v)=>{v=fopts(v);const A=cspAnalyze(s),all=A.flatMap(x=>x.findings);
if(v.fmt==='json')return fjson('CSP Analyzer',all,{policies:A.map(x=>({mode:x.mode==='report'?'report-only':'enforced',directives:Object.fromEntries(x.dirs.map(d=>[d.name,d.vals])),findings:x.findings.map(r=>({level:r.l,area:r.a,message:r.m,recommendation:r.f||null}))}))});
const o=[];if(!A.some(x=>x.mode==='enforce'))o.push('NOTE: only Report-Only policies were found. Nothing is blocked: Report-Only never enforces a policy.\n');
A.forEach((x,i)=>{o.push('POLICY '+(i+1)+' - '+(x.mode==='report'?'REPORT-ONLY (reports violations, blocks nothing)':'ENFORCED (blocks violations)'),...x.dirs.map(d=>'  '+d.name+(d.vals.length?'  '+d.vals.join(' '):'')),'',ftext(x.findings),'')});
if(A.filter(x=>x.mode==='enforce').length>1)o.push('Several enforced policies are all applied: a resource must satisfy every one of them.\n');
return o.join('\n')+fsummary(all)+'\nFindings describe how a policy weakens or strengthens protection. They are not confirmed vulnerabilities: a weak policy only matters if there is an injection point to exploit.'},
{fields:[FMT_FIELD],dlext:fdl,ex:CSP_EX,kw:'csp content security policy unsafe-inline nonce hash frame-ancestors report-only',note:'Pure text analysis: the page, its scripts and the reporting endpoints are never contacted. Directive and keyword support differs between browsers.'});
