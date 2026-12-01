"use strict";
// Dev-only. Run: cd tests && npm i && npm test
const {load,tick,ROOT}=require('./lib'),fs=require('fs'),path=require('path');let fails=0;
const ok=(c,m)=>{if(!c){fails++;console.log('FAIL',m)}else console.log('ok  ',m)};
const EXPECT=['HTTP & Request Analysis','Authentication & Session Analysis','API & Data Analysis','JavaScript Analysis','HTML & Third-Party Resources','Cryptography & Encoding','Scan Results & Analysis','Findings & Reporting','Security Knowledge Base'];
(async()=>{
 // static checks
 const html=fs.readFileSync(path.join(ROOT,'index.html'),'utf8'),css=fs.readdirSync(path.join(ROOT,'assets/css')).map(f=>fs.readFileSync(path.join(ROOT,'assets/css',f),'utf8')).join('');
 ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html),'no inline <script> (CSP-ready)');
 ok(!/<(?:link|script|img|iframe|source|video|audio)\b[^>]*(?:src|href)="(?:\/|https?:)/i.test(html),'no root-absolute or external asset URLs (link/script/img) in index.html');
 ok(!/<a[^>]*href="https?:/i.test(html),'index.html has no hard-coded external links (project links come from assets/js/projects.js)');
 ok(!/@import|url\(\s*['"]?https?:/.test(css),'no external CSS imports');
 // main load
 const A=await load();
 ok(A.errs.length===0,'loads from a project-site prefix with no errors '+JSON.stringify(A.errs));
 ok(A.ext.length===0,'zero requests outside the site '+JSON.stringify(A.ext));
 const ids=A.ev('T.map(t=>t.id)'),cats=A.ev('Object.entries(CATS)');
 ok(ids.length===new Set(ids).size,ids.length+' tools, unique ids');
 ok(JSON.stringify(cats.map(c=>c[1]))===JSON.stringify(EXPECT),'9 tool categories match the agreed navigation names/order');
 ok(cats.every(([k])=>A.ev(`T.some(t=>t.cat==='${k}')`)),'every category has at least one tool');
 ok(A.ev("T.every(t=>Object.hasOwn(CATS,t.cat))"),'every tool belongs to a known category');
 ok(!ids.includes('dork')&&!ids.includes('sub')&&!A.ev("Object.hasOwn(CATS,'recon')"),'dork generator, subdomain cleaner and Reconnaissance category are gone');
 const OLD='reqb hdr cook urlp cors urle urldc hte htd b64e b64d hxe hxd une und r13 xssp sqlp sqle jwt jwtc idor jf jm jpe jdiff xmlf gqlf oapi ssrfp xxep lfip hSHA1 hSHA256 hSHA384 hSHA512 hmac hid ent md5 bin dec caesar xor fhash httpxp nucp cvss rep kb urlx urld parx mail ips jse sub dork'.split(' '),AL=A.ev('ALIASES'),RM=A.ev('REMOVED'),unres=OLD.filter(i=>!(ids.includes(i)||(AL[i]&&ids.includes(AL[i].split('/')[0]))||RM[i]));
 ok(OLD.length===58&&unres.length===0,'all 58 original tool ids still resolve (kept, aliased to a merged tool, or explained as removed) '+JSON.stringify(unres));
 ok(ids.length===31,'31 tools after cleanup plus the new analyzers (got '+ids.length+')');
 const NOPAY=['xssp','sqlp','idor','ssrfp','xxep','lfip','jdiff','jse'];ok(NOPAY.every(i=>!ids.includes(i)),'removed payload tools and merged duplicates are not registered');
 ok(A.ev("T.find(t=>t.id==='httpxp').cat")==='scan'&&A.ev("T.find(t=>t.id==='nucp').cat")==='scan','HTTPX and Nuclei parsers live in Scan Results & Analysis');
 const exBad=[];for(const id of ids){if(A.ev(`T.find(t=>t.id==='${id}').page!==undefined`))continue;await A.go('#/tool/'+id);const d=A.w.document,sel=d.querySelector('#m section select'),modes=sel?[...sel.options].map(o=>o.value):[null];
  for(const m of modes){if(sel)sel.value=m;const b=d.querySelector('#ex');if(b)b.click();await tick(30);const o=d.querySelector('#out');if(o.className==='err')exBad.push(id+(m?'/'+m:'')+': '+o.textContent.slice(0,80))}}
 ok(exBad.length===0,'every tool, in every mode, runs its Example through the real UI '+JSON.stringify(exBad));
 const routes=['#/','#/fav','#/settings',...cats.map(c=>'#/cat/'+c[0]),...ids.map(i=>'#/tool/'+i)],empty=[];
 for(const r of routes){await A.go(r);if(!A.w.document.querySelector('#m').textContent.trim())empty.push(r)}
 ok(empty.length===0,routes.length+' routes render content '+JSON.stringify(empty));
 // navigation
 await A.go('#/');const sb=A.w.document.querySelector('#sb');
 ok(sb.querySelectorAll('a[href^="#/cat/"]').length===9&&!!sb.querySelector('a[href="#/settings"]')&&!!sb.querySelector('a[href="#/"]'),'sidebar: Dashboard + 9 categories + Settings & Privacy');
 const h2=[...A.w.document.querySelectorAll('#m h2')].map(x=>x.textContent);
 ok(['Start With Reconnaissance','Tool categories','Favorites','Recently used','Local data and privacy'].every(x=>h2.includes(x))&&!!A.w.document.querySelector('#m button.sr'),'dashboard: search, favorites, recents, categories, local-data status, privacy note');
 // router safety (was: #/cat/constructor printed function source)
 for(const r of ['#/cat/constructor','#/cat/__proto__','#/tool/constructor','#/tool/','#/zzz']){await A.go(r);ok(!/native code|function/.test(A.w.document.querySelector('#m').textContent),'router: '+r+' does not leak object internals')}
 await A.go('#/tool/dork');ok(/Dork Generator was removed/.test(A.w.document.querySelector('#m').textContent),'removed tool link shows an explanation, not a blank page');
 // workbench renders; external recon link (details in workbench.test.js)
 const d=A.w.document;
 await A.go('#/tool/reqb');ok(!!d.querySelector('#wb-url')&&!!d.querySelector('#wb-send'),'HTTP Workbench page renders');
 await A.go('#/');const hero=d.querySelector('#m .hero'),rq=d.querySelector('#projects section.rq'),hh=d.querySelector('#projects a.pj[data-project=hashhunter]'),cat=[...d.querySelectorAll('#m h2')].find(x=>x.textContent==='Tool categories');
 const U={reconql:'https://bhaktabsharma.github.io/ReconQL-Passive-Recon-Console/',hashhunter:'https://bhaktabsharma.github.io/HashHunter/'};
 ok(rq&&/Start With Reconnaissance/.test(rq.querySelector('h2').textContent)&&/Discover and organize your reconnaissance research with ReconQL — a dedicated passive reconnaissance and Google Dorking workspace\./.test(rq.textContent),'ReconQL hero has the requested title and description');
 ok(['Google Dorking','Google, Bing and DuckDuckGo','Search operators','Passive reconnaissance'].every(f=>[...rq.querySelectorAll('.rq-f li')].some(x=>x.textContent===f)),'ReconQL hero lists the four requested features');
 const rc=rq.querySelector('a.rq-cta');ok(rc&&rc.href===U.reconql&&rc.target==='_blank'&&rc.rel==='noopener noreferrer'&&/^Open ReconQL/.test(rc.textContent),'Open ReconQL button: correct URL, new tab, noopener noreferrer');
 ok(hh&&hh.href===U.hashhunter&&hh.target==='_blank'&&hh.rel==='noopener noreferrer'&&/Open HashHunter/.test(hh.textContent)&&/Hash Analysis, Cryptography & Encoding Toolkit/.test(hh.textContent),'HashHunter secondary card: correct URL, text, new tab, noopener noreferrer');
 ok(hero&&hero.compareDocumentPosition(rq)&4&&rq.compareDocumentPosition(hh)&4&&hh.compareDocumentPosition(cat)&4,'order: intro, ReconQL hero, HashHunter card, then the tool catalogue');
 ok(!d.querySelector('iframe,embed,object')&&!/Coming soon|Your next project/i.test(d.querySelector('#m').textContent),'no iframes and no placeholder project card');
 ok(d.querySelectorAll('#sb a[target=_blank]').length===2&&[...d.querySelectorAll('#m a[target=_blank], #sb a[target=_blank]')].every(a=>a.rel==='noopener noreferrer'&&!/[?#]/.test(a.href)),'external links (hero, card, sidebar) open safely and carry no query or fragment');
 // migration
 const M=await load({seed:w=>{w.localStorage.setItem('bba_reqhist',JSON.stringify([{method:'GET',url:'https://x',headers:'Authorization: Bearer OLD_SECRET',body:'pw=1'}]));
   w.localStorage.setItem('bba_fav',JSON.stringify(['jwt','dork','<img src=x onerror=window.__pwn=1>',42]));w.localStorage.setItem('bba_rec',JSON.stringify(['sub','urld','urld','extract','urlx']))}});
 const ml=M.ls();
 ok(!('bba_reqhist' in ml)&&!/OLD_SECRET/.test(JSON.stringify(ml)),'migration: old plaintext request history deleted');
 ok(ml.bba_fav==='["jwt"]'&&ml.bba_rec==='["dedupe"]','migration: favorites/recents pruned to existing tools, deduplicated, junk dropped');
 const mt=M.w.document.querySelector('#m'); // first render after load: notices are shown once, then cleared
 ok(/request history from an earlier version was deleted/.test(mt.textContent)&&/dork/.test(mt.textContent)&&!mt.querySelector('img'),'migration: first dashboard render tells the user what was deleted/removed; stored markup not rendered');
 const T2=await load({seed:w=>{w.localStorage.setItem('bba_fav','"oops"');w.localStorage.setItem('bba_rec','{"a":1}')}});
 ok(T2.errs.length===0&&T2.ls().bba_fav==='[]'&&T2.ls().bba_rec==='[]','tampered (non-array) favorites/recents are reset without errors');
 // settings
 const S=await load({seed:w=>{w.localStorage.setItem('bba_fav','["jwt"]');w.localStorage.setItem('bba_theme','"dark"');w.localStorage.setItem('bba_<b>weird','x')}});
 await S.go('#/settings');const sd=S.w.document,btn=t=>[...sd.querySelectorAll('#m button')].find(b=>b.textContent.startsWith(t));
 ok(sd.querySelectorAll('.tbl tbody tr').length===3&&!sd.querySelector('.tbl b')&&/Not recognised/.test(sd.querySelector('.tbl').textContent),'settings lists real stored keys (unknown key flagged, key name not parsed as HTML)');
 btn('Clear favorites').click();ok(!('bba_fav' in S.ls())&&'bba_theme' in S.ls(),'clear favorites/recents leaves theme intact');
 btn('Clear all').click();ok(Object.keys(S.ls()).filter(k=>k.startsWith('bba_')).length===0,'clear all removes every bba_* key');
 console.log(fails?`\n${fails} FAILED`:'\nall checks passed');process.exit(fails?1:0)})();
