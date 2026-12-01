"use strict";
// Real-browser checks (Chrome via puppeteer-core): layout at desktop and phone widths, keyboard use, file uploads, print view, console errors.
// Skipped automatically when no Chrome is available. Set CHROME_PATH to run it. SHOTS=1 also writes README screenshots to ../docs/screenshots.
const fs=require('fs'),path=require('path'),http=require('http'),crypto=require('crypto'),os=require('os');
const ROOT=path.resolve(__dirname,'..'),PFX='/BugBountyArsenal-Tools/',TYPES={'.js':'application/javascript','.css':'text/css','.html':'text/html','.json':'application/json','.png':'image/png'};
const cands=[process.env.CHROME_PATH,'/usr/bin/google-chrome','/usr/bin/google-chrome-stable','/usr/bin/chromium','/usr/bin/chromium-browser','/tmp/chromium'].filter(Boolean),chrome=cands.find(p=>fs.existsSync(p));
let puppeteer;try{puppeteer=require('puppeteer-core')}catch(e){}
if(!chrome||!puppeteer){console.log('browser tests skipped (no Chrome found or puppeteer-core missing; set CHROME_PATH)');process.exit(0)}
let fails=0,n=0;const ok=(c,m)=>{n++;if(!c){fails++;console.log('FAIL',m)}};
const srv=http.createServer((q,s)=>{const u=decodeURIComponent(q.url.split(/[?#]/)[0]);if(!u.startsWith(PFX)){s.writeHead(404);s.end();return}const f=path.join(ROOT,u.slice(PFX.length)||'index.html'),ff=fs.existsSync(f)&&fs.statSync(f).isDirectory()?path.join(f,'index.html'):f;
if(!ff.startsWith(ROOT)||!fs.existsSync(ff)){s.writeHead(404);s.end('nf');return}s.writeHead(200,{'Content-Type':TYPES[path.extname(ff)]||'text/plain'});s.end(fs.readFileSync(ff))});
(async()=>{await new Promise(r=>srv.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+srv.address().port+PFX;
const br=await puppeteer.launch({executablePath:chrome,headless:'shell',args:['--no-sandbox','--disable-gpu','--disable-dev-shm-usage','--single-process','--no-zygote']});
const errs=[],ext=[];const mk=async(w,h,scheme)=>{const p=await br.newPage();await p.setViewport({width:w,height:h,deviceScaleFactor:1,isMobile:w<600,hasTouch:w<600});await p.emulateMediaFeatures([{name:'prefers-color-scheme',value:scheme||'dark'}]);
p.on('console',m=>{if(m.type()==='error'||m.type()==='warning')errs.push(m.text())});p.on('pageerror',e=>errs.push(String(e)));p.on('request',r=>{if(!r.url().startsWith(base)&&!r.url().startsWith('data:')&&!r.url().startsWith('blob:'))ext.push(r.url())});return p};
const go=async(p,h)=>{await p.goto(base+(h||''),{waitUntil:'load'});await new Promise(r=>setTimeout(r,200))};
const shot=async(p,name)=>{if(process.env.SHOTS){fs.mkdirSync(path.join(ROOT,'docs/screenshots'),{recursive:true});await p.screenshot({path:path.join(ROOT,'docs/screenshots',name+'.png')})}};
// ---------- desktop dashboard
const d=await mk(1280,800);await go(d);
const L=await d.evaluate(()=>{const r=s=>{const e=document.querySelector(s);if(!e)return null;const b=e.getBoundingClientRect();return{x:b.x,y:b.y,w:b.width,h:b.height,b:b.bottom}};return{rq:r('.rq'),cta:r('.rq-cta'),hh:r('a.pj'),proj:r('#projects'),h1:r('.hero h1'),sw:document.documentElement.scrollWidth,iw:innerWidth,sb:r('#sb'),cat:[...document.querySelectorAll('#m h2')].find(x=>x.textContent==='Tool categories').getBoundingClientRect().y}});
ok(L.rq&&L.proj&&Math.abs(L.rq.w-L.proj.w)<2,'desktop: ReconQL hero spans the full width of the project area ('+(L.rq&&Math.round(L.rq.w))+'px)');
ok(L.cta.y+L.cta.h<800,'desktop: the Open ReconQL button is visible on the first screen (bottom at '+Math.round(L.cta.b)+'px of 800)');
ok(L.rq.b<=L.hh.y+1&&L.hh.b<=L.cat,'desktop: order ReconQL hero, HashHunter card, then categories');ok(L.hh.h<L.rq.h,'desktop: HashHunter card is secondary (smaller than the ReconQL hero)');
ok(L.sw<=L.iw,'desktop: no horizontal scrolling');
const cols=await d.evaluate(()=>getComputedStyle(document.querySelector('.rq-f')).gridTemplateColumns.split(' ').length);ok(cols===2,'desktop: ReconQL feature grid has two columns');
// theme toggle
const bg1=await d.evaluate(()=>getComputedStyle(document.body).backgroundColor);await d.click('#th');await new Promise(r=>setTimeout(r,150));const bg2=await d.evaluate(()=>getComputedStyle(document.body).backgroundColor);ok(bg1!==bg2,'theme: toggling changes the page background ('+bg1+' -> '+bg2+')');
const lc=await d.evaluate(()=>{const c=getComputedStyle(document.querySelector('.rq-cta'));return[c.color,c.backgroundColor]});const lum=s=>{const m=s.match(/\d+(\.\d+)?/g).map(Number).slice(0,3).map(v=>{v/=255;return v<=0.03928?v/12.92:Math.pow((v+0.055)/1.055,2.4)});return .2126*m[0]+.7152*m[1]+.0722*m[2]},ratio=(a,b)=>{const x=lum(a),y=lum(b);return(Math.max(x,y)+.05)/(Math.min(x,y)+.05)};ok(ratio(lc[0],lc[1])>=4.5,'light theme: Open ReconQL button contrast is at least 4.5:1 ('+ratio(lc[0],lc[1]).toFixed(1)+')');
await shot(d,'dashboard-light');await d.click('#th');await new Promise(r=>setTimeout(r,150));
const dk=await d.evaluate(()=>{const c=getComputedStyle(document.querySelector('.rq-cta'));return[c.color,c.backgroundColor]});ok(ratio(dk[0],dk[1])>=4.5,'dark theme: Open ReconQL button contrast is at least 4.5:1 ('+ratio(dk[0],dk[1]).toFixed(1)+')');
await shot(d,'dashboard-dark');
// keyboard: tab to the ReconQL button, focus ring visible, palette via keyboard
await go(d);let reached=false,ring=false;for(let i=0;i<30&&!reached;i++){await d.keyboard.press('Tab');reached=await d.evaluate(()=>document.activeElement&&document.activeElement.classList.contains('rq-cta'))}
ok(reached,'keyboard: Tab reaches the Open ReconQL button');if(reached){ring=await d.evaluate(()=>{const s=getComputedStyle(document.activeElement);return s.outlineStyle!=='none'&&parseFloat(s.outlineWidth)>=2});ok(ring,'keyboard: the focused ReconQL button shows a visible focus ring')}
await d.keyboard.down('Control');await d.keyboard.press('k');await d.keyboard.up('Control');await new Promise(r=>setTimeout(r,100));ok(await d.evaluate(()=>!document.querySelector('#pal').hidden&&document.activeElement.id==='pq'),'keyboard: Ctrl+K opens search with focus in the box');
await d.keyboard.type('csp');await new Promise(r=>setTimeout(r,100));await d.keyboard.press('Enter');await new Promise(r=>setTimeout(r,200));ok(await d.evaluate(()=>location.hash==='#/tool/csp'),'keyboard: typing and Enter opens the CSP Analyzer');
// ---------- tool pages in a real browser
await d.evaluate(()=>document.querySelector('#in').focus());await d.type('#in',"Content-Security-Policy: script-src 'self' 'unsafe-inline'; object-src 'none'");await new Promise(r=>setTimeout(r,400));ok(await d.evaluate(()=>/WEAK\s+script-src 'unsafe-inline'/.test(document.querySelector('#out').textContent)),'browser: CSP Analyzer output appears while typing');
await go(d,'#/tool/csp');await d.click('#ex');await new Promise(r=>setTimeout(r,300));await shot(d,'tool-csp');
await go(d,'#/tool/htmli');await d.click('#html-ex');await new Promise(r=>setTimeout(r,300));await shot(d,'tool-html-inspector');
ok(await d.evaluate(()=>{window.__pwn=0;return document.querySelectorAll('#html-out table tbody tr').length>5}),'browser: HTML inspector example produces a results table');
await go(d,'#/tool/oapi');await d.click('#ex');await new Promise(r=>setTimeout(r,300));await shot(d,'tool-openapi');
// untrusted HTML via a real DOMParser: nothing runs, nothing is requested
const pwn=await d.evaluate(async()=>{window.__pwn=0;location.hash='#/tool/htmli';await new Promise(r=>setTimeout(r,200));const i=document.querySelector('#html-in');i.value='<img src="https://evil.invalid/x.png" onerror="window.__pwn=1"><script>window.__pwn=1<\/script><script src="https://evil.invalid/a.js"><\/script><link rel="stylesheet" href="https://evil.invalid/s.css">';document.querySelector('#html-run').click();await new Promise(r=>setTimeout(r,500));return{p:window.__pwn,el:document.querySelectorAll('#m img,#m script,#m link').length}});
ok(pwn.p===0&&pwn.el===0&&!ext.some(u=>/evil\.invalid/.test(u)),'browser: imported hostile HTML ran no script, rendered no element and triggered no network request');
// file uploads in a real browser
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'bba-')),big=path.join(tmp,'big.bin');const buf=crypto.randomBytes(40*1048576+12345);fs.writeFileSync(big,buf);
await go(d,'#/tool/hash');await d.select('#f-alg','SHA-256');const fi=await d.$('#fl');const t0=Date.now();await fi.uploadFile(big);let sawProg=false;for(let i=0;i<200;i++){const t=await d.evaluate(()=>document.querySelector('#st').textContent);if(/Hashing… \d+%/.test(t))sawProg=true;if(/^\s*$/.test(t)&&i>2)break;await new Promise(r=>setTimeout(r,100))}
const hout=await d.evaluate(()=>document.querySelector('#out').textContent),want=crypto.createHash('sha256').update(buf).digest('hex');ok(hout.includes(want),'browser: 40 MB file hashed in chunks gives the correct SHA-256 ('+(Date.now()-t0)+' ms)');ok(sawProg,'browser: progress text is shown while hashing');
await d.evaluate(()=>{document.querySelector('#f-alg').value='SHA-512';});const fh=path.join(tmp,'page.html');fs.writeFileSync(fh,'<script src="https://cdn.example.net/x.js"></script>');await go(d,'#/tool/htmli');await (await d.$('#html-fl')).uploadFile(fh);await new Promise(r=>setTimeout(r,400));ok(await d.evaluate(()=>/cdn\.example\.net/.test(document.querySelector('#html-out').textContent)),'browser: uploaded HTML file is analyzed');
const huge=path.join(tmp,'huge.html');fs.writeFileSync(huge,Buffer.alloc(6*1048576,'a'));await (await d.$('#html-fl')).uploadFile(huge);await new Promise(r=>setTimeout(r,300));ok(await d.evaluate(()=>/the limit is 5 MB/.test(document.querySelector('#html-out').textContent)),'browser: oversized HTML upload is rejected with a message');
// print view of the report generator
await go(d,'#/tool/rep');await d.click('#rp-ex');await d.emulateMediaType('print');const pv=await d.evaluate(()=>{const v=s=>{const e=document.querySelector(s);return e&&getComputedStyle(e).display!=='none'&&e.getBoundingClientRect().height>0};return{print:v('#rp-print'),sb:v('#sb'),form:v('#rp-title'),h1:document.querySelector('#rp-print h1').textContent}});await d.emulateMediaType('screen');
ok(pv.print&&!pv.sb&&!pv.form&&/Example/.test(pv.h1),'browser: print view shows only the report (no sidebar or form)');
// ---------- phone width
const m=await mk(390,844);await go(m);
const M=await m.evaluate(()=>({sw:document.documentElement.scrollWidth,iw:innerWidth,menu:getComputedStyle(document.querySelector('#mb')).display,sbVis:getComputedStyle(document.querySelector('#sb')).visibility,cols:getComputedStyle(document.querySelector('.rq-f')).gridTemplateColumns.split(' ').length,cta:document.querySelector('.rq-cta').getBoundingClientRect().height,ctaW:document.querySelector('.rq-cta').getBoundingClientRect().width,rq:document.querySelector('.rq').getBoundingClientRect().width,fs:getComputedStyle(document.querySelector('.hero p')).fontSize}));
ok(M.sw<=M.iw,'phone: dashboard has no horizontal scroll');ok(M.menu!=='none'&&M.sbVis==='hidden','phone: menu button shown, sidebar hidden until opened');ok(M.cols===2,'phone: ReconQL features use a compact two-column grid');ok(M.cta>=44,'phone: Open ReconQL button is at least 44px tall ('+Math.round(M.cta)+'px)');ok(M.rq<=390,'phone: ReconQL hero fits the screen');
await m.click('#mb');await new Promise(r=>setTimeout(r,300));ok(await m.evaluate(()=>document.querySelector('#sb').classList.contains('open')&&document.querySelector('#mb').getAttribute('aria-expanded')==='true'),'phone: menu opens and exposes its state');await shot(m,'mobile-menu');await m.keyboard.press('Escape');await new Promise(r=>setTimeout(r,200));
await go(m);await shot(m,'mobile-dashboard');
const ids=await m.evaluate(()=>T.map(t=>t.id)),over=[];for(const id of ids){await m.evaluate(h=>{location.hash=h},'#/tool/'+id);await new Promise(r=>setTimeout(r,120));const o=await m.evaluate(()=>({sw:document.documentElement.scrollWidth,iw:innerWidth}));if(o.sw>o.iw+1)over.push(id+':'+o.sw)}
ok(over.length===0,'phone: none of the '+ids.length+' tool pages scrolls sideways '+JSON.stringify(over));
await m.evaluate(()=>{location.hash='#/tool/htmli'});await new Promise(r=>setTimeout(r,200));await m.evaluate(()=>document.querySelector('#html-ex').click());await new Promise(r=>setTimeout(r,300));ok(await m.evaluate(()=>document.documentElement.scrollWidth<=innerWidth&&!!document.querySelector('#html-out .tw')),'phone: the findings table scrolls inside its own container');await shot(m,'mobile-html-inspector');
ok(errs.length===0,'no console errors or warnings in any page '+JSON.stringify(errs.slice(0,3)));ok(ext.length===0,'no requests outside the site '+JSON.stringify(ext.slice(0,3)));
await br.close();srv.close();fs.rmSync(tmp,{recursive:true,force:true});console.log(fails?`${fails} FAILED of ${n}`:`browser tests: ${n} checks passed`);process.exit(fails?1:0)})().catch(e=>{console.log('browser test crashed:',e.message);process.exit(1)});
