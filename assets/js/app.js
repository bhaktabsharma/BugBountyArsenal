"use strict";
const app=$('#m');let cur=null,sel=0,res=[];
const fav=()=>{const v=LS.get('bba_fav',[]);return Array.isArray(v)?v.filter(x=>typeof x==='string'):[]};
const byIds=ids=>(Array.isArray(ids)?ids:[]).map(i=>T.find(t=>t.id===i)).filter(Boolean);
const cardsEl=a=>el('div',{class:'cards'},a.map(t=>el('a',{class:'card',href:'#/tool/'+t.id},el('b',{},t.name),el('span',{},t.desc))));
const secEl=(h,arr,empty)=>[el('h2',{},h),arr.length?cardsEl(arr):el('p',{class:'mu'},empty)];
const ext=(p,cls,body)=>el('a',{class:cls,href:p.url,target:'_blank',rel:'noopener noreferrer','data-project':p.id,'aria-label':p.cta+': '+p.name+' (opens in a new tab)'},...body);
const reconHero=p=>el('section',{class:'rq',id:'reconql','aria-labelledby':'rq-h'},el('div',{class:'rq-t'},el('div',{class:'rq-b'},el('span',{class:'pj-i','aria-hidden':'true'},p.icon),el('b',{},p.name),el('span',{class:'rq-k'},'Connected project')),el('h2',{id:'rq-h'},p.headline),el('p',{},p.desc),
el('a',{class:'rq-cta',href:p.url,target:'_blank',rel:'noopener noreferrer','data-project':p.id,'aria-label':p.cta+' (opens in a new tab)'},p.cta,el('span',{'aria-hidden':'true'},' ↗'))),
el('ul',{class:'rq-f','aria-label':'ReconQL features'},p.features.map(f=>el('li',{},f))));
const sideCard=p=>ext(p,'pj',[el('div',{class:'pj-h'},el('span',{class:'pj-i','aria-hidden':'true'},p.icon),el('b',{},p.name)),el('p',{},p.tag),el('ul',{class:'pj-f'},p.features.map(f=>el('li',{},f))),el('span',{class:'pj-c'},p.cta+' ↗')]);
function nav(){const h=location.hash||'#/',a=(href,label,count)=>el('a',{href,class:h===href?'on':null,'aria-current':h===href?'page':null},label,count!=null?el('small',{},count):null),hd=x=>el('div',{class:'mu sbh'},x),live=PROJECTS.filter(projOk);
$('#sb').replaceChildren(el('div',{class:'logo'},'🎯 Bug Bounty ',el('i',{},'Arsenal')),a('#/','Dashboard'),a('#/fav','Favorites',byIds(fav()).length),hd('Tool categories'),...Object.entries(CATS).map(([k,v])=>a('#/cat/'+k,v,T.filter(t=>t.cat===k).length)),
live.length?hd('External projects'):null,...live.map(p=>el('a',{class:'ext',href:p.url,target:'_blank',rel:'noopener noreferrer','aria-label':p.name+' (opens in a new tab)'},el('span',{},p.icon+' '+p.name),el('small',{},'↗'))),el('div',{style:'flex:1'}),a('#/settings','Settings & Privacy'),el('div',{class:'mu',style:'padding:10px;font-size:12px'},'For authorized testing only'))}
function home(notice){cur=null;const notes=[...(notice?[notice]:[]),...MIGRATION_NOTES.splice(0)],n=LS.keys().length;
app.replaceChildren(...[el('section',{class:'hero'},el('h1',{},'Bug Bounty Arsenal'),el('p',{class:'mu'},'Browser-based analysis tools for bug bounty hunters and web security researchers: inspect HTTP traffic, tokens, APIs and scanner output, use cryptographic utilities, and write up findings. Everything runs locally in your browser.'),
...notes.map(x=>el('p',{class:'note',role:'status'},x)),
el('button',{class:'sr',onclick:openPal,style:'margin-top:12px;width:100%;max-width:560px'},el('span',{},'Search all '+T.length+' tools…'),el('kbd',{},'Ctrl K'))),
el('div',{id:'projects'},...PROJECTS.filter(projOk).map(p=>p.featured?reconHero(p):sideCard(p))),
el('h2',{},'Tool categories'),el('div',{class:'cards'},Object.entries(CATS).map(([k,v])=>el('a',{class:'card',href:'#/cat/'+k},el('b',{},v),el('span',{},T.filter(t=>t.cat===k).length+(T.filter(t=>t.cat===k).length===1?' tool':' tools'))))),
secEl('Favorites',byIds(fav()),'Open a tool and press ☆ to pin it here.'),
secEl('Recently used',byIds(LS.get('bba_rec',[])),'Tools you open will appear here.'),
el('h2',{},'Local data and privacy'),
el('p',{class:'mu'},'This site keeps '+n+' small preference '+(n===1?'entry':'entries')+' in this browser (theme, favorites, recents, request-history switches) and nothing else, unless you turn on request history in the HTTP Workbench: then redacted entries are kept in IndexedDB. ',el('a',{href:'#/settings',style:'color:var(--bl)'},'Review or clear it.')),
el('p',{class:'note'},'Privacy: every tool runs in your browser and nothing you enter is uploaded. This site loads no analytics and no third-party scripts, fonts or images. The HTTP Request Workbench sends only the request you configure, to the URL you enter. Links marked ↗ open other sites in a new tab; nothing from this page is sent to them. These tools analyze data you supply and do not scan targets. Use them only on targets you are authorized to test.')].flat())}
function list(title,arr,empty){cur=null;app.replaceChildren(el('div',{class:'crumb'},el('a',{href:'#/'},'Dashboard'),' / '+title),el('h1',{},title),el('br'),arr.length?cardsEl(arr):el('p',{class:'mu'},empty))}
function setFav(){const b=$('#fv');if(b&&cur){const f=fav().includes(cur.id);b.textContent=f?'★':'☆';b.setAttribute('aria-pressed',f)}}
function toggleFav(){if(!cur)return;const f=fav(),i=f.indexOf(cur.id);i<0?f.push(cur.id):f.splice(i,1);LS.set('bba_fav',f);setFav();nav()}
function setSidebar(o){$('#sb').classList.toggle('open',o);$('#scrim').hidden=!o;$('#mb').setAttribute('aria-expanded',String(o))}
