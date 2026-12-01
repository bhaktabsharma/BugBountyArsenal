"use strict";
// Generic tool page. A tool is {id,cat,name,desc,fn,...}. fn(input, v):
//  - tools with `fields` receive v = {fieldId: value}; legacy tools with `opt` receive the option string.
// Optional: ex/exm (per-mode example)/exv (field values for the example), free, note, onFile(file,v,ctl) with ctl={progress(text),cancelled}, maxFile (number or fn(v)), dlext(v), empty.
const MAXTEXT=5*1024*1024,MAXLIVE=100000,fileLimit=(t,v)=>typeof t.maxFile==='function'?t.maxFile(v||{}):(t.maxFile||MAXTEXT);
const mbs=n=>n>=1048576?(+(n/1048576).toFixed(1))+' MB':Math.max(1,Math.round(n/1024))+' KB';
const recents=()=>{const v=LS.get('bba_rec',[]);return Array.isArray(v)?v.filter(x=>typeof x==='string'):[]};
const normKey=s=>String(s).toLowerCase().replace(/[^a-z0-9]/g,'');
function tool(t,preset){cur=t;LS.set('bba_rec',[t.id,...recents().filter(x=>x!==t.id)].slice(0,8));
if(t.page){t.page(t,preset);return}
const F=t.fields||(t.opt?[{id:'opt',label:t.opt,type:'text'}]:[]),fe={};
const fieldRows=F.flatMap(f=>{const id='f-'+f.id,c=f.type==='select'?el('select',{id},(f.options||[]).map(o=>el('option',{value:o.v},o.l))):el('input',{type:'text',id,autocomplete:'off',spellcheck:'false'});fe[f.id]=c;return[el('label',{for:id},f.label),c]});
const i=el('textarea',{id:'in',spellcheck:'false'}),out=el('pre',{id:'out',tabindex:'0',role:'region','aria-label':'Output','data-empty':t.empty||'Output appears here. Enter input, or press Example.'}),st=el('span',{id:'st',role:'status','aria-live':'polite'}),fl=el('input',{type:'file',id:'fl',class:'vh'}),stop=el('button',{id:'stop',type:'button',class:'dng'},'Cancel');stop.hidden=true;
let n=0,tm;
const vals=()=>Object.fromEntries(F.map(f=>[f.id,fe[f.id].value])),show=(txt,err)=>{out.textContent=txt;out.className=err?'err':''},bad=m=>{show('Error: '+m,1);st.textContent='Error'};
const run=async manual=>{const k=++n;
if(!i.value&&!t.free){show('');st.textContent='';return}
if(i.value.length>MAXTEXT){bad('input is '+mbs(i.value.length)+'; the limit is '+mbs(MAXTEXT)+'.');return}
if(!manual&&i.value.length>MAXLIVE){st.textContent='Large input ('+i.value.length.toLocaleString()+' characters): press Run to process it.';return}
try{const v=vals();for(const f of F)if(f.req&&!v[f.id].trim())throw Error(f.label+' is required');const r=String(await(t.fields?t.fn(i.value,v):t.fn(i.value,v.opt||'')));if(k===n){show(r);st.textContent='('+(r?r.split('\n').length:0)+' lines)'}}
catch(e){if(k===n)bad(e&&e.message||e)}};
const live=()=>{clearTimeout(tm);tm=setTimeout(run,150)};
i.addEventListener('input',live);i.addEventListener('keydown',e=>{if(e.key==='Enter'&&(e.ctrlKey||e.metaKey)){e.preventDefault();run(true)}});
Object.values(fe).forEach(c=>{c.addEventListener('input',live);c.addEventListener('change',live)});
const sf=F.find(f=>f.type==='select');
if(preset&&sf){const o=[...fe[sf.id].options].find(o=>normKey(o.value)===normKey(preset));if(o)fe[sf.id].value=o.value}
const setEx=()=>{i.value=(t.exm&&sf&&t.exm[fe[sf.id].value])||t.ex||'';if(t.exv)for(const[k,x]of Object.entries(t.exv))if(fe[k])fe[k].value=x;run(true)};
const clr=()=>{i.value='';F.forEach(f=>{fe[f.id].value=f.type==='select'?fe[f.id].options[0].value:''});run(true)};
const MIME={md:'text/markdown',csv:'text/csv',json:'application/json',txt:'text/plain'},dl=()=>{const x=t.dlext?t.dlext(vals()):'txt',u=URL.createObjectURL(new Blob([out.textContent],{type:(MIME[x]||'text/plain')+';charset=utf-8'})),a=el('a',{href:u,download:t.id+'.'+x});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),500)};
fl.addEventListener('change',async()=>{const f=fl.files&&fl.files[0];fl.value='';if(!f)return;const lim=fileLimit(t,vals());
if(f.size>lim){bad('"'+f.name+'" is '+mbs(f.size)+'; the limit for this tool is '+mbs(lim)+'.');return}
try{if(t.onFile){const ctl={cancelled:false,progress:x=>{st.textContent=x}};stop.hidden=false;stop.onclick=()=>{ctl.cancelled=true;st.textContent='Cancelling…'};st.textContent='Working…';show('');try{const r=String(await t.onFile(f,vals(),ctl));show(r);st.textContent=''}catch(e){if(ctl.cancelled){show('Cancelled. No file data was kept.');st.textContent=''}else throw e}finally{stop.hidden=true}}else{i.value=await f.text();await run(true)}}catch(e){bad(e&&e.message||e)}});
const btn=(id,txt,cls,fn)=>el('button',{id,type:'button',class:cls||null,onclick:fn},txt);
app.replaceChildren(el('div',{class:'crumb'},el('a',{href:'#/'},'Dashboard'),' / ',el('a',{href:'#/cat/'+t.cat},CATS[t.cat])),
el('div',{class:'hd'},el('h1',{},t.name),el('button',{id:'fv',type:'button',title:'Favorite','aria-label':'Toggle favorite',onclick:toggleFav})),
el('p',{class:'mu'},t.desc),el('span',{class:'badge'},'Runs locally. Nothing is sent anywhere.'),
el('div',{class:'grid'},
el('section',{},el('label',{for:'in'},'Input'),i,...fieldRows,el('div',{class:'row'},btn('run','Run','pri',()=>run(true)),t.ex?btn('ex','Example','',setEx):null,btn('clr','Clear','',clr),el('label',{class:'btn',style:'margin:0'},'Upload file',fl))),
el('section',{},el('label',{},'Output ',st),stop,out,el('div',{class:'row'},btn('cp','Copy','',e=>copyText(out.textContent,e.currentTarget)),btn('dl','Download','',dl)))),
t.note?el('p',{class:'note'},t.note):null);
setFav();if(t.free)run(true)}
