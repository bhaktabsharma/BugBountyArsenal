"use strict";
let palFrom=null;
const palOpen=()=>!$('#pal').hidden;
function draw(){const q=$('#pq').value.toLowerCase().split(/\s+/).filter(Boolean);
res=T.filter(t=>{const h=(t.name+' '+t.desc+' '+CATS[t.cat]+' '+(t.kw||'')).toLowerCase();return q.every(x=>h.includes(x))}).sort((a,b)=>(+q.every(x=>b.name.toLowerCase().includes(x)))-(+q.every(x=>a.name.toLowerCase().includes(x)))).slice(0,30);sel=Math.min(sel,Math.max(res.length-1,0));
$('#pl').replaceChildren(...(res.length?res.map((t,i)=>el('a',{href:'#/tool/'+t.id,id:'po'+i,role:'option',tabindex:'-1','aria-selected':String(i===sel),class:i===sel?'sel':null},el('b',{},t.name),el('span',{},CATS[t.cat]))):[el('p',{class:'mu',role:'status',style:'padding:16px;margin:0'},'No tools match. Try a vulnerability or tool name.')]));
$('#pq').setAttribute('aria-activedescendant',res.length?'po'+sel:'');const s=$('#pl .sel');if(s)s.scrollIntoView({block:'nearest'})}
function openPal(){if(palOpen())return;palFrom=document.activeElement;$('#pal').hidden=false;$('#app').inert=true;$('#pq').value='';sel=0;draw();$('#pq').focus()}
function closePal(){if(!palOpen())return;$('#pal').hidden=true;$('#app').inert=false;const f=palFrom;palFrom=null;if(f&&f.focus)f.focus()}
$('#sq').onclick=openPal;$('#pal').onclick=e=>{if(e.target.id==='pal')closePal()};
$('#pq').oninput=()=>{sel=0;draw()};
$('#pq').onkeydown=e=>{if(e.key==='ArrowDown'){e.preventDefault();sel=Math.min(sel+1,res.length-1);draw()}else if(e.key==='ArrowUp'){e.preventDefault();sel=Math.max(sel-1,0);draw()}
else if(e.key==='Tab'){e.preventDefault()}
else if(e.key==='Enter'&&res[sel]){e.preventDefault();const h='#/tool/'+res[sel].id;palFrom=$('#m');if(location.hash===h)closePal();else location.hash=h}};
document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&(e.key==='k'||e.key==='/')){e.preventDefault();openPal()}
else if(e.key==='Escape'){if(palOpen())closePal();else if($('#sb').classList.contains('open')){setSidebar(false);$('#mb').focus()}}});
