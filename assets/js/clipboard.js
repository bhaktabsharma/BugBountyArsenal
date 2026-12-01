"use strict";
async function copyText(text,btn){const label=btn?btn.textContent:'';let msg='Copied';
try{await navigator.clipboard.writeText(text)}catch(e){try{const ta=el('textarea',{style:'position:fixed;left:-9999px'});ta.value=text;document.body.append(ta);ta.select();const ok=document.execCommand('copy');ta.remove();if(!ok)throw 0}catch(x){msg='Press Ctrl+C'}}
if(btn){btn.textContent=msg;setTimeout(()=>{btn.textContent=label},1500)}}
// Save text as a file download (used by tools that build their own export buttons).
function downloadText(name,mime,text){const u=URL.createObjectURL(new Blob([text],{type:mime+';charset=utf-8'})),a=el('a',{href:u,download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),500)}
