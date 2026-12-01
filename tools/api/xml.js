"use strict";
const xmlEsc=(s,attr)=>{s=s.replace(/&/g,'&amp;').replace(/</g,'&lt;');return attr?s.replace(/"/g,'&quot;'):s.replace(/>/g,'&gt;')};
const xmlPrint=(n,d)=>{const pad='  '.repeat(d);switch(n.nodeType){
case 1:{const at=[...n.attributes].map(a=>' '+a.name+'="'+xmlEsc(a.value,1)+'"').join(''),kids=[...n.childNodes].filter(c=>!(c.nodeType===3&&!c.nodeValue.trim()));
if(!kids.length)return pad+'<'+n.nodeName+at+'/>';
if(kids.length===1&&kids[0].nodeType===3)return pad+'<'+n.nodeName+at+'>'+xmlEsc(kids[0].nodeValue.trim())+'</'+n.nodeName+'>';
return pad+'<'+n.nodeName+at+'>\n'+kids.map(c=>xmlPrint(c,d+1)).join('\n')+'\n'+pad+'</'+n.nodeName+'>'}
case 3:return pad+xmlEsc(n.nodeValue.trim());case 4:return pad+'<![CDATA['+n.nodeValue+']]>';case 8:return pad+'<!--'+n.nodeValue+'-->';case 7:return pad+'<?'+n.target+(n.data?' '+n.data:'')+'?>';default:return''}};
const xmlDoctype=s=>{const i=s.search(/<!DOCTYPE/i);if(i<0)return null;let d=0,j=i+9,q=null;for(;j<s.length;j++){const c=s[j];if(q){if(c===q)q=null}else if(c==='"'||c==="'")q=c;else if(c==='[')d++;else if(c===']')d--;else if(c==='>'&&d<=0)break}return s.slice(i,j+1)};
add('xmlf','api','XML Formatter / Validator','Check well-formedness and pretty-print XML with a real parser. Comments, CDATA and processing instructions are kept.',s=>{const src=s.trim(),d=new DOMParser().parseFromString(src,'application/xml'),e=d.querySelector('parsererror');if(e)fail((e.textContent.trim().split('\n')[0]||'XML is not well-formed').slice(0,300));
const decl=/^<\?xml[^?]*\?>/i.exec(src),dt=xmlDoctype(src),o=[];if(decl)o.push(decl[0]);if(dt)o.push(dt);[...d.childNodes].forEach(n=>{const x=xmlPrint(n,0);if(x)o.push(x)});
return o.join('\n')+(dt?'\n\nNote: a DOCTYPE is present and is shown as written. The browser parser expands internal entities in the formatted body and never fetches external ones, so this view cannot demonstrate XXE; test the real target.':'')},{ex:'<?xml version="1.0"?><root a="1"><!-- note --><item id="1">x &amp; y</item><item/></root>',note:'Pretty-printing trims whitespace around text, so it is not byte-for-byte round-trip safe for whitespace-sensitive documents.'});
