"use strict";
// Imported scanner output is untrusted: it is only ever shown as text, and CSV export neutralises spreadsheet formulas.
const jsonlRows=s=>{const rows=[],bad=[];s.split(/\r?\n/).forEach((l,i)=>{if(!l.trim())return;try{const o=JSON.parse(l);if(o&&typeof o==='object'&&!Array.isArray(o))rows.push(o);else bad.push(i+1)}catch(e){bad.push(i+1)}});
if(!rows.length)fail('No valid JSON objects found. Expected JSONL: one JSON object per line.'+(bad.length?' First invalid line: '+bad[0]+'.':''));return{rows,bad,total:rows.length+bad.length}};
const jsonlNote=r=>'Parsed '+r.rows.length+' of '+r.total+' lines'+(r.bad.length?'; SKIPPED '+r.bad.length+' invalid line(s): '+r.bad.slice(0,20).join(', ')+(r.bad.length>20?' …':''):'')+'.\n';
const cell=v=>v===undefined||v===null||v===''?'-':String(Array.isArray(v)?v.join(','):typeof v==='object'?JSON.stringify(v):v).replace(/\s+/g,' ');
const csvCell=v=>{let x=v===undefined||v===null?'':String(Array.isArray(v)?v.join(';'):typeof v==='object'?JSON.stringify(v):v).replace(/\s+/g,' ');if(/^[=+\-@\t\r]/.test(x))x="'"+x;return /[",\n]/.test(x)?'"'+x.replace(/"/g,'""')+'"':x};
const csvOut=(head,rows)=>[head.join(','),...rows.map(r=>r.map(csvCell).join(','))].join('\n');
const scanDl=v=>v.fmt==='csv'?'csv':v.fmt==='json'?'json':'txt';
const scanFmt=[{v:'table',l:'Readable text'},{v:'csv',l:'CSV (export)'},{v:'json',l:'JSON (export)'}];
const scanQ={id:'q',label:'Filter (optional): keeps rows containing this text',type:'text'};
const hxRow=o=>[o.status_code,o.url,o.title,o.webserver,o.content_length];
add('httpxp','scan','HTTPX Output Parser','Turn httpx -json (JSONL) output into a table, then filter it and export CSV or JSON. Missing fields show as "-".',(s,v)=>{v=v&&typeof v==='object'?v:{};const r=jsonlRows(s),q=(v.q||'').trim().toLowerCase();
let rows=r.rows.filter(o=>(!v.st||String(o.status_code||'').startsWith(v.st))&&(!q||JSON.stringify(o).toLowerCase().includes(q)));const head=['status','url','title','webserver','length'];
if(v.fmt==='json')return JSON.stringify(rows,null,2);if(v.fmt==='csv')return csvOut(head,rows.map(hxRow));
return jsonlNote(r)+'Showing '+rows.length+' of '+r.rows.length+' after filters.\n\n'+(rows.length?head.join(' | ')+'\n'+rows.map(o=>hxRow(o).map(cell).join(' | ')).join('\n'):'No rows match the filters.')},
{fields:[scanQ,{id:'st',label:'Status class',type:'select',options:[{v:'',l:'Any status'},{v:'2',l:'2xx'},{v:'3',l:'3xx'},{v:'4',l:'4xx'},{v:'5',l:'5xx'}]},{id:'fmt',label:'Output',type:'select',options:scanFmt}],dlext:scanDl,
ex:'{"url":"https://a.example","status_code":200,"title":"Home","webserver":"nginx","content_length":1234}\n{"url":"https://b.example","status_code":403}',note:'Parses output you already have. This tool does not scan or probe anything. CSV cells starting with = + - @ are prefixed with an apostrophe so spreadsheets do not run them as formulas.'});
const NSEV=['critical','high','medium','low','info','unknown'],nSev=o=>cell((o.info||{}).severity).toLowerCase().replace(/^-$/,'unknown'),nRow=o=>[nSev(o),o['template-id'],(o.info||{}).name,o['matched-at']||o.host];
add('nucp','scan','Nuclei Output Parser','Group nuclei -jsonl findings by severity, then filter and export CSV or JSON. Findings are scanner candidates that need manual verification.',(s,v)=>{v=v&&typeof v==='object'?v:{};const r=jsonlRows(s),q=(v.q||'').trim().toLowerCase();
const rows=r.rows.filter(o=>(!v.sev||nSev(o)===v.sev)&&(!q||JSON.stringify(o).toLowerCase().includes(q)));if(v.fmt==='json')return JSON.stringify(rows,null,2);if(v.fmt==='csv')return csvOut(['severity','template-id','name','matched-at'],rows.map(nRow));
const g={};rows.forEach(o=>{const sev=nSev(o);(g[sev]=g[sev]||[]).push('  ['+cell(o['template-id'])+'] '+cell((o.info||{}).name)+'  @ '+cell(o['matched-at']||o.host))});
const keys=[...NSEV.filter(k=>g[k]),...Object.keys(g).filter(k=>!NSEV.includes(k)).sort()];return jsonlNote(r)+'Showing '+rows.length+' of '+r.rows.length+' after filters.\n\n'+(keys.length?keys.map(k=>k.toUpperCase()+' ('+g[k].length+')\n'+g[k].join('\n')).join('\n\n'):'No findings match the filters.')},
{fields:[scanQ,{id:'sev',label:'Severity',type:'select',options:[{v:'',l:'All severities'},...NSEV.map(x=>({v:x,l:x}))]},{id:'fmt',label:'Output',type:'select',options:[{v:'table',l:'Grouped by severity'},...scanFmt.slice(1)]}],dlext:scanDl,
ex:'{"template-id":"exposed-panel","info":{"name":"Admin Panel","severity":"High"},"matched-at":"https://a.example/admin"}\n{"template-id":"tech-detect","info":{"name":"Nginx","severity":"info"},"host":"https://b.example"}',note:'Scanner output can contain false positives. Reproduce each finding manually before reporting.'});
