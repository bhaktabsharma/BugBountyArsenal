"use strict";
// Shared helpers for the analyzers. A finding is {l: level, a: area, m: message, f: recommendation}.
// Levels describe an observation about pasted data and never a confirmed vulnerability: weak > review > info > good.
const fnd=(l,a,m,f)=>({l,a,m,f:f||''});
const FLV={weak:'WEAK',review:'REVIEW',info:'INFO',good:'OK'},FORD=['weak','review','info','good'];
const fcount=rows=>{const c={weak:0,review:0,info:0,good:0};rows.forEach(r=>c[r.l]++);return c};
const fsort=rows=>rows.map((r,i)=>[r,i]).sort((a,b)=>FORD.indexOf(a[0].l)-FORD.indexOf(b[0].l)||a[1]-b[1]).map(x=>x[0]);
const fsummary=rows=>{const c=fcount(rows);return'Summary: '+c.weak+' weak, '+c.review+' to review, '+c.info+' informational, '+c.good+' fine'};
const ftext=rows=>rows.map(r=>FLV[r.l].padEnd(7)+' '+r.a+(r.m?': '+r.m:'')+(r.f?'\n        Fix: '+r.f:'')).join('\n');
const fjson=(tool,rows,extra)=>JSON.stringify(Object.assign({tool,note:'Static analysis of pasted data. Observations are leads, not confirmed vulnerabilities.',summary:fcount(rows),findings:rows.map(r=>({level:r.l,area:r.a,message:r.m,recommendation:r.f||null}))},extra||{}),null,2);
const fdl=v=>v&&v.fmt==='json'?'json':'txt';
const FMT_FIELD={id:'fmt',label:'Output',type:'select',options:[{v:'text',l:'Readable text'},{v:'json',l:'JSON (export)'}]};
// Header text -> list of [lowercased name, value], duplicates kept in order. Lines without a valid "Name: value" shape are ignored.
const hdrList=s=>{const o=[];lines(s).forEach(l=>{const i=l.indexOf(':');if(i>0){const k=l.slice(0,i).trim();if(/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(k))o.push([k.toLowerCase(),l.slice(i+1).trim()])}});return o};
const hdrMap=list=>{const m=Object.create(null);for(const[k,v]of list)(m[k]=m[k]||[]).push(v);return m};
const fopts=v=>v&&typeof v==='object'?v:{};
