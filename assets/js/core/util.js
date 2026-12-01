"use strict";
const $=(s,e=document)=>e.querySelector(s);
const lines=s=>s.split(/\r?\n/).map(x=>x.trim()).filter(Boolean),uniq=a=>[...new Set(a)];
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const enc=s=>new TextEncoder().encode(s);
const num=a=>a.map((x,i)=>(i+1)+'. '+x).join('\n');
const fail=m=>{throw Error(m)};
// Bytes -> text if valid UTF-8, otherwise a labelled hex preview (never silently emits U+FFFD garbage).
const bytesToText=u=>{try{return{ok:true,text:new TextDecoder('utf-8',{fatal:true}).decode(u)}}catch(e){return{ok:false,text:'[binary data, '+u.length+' bytes, not valid UTF-8]\nhex: '+hex(u.slice(0,512)).replace(/(..)/g,'$1 ').trim()+(u.length>512?' …':'')}}};
// Strict hex: allows whitespace , : separators and 0x / \x prefixes; rejects everything else and odd digit counts.
const hexBytes=s=>{const c=s.replace(/0x|\\x/gi,' '),m=/[^0-9a-fA-F\s,:]/.exec(c);if(m)fail('Invalid hex: unexpected character '+JSON.stringify(m[0]));const d=c.replace(/[\s,:]/g,'');if(d.length%2)fail('Invalid hex: odd number of digits ('+d.length+')');return Uint8Array.from(d.match(/../g)||[],h=>parseInt(h,16))};
// Strict Base64 / Base64URL (padding optional, one alphabet only).
const b64Bytes=s=>{s=s.replace(/\s+/g,'');const m=/[^A-Za-z0-9+/_=-]/.exec(s);if(m)fail('Not valid Base64: unexpected character '+JSON.stringify(m[0]));if(/[+/]/.test(s)&&/[-_]/.test(s))fail('Mixed Base64 and Base64URL alphabets');s=s.replace(/=+$/,'');if(s.includes('='))fail('Misplaced "=" padding');if(s.length%4===1)fail('Invalid Base64 length ('+s.length+' characters)');s=s.replace(/-/g,'+').replace(/_/g,'/');return Uint8Array.from(atob(s.padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0))};
const toB64=(u,url)=>{let b='';u.forEach(c=>b+=String.fromCharCode(c));const r=btoa(b);return url?r.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''):r};
const eqConst=(a,b)=>{let d=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)d|=(a.charCodeAt(i)||0)^(b.charCodeAt(i)||0);return d===0};
