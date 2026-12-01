"use strict";
add('cook','auth','Cookie Security Analyzer','Check Set-Cookie headers for Secure, HttpOnly, SameSite, name prefixes, scope and lifetime. A request Cookie header is listed by name only.',s=>{const out=[];
lines(s).forEach(l0=>{if(/^cookie:/i.test(l0)){const ps=l0.replace(/^cookie:\s*/i,'').split(';').map(x=>x.trim()).filter(Boolean);out.push('Request Cookie header: '+ps.length+' cookie(s)');ps.forEach(p=>{const e=p.indexOf('=');out.push('  '+(e<0?p:p.slice(0,e))+(e<0?'':'  ('+(p.length-e-1)+' char value)'))});out.push('  A request header carries no attributes; analyze the Set-Cookie response header instead.','');return}
const l=l0.replace(/^set-cookie:\s*/i,''),p=l.split(';').map(x=>x.trim()),nv=p[0],eq=nv.indexOf('=');if(eq<1){out.push('Skipped (not name=value): '+JSON.stringify(l0.slice(0,60)),'');return}
const name=nv.slice(0,eq),at=Object.create(null);p.slice(1).forEach(x=>{const j=x.indexOf('='),k=(j<0?x:x.slice(0,j)).trim().toLowerCase();at[k]=j<0?true:x.slice(j+1).trim()});
const ss=typeof at.samesite==='string'?at.samesite.toLowerCase():null,r=[];
r.push('Secure:   '+(at.secure?'yes':'NO'),'HttpOnly: '+(at.httponly?'yes':'NO'),'SameSite: '+(ss?ss[0].toUpperCase()+ss.slice(1):'NOT SET (browsers default to Lax)'));
if(ss&&!['strict','lax','none'].includes(ss))r.push('WARN  invalid SameSite value "'+at.samesite+'"');
if(ss==='none'&&!at.secure)r.push('WARN  SameSite=None requires Secure; modern browsers reject this cookie');
if(/^__host-/i.test(name)&&!(at.secure&&at.path==='/'&&!at.domain))r.push('WARN  __Host- prefix requires Secure, Path=/ and no Domain');
if(/^__secure-/i.test(name)&&!at.secure)r.push('WARN  __Secure- prefix requires Secure');
if(at.domain)r.push('INFO  Domain='+at.domain+' (also sent to subdomains)');
r.push('Lifetime: '+(at['max-age']!==undefined?'Max-Age='+at['max-age']:at.expires&&at.expires!==true?'Expires='+at.expires:'session cookie'));
if(!at.httponly)r.push('NOTE  without HttpOnly, script running on the page (for example via XSS) can read this cookie');
out.push(name+'  ('+(nv.length-eq-1)+' char value)',...r.map(x=>'  '+x),'')});return out.join('\n').trim()||'Nothing to analyze.'},{ex:'Set-Cookie: sid=abc123; Path=/; HttpOnly\nSet-Cookie: __Host-pref=1; Secure; Path=/; SameSite=None',note:'Attribute checks only. Whether a missing flag matters depends on what the cookie protects.'});
