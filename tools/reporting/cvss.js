"use strict";
const WT={AV:{N:.85,A:.62,L:.55,P:.2},AC:{L:.77,H:.44},UI:{N:.85,R:.62},C:{H:.56,L:.22,N:0},I:{H:.56,L:.22,N:0},A:{H:.56,L:.22,N:0}};
const ru=x=>{const i=Math.round(x*1e5);return i%1e4===0?i/1e5:(Math.floor(i/1e4)+1)/10};
add('cvss','report','CVSS 3.1 Calculator','Base score from a CVSS 3.1 vector string, with strict validation.',s=>{const parts=s.trim().split('/');
if(parts[0]!=='CVSS:3.1')fail('Only CVSS 3.1 vectors are supported (they must start with "CVSS:3.1/"). CVSS 3.0 rounds differently and CVSS 4.0 is not implemented.');
const ORD=['AV','AC','PR','UI','S','C','I','A'],OK={AV:'NALP',AC:'LH',PR:'NLH',UI:'NR',S:'UC',C:'HLN',I:'HLN',A:'HLN'},m=Object.create(null);
for(const p of parts.slice(1)){const q=p.split(':');if(q.length!==2)fail('Malformed metric '+JSON.stringify(p));if(m[q[0]]!==undefined)fail('Duplicate metric '+q[0]);m[q[0]]=q[1]}
for(const k of Object.keys(m))if(!ORD.includes(k))fail('Unsupported metric '+k+' (temporal and environmental metrics are not calculated)');
for(const k of ORD){if(m[k]===undefined)fail('Missing base metric '+k);if(m[k].length!==1||!OK[k].includes(m[k]))fail('Invalid value '+JSON.stringify(m[k])+' for '+k+' (allowed: '+OK[k].split('').join(', ')+')')}
const sc=m.S==='C',PR={N:.85,L:sc?.68:.62,H:sc?.5:.27}[m.PR],iss=1-(1-WT.C[m.C])*(1-WT.I[m.I])*(1-WT.A[m.A]),imp=sc?7.52*(iss-.029)-3.25*Math.pow(iss-.02,15):6.42*iss,ex=8.22*WT.AV[m.AV]*WT.AC[m.AC]*PR*WT.UI[m.UI];
const base=imp<=0?0:ru(sc?Math.min(1.08*(imp+ex),10):Math.min(imp+ex,10)),sev=base===0?'None':base<4?'Low':base<7?'Medium':base<9?'High':'Critical';
return'Base score: '+base.toFixed(1)+' ('+sev+')\nImpact subscore: '+Math.max(imp,0).toFixed(1)+'\nExploitability subscore: '+ex.toFixed(1)+'\nVector: '+parts.join('/')+'\n\nBase score only. Choose the vector yourself: severity is never inferred for you.'},{ex:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'});
