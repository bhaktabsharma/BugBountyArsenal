"use strict";
const gqlLex=s=>{const t=[],n=s.length;let i=0;while(i<n){const c=s[i];
if(/[\s,\uFEFF]/.test(c)){i++;continue}
if(c==='#'){let j=s.indexOf('\n',i);if(j<0)j=n;t.push({k:'c',v:s.slice(i,j).trimEnd()});i=j;continue}
if(s.startsWith('...',i)){t.push({k:'p',v:'...'});i+=3;continue}
if('!$&():=@[]{|}'.includes(c)){t.push({k:'p',v:c});i++;continue}
if(s.startsWith('"""',i)){let j=i+3;while(j<n&&!(s.startsWith('"""',j)&&s[j-1]!=='\\'))j++;if(j>=n)fail('Unterminated block string at position '+i);t.push({k:'v',v:s.slice(i,j+3)});i=j+3;continue}
if(c==='"'){let j=i+1;while(j<n&&s[j]!=='"'){if(s[j]==='\n')fail('Unterminated string at position '+i);if(s[j]==='\\')j++;j++}if(j>=n)fail('Unterminated string at position '+i);t.push({k:'v',v:s.slice(i,j+1)});i=j+1;continue}
let m=/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(s.slice(i,i+64));if(m){t.push({k:'v',v:m[0]});i+=m[0].length;continue}
m=/^[A-Za-z_][A-Za-z0-9_]*/.exec(s.slice(i,i+256));if(m){t.push({k:'n',v:m[0]});i+=m[0].length;continue}
fail('Unexpected character '+JSON.stringify(c)+' at position '+i)}return t};
const gqlFormat=src=>{const L=[];let cur='',d=0,pn=0,bk=0,vb=0,prev=null,prev2=null;const push=()=>{if(cur!==''){L.push('  '.repeat(d)+cur);cur=''}};
const valEnd=p=>!!p&&(p.k==='n'||p.k==='v'||(p.k==='p'&&[')',']','!'].includes(p.v))||(p.v==='}'&&p.vb)),valStart=c=>c.k==='n'||c.k==='v'||(c.k==='p'&&['[','{','$'].includes(c.v));
const space=(p,c)=>{if(!p||cur==='')return false;if(p.k==='p'){if(['(','[','$','@'].includes(p.v))return false;if(p.v==='...')return c.v==='on';if(p.v==='{'&&p.vb)return false}if(c.k==='p'){if([')',']',':','!',','].includes(c.v)||c.v==='(')return false;if(c.v==='}'&&c.vb)return false}return true};
for(const c of gqlLex(src)){if(c.k==='c'){push();cur=c.v;push();continue}
const inVal=pn>0||bk>0||vb>0;
if(c.k==='p'&&c.v==='{'){c.vb=inVal}else if(c.k==='p'&&c.v==='}'){c.vb=vb>0}
if(c.k==='p'&&c.v==='{'&&!inVal){cur+=(cur?' ':'')+'{';push();d++}
else if(c.k==='p'&&c.v==='}'&&!c.vb){if(d===0)fail('Unbalanced "}"');push();d--;cur='}';push()}
else{let comma=false;if(inVal&&valEnd(prev)&&valStart(c))comma=true;
if(!inVal){const special=prev&&((prev.k==='p'&&[':','@','...'].includes(prev.v))||(prev.v==='on'&&prev2&&prev2.v==='...'));
if(d>0&&!special&&(c.k==='n'||c.v==='...'))push();
if(d===0&&cur===''&&prev&&prev.v==='}'&&!prev.vb&&L.length&&L[L.length-1]!=='')L.push('')}
cur+=comma?', '+c.v:(space(prev,c)?' ':'')+c.v;
if(c.k==='p'){if(c.v==='(')pn++;else if(c.v===')'){if(!pn)fail('Unbalanced ")"');pn--}else if(c.v==='[')bk++;else if(c.v===']'){if(!bk)fail('Unbalanced "]"');bk--}else if(c.v==='{')vb++;else if(c.v==='}')vb--}}
prev2=prev;prev=c}
if(d||pn||bk||vb)fail('Unbalanced brackets: check { } ( ) [ ]');push();return L.join('\n')};
add('gqlf','api','GraphQL Query Formatter','Re-indent a GraphQL query with a real tokenizer. Strings, comments and nested input objects are handled.',s=>gqlFormat(s),{ex:'query{user(id:1,filter:{a:1,b:"x{y}"}){id name ...F} } fragment F on User{email}',note:'Formats documents (queries, mutations, fragments; SDL is printed on a best-effort basis). It does not validate against a schema.'});
