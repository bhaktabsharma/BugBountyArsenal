"use strict";
// Incremental hashers (MD5, SHA-1, SHA-256, SHA-384, SHA-512) so that large files can be hashed in chunks without loading them into memory.
// crypto.subtle.digest() is one-shot and would need the whole file at once. SHA-2 constants are derived at load time from prime roots (BigInt),
// which avoids hand-typed tables; the output is verified against Node's crypto module in tests.
const SH_PRIMES=(()=>{const p=[];for(let i=2;p.length<80;i++)if(p.every(q=>i%q))p.push(i);return p})();
const shRoot=(n,k)=>{let x=1n<<BigInt(Math.ceil(n.toString(2).length/k)+1);for(;;){const y=k===2?(x+n/x)>>1n:(2n*x+n/(x*x))/3n;if(y>=x)return x;x=y}};
const SH_M32=0xffffffffn,SH_M64=(1n<<64n)-1n;
const SH_K256=SH_PRIMES.slice(0,64).map(p=>Number(shRoot(BigInt(p)<<96n,3)&SH_M32)),SH_H256=SH_PRIMES.slice(0,8).map(p=>Number(shRoot(BigInt(p)<<64n,2)&SH_M32));
const SH_K512=SH_PRIMES.map(p=>shRoot(BigInt(p)<<192n,3)&SH_M64),SH_KH=SH_K512.map(x=>Number(x>>32n)),SH_KL=SH_K512.map(x=>Number(x&SH_M32));
const shH64=ps=>ps.flatMap(p=>{const x=shRoot(BigInt(p)<<128n,2)&SH_M64;return[Number(x>>32n),Number(x&SH_M32)]});
const SH_H512=shH64(SH_PRIMES.slice(0,8)),SH_H384=shH64(SH_PRIMES.slice(8,16));
const shW=new Uint32Array(80),shW5=new Uint32Array(160);
function shMd5(st,dv,off){const M=shW;for(let i=0;i<16;i++)M[i]=dv.getUint32(off+i*4,true);let A=st[0],B=st[1],C=st[2],D=st[3];
for(let i=0;i<64;i++){let F,g;if(i<16){F=(B&C)|(~B&D);g=i}else if(i<32){F=(D&B)|(~D&C);g=(5*i+1)%16}else if(i<48){F=B^C^D;g=(3*i+5)%16}else{F=C^(B|~D);g=(7*i)%16}
F=(F+A+MD5K[i]+M[g])|0;A=D;D=C;C=B;B=(B+((F<<MD5S[i])|(F>>>(32-MD5S[i]))))|0}st[0]+=A;st[1]+=B;st[2]+=C;st[3]+=D}
function shSha1(st,dv,off){const W=shW;for(let i=0;i<16;i++)W[i]=dv.getUint32(off+i*4);for(let i=16;i<80;i++){const x=W[i-3]^W[i-8]^W[i-14]^W[i-16];W[i]=(x<<1)|(x>>>31)}
let a=st[0],b=st[1],c=st[2],d=st[3],e=st[4];for(let i=0;i<80;i++){let f,k;if(i<20){f=(b&c)|(~b&d);k=0x5A827999}else if(i<40){f=b^c^d;k=0x6ED9EBA1}else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDC}else{f=b^c^d;k=0xCA62C1D6}
const t=(((a<<5)|(a>>>27))+f+e+k+W[i])>>>0;e=d;d=c;c=(b<<30)|(b>>>2);b=a;a=t}st[0]+=a;st[1]+=b;st[2]+=c;st[3]+=d;st[4]+=e}
function shSha256(st,dv,off){const W=shW;for(let i=0;i<16;i++)W[i]=dv.getUint32(off+i*4);for(let i=16;i<64;i++){const a=W[i-15],b=W[i-2];W[i]=W[i-16]+(((a>>>7)|(a<<25))^((a>>>18)|(a<<14))^(a>>>3))+W[i-7]+(((b>>>17)|(b<<15))^((b>>>19)|(b<<13))^(b>>>10))}
let a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];for(let i=0;i<64;i++){const t1=h+(((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)))+((e&f)^(~e&g))+SH_K256[i]+W[i],t2=(((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)))+((a&b)^(a&c)^(b&c));h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0}
st[0]+=a;st[1]+=b;st[2]+=c;st[3]+=d;st[4]+=e;st[5]+=f;st[6]+=g;st[7]+=h}
// 64-bit rotate on (hi, lo) halves.
const rh=(h,l,n)=>n<32?(h>>>n)|(l<<(32-n)):n===32?l:(l>>>(n-32))|(h<<(64-n)),rl=(h,l,n)=>n<32?(l>>>n)|(h<<(32-n)):n===32?h:(h>>>(n-32))|(l<<(64-n)),C32=4294967296;
function shSha512(st,dv,off){const W=shW5;for(let i=0;i<32;i++)W[i]=dv.getUint32(off+4*i);
for(let i=16;i<80;i++){const h15=W[2*i-30],l15=W[2*i-29],h2=W[2*i-4],l2=W[2*i-3],s0h=rh(h15,l15,1)^rh(h15,l15,8)^(h15>>>7),s0l=rl(h15,l15,1)^rl(h15,l15,8)^((l15>>>7)|(h15<<25)),s1h=rh(h2,l2,19)^rh(h2,l2,61)^(h2>>>6),s1l=rl(h2,l2,19)^rl(h2,l2,61)^((l2>>>6)|(h2<<26)),lo=(s1l>>>0)+W[2*i-13]+(s0l>>>0)+W[2*i-31];
W[2*i+1]=lo;W[2*i]=(s1h>>>0)+W[2*i-14]+(s0h>>>0)+W[2*i-32]+Math.floor(lo/C32)}
let Ah=st[0],Al=st[1],Bh=st[2],Bl=st[3],Ch=st[4],Cl=st[5],Dh=st[6],Dl=st[7],Eh=st[8],El=st[9],Fh=st[10],Fl=st[11],Gh=st[12],Gl=st[13],Hh=st[14],Hl=st[15];
for(let i=0;i<80;i++){const S1h=rh(Eh,El,14)^rh(Eh,El,18)^rh(Eh,El,41),S1l=rl(Eh,El,14)^rl(Eh,El,18)^rl(Eh,El,41),chh=(Eh&Fh)^(~Eh&Gh),chl=(El&Fl)^(~El&Gl);
let t1l=(Hl>>>0)+(S1l>>>0)+(chl>>>0)+SH_KL[i]+W[2*i+1];const t1h=((Hh>>>0)+(S1h>>>0)+(chh>>>0)+SH_KH[i]+W[2*i]+Math.floor(t1l/C32))>>>0;t1l=t1l>>>0;
const S0h=rh(Ah,Al,28)^rh(Ah,Al,34)^rh(Ah,Al,39),S0l=rl(Ah,Al,28)^rl(Ah,Al,34)^rl(Ah,Al,39),mjh=(Ah&Bh)^(Ah&Ch)^(Bh&Ch),mjl=(Al&Bl)^(Al&Cl)^(Bl&Cl);
let t2l=(S0l>>>0)+(mjl>>>0);const t2h=((S0h>>>0)+(mjh>>>0)+Math.floor(t2l/C32))>>>0;t2l=t2l>>>0;
Hh=Gh;Hl=Gl;Gh=Fh;Gl=Fl;Fh=Eh;Fl=El;let nl=(Dl>>>0)+t1l;Eh=((Dh>>>0)+t1h+Math.floor(nl/C32))>>>0;El=nl>>>0;Dh=Ch;Dl=Cl;Ch=Bh;Cl=Bl;Bh=Ah;Bl=Al;nl=t1l+t2l;Ah=(t1h+t2h+Math.floor(nl/C32))>>>0;Al=nl>>>0}
const v=[Ah,Al,Bh,Bl,Ch,Cl,Dh,Dl,Eh,El,Fh,Fl,Gh,Gl,Hh,Hl];for(let k=0;k<8;k++){const lo=st[2*k+1]+(v[2*k+1]>>>0);st[2*k+1]=lo;st[2*k]=st[2*k]+(v[2*k]>>>0)+Math.floor(lo/C32)}}
const SH_ALG={'MD5':{bs:64,le:true,init:[0x67452301,0xefcdab89,0x98badcfe,0x10325476],c:shMd5,words:4,lb:8},'SHA-1':{bs:64,init:[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0],c:shSha1,words:5,lb:8},'SHA-256':{bs:64,init:SH_H256,c:shSha256,words:8,lb:8},'SHA-384':{bs:128,init:SH_H384,c:shSha512,words:12,lb:16},'SHA-512':{bs:128,init:SH_H512,c:shSha512,words:16,lb:16}};
class StreamHash{constructor(alg){const a=SH_ALG[alg];if(!a)throw Error('Unsupported algorithm '+alg);this.a=a;this.st=Uint32Array.from(a.init);this.buf=new Uint8Array(a.bs);this.n=0;this.total=0}
_feed(u){const bs=this.a.bs;let i=0;if(this.n){const t=Math.min(bs-this.n,u.length);this.buf.set(u.subarray(0,t),this.n);this.n+=t;i=t;if(this.n===bs){this.a.c(this.st,new DataView(this.buf.buffer),0);this.n=0}else return}
const dv=new DataView(u.buffer,u.byteOffset,u.byteLength);for(;i+bs<=u.length;i+=bs)this.a.c(this.st,dv,i);if(i<u.length){this.buf.set(u.subarray(i),0);this.n=u.length-i}}
update(u){this.total+=u.length;this._feed(u);return this}
hex(){const a=this.a,bs=a.bs,len=this.n+1+a.lb>bs?2*bs-this.n:bs-this.n,pad=new Uint8Array(len),dv=new DataView(pad.buffer),bits=this.total*8,hi=Math.floor(bits/C32),lo=bits>>>0;pad[0]=0x80;
if(a.le){dv.setUint32(len-8,lo,true);dv.setUint32(len-4,hi,true)}else{dv.setUint32(len-4,lo);dv.setUint32(len-8,hi)}this._feed(pad);let s='';for(let i=0;i<a.words;i++){const w=this.st[i];for(let j=0;j<4;j++)s+=((a.le?w>>>(8*j):w>>>(24-8*j))&255).toString(16).padStart(2,'0')}return s}}
const shRead=(f,a,b)=>{const s=f.slice(a,b);return s.arrayBuffer?s.arrayBuffer():new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(r.result);r.onerror=()=>rej(r.error||new Error('Could not read the file'));r.readAsArrayBuffer(s)})};
// Hash a File/Blob in 4 MB chunks with every requested algorithm in one pass. ctl: {progress(text), cancelled}.
const SH_CHUNK=4*1048576;
async function hashFileStream(f,algs,ctl){const hs=algs.map(a=>new StreamHash(a)),size=f.size;if(typeof f.slice!=='function'){const u=new Uint8Array(await f.arrayBuffer());hs.forEach(h=>h.update(u));return hs.map(h=>h.hex())}
for(let off=0;off<size;off+=SH_CHUNK){if(ctl&&ctl.cancelled)throw Error('Cancelled');const u=new Uint8Array(await shRead(f,off,Math.min(size,off+SH_CHUNK)));hs.forEach(h=>h.update(u));
if(ctl&&ctl.progress)ctl.progress('Hashing… '+Math.floor(Math.min(size,off+SH_CHUNK)/size*100)+'% ('+mbs(Math.min(size,off+SH_CHUNK))+' of '+mbs(size)+')');await new Promise(r=>setTimeout(r,0))}return hs.map(h=>h.hex())}
