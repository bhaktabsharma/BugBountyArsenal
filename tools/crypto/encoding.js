"use strict";
const CODEC={
urle:{l:'URL encode (percent-encoding)',f:s=>encodeURIComponent(s),x:'a b&c=d/é'},
urld:{l:'URL decode (+ is treated as space)',f:s=>{try{return decodeURIComponent(s.replace(/\+/g,' '))}catch(e){fail('Malformed percent-encoding: a % is not followed by two hex digits, or the bytes are not valid UTF-8')}},x:'a%20b%26c%3Dd'},
hte:{l:'HTML entity encode',f:s=>s.replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';'),x:'<img src=x onerror="alert(1)">'},
htd:{l:'HTML entity decode (tags stay as text)',f:s=>{const t=document.createElement('textarea');t.innerHTML=s;return t.value},x:'&lt;b&gt;hi&lt;/b&gt; &amp;amp; &#x41;'},
b64e:{l:'Base64 encode',f:s=>toB64(enc(s)),x:'hello world'},
b64ue:{l:'Base64URL encode (no padding)',f:s=>toB64(enc(s),1),x:'subjects?_d'},
b64d:{l:'Base64 / Base64URL decode',f:s=>bytesToText(b64Bytes(s)).text,x:'aGVsbG8gd29ybGQ='},
hxe:{l:'Hex encode (UTF-8 bytes)',f:s=>[...enc(s)].map(b=>b.toString(16).padStart(2,'0')).join(' '),x:'hello'},
hxd:{l:'Hex decode',f:s=>bytesToText(hexBytes(s)).text,x:'68 65 6c 6c 6f'},
une:{l:'Unicode escape (\\uXXXX)',f:s=>s.split('').map(c=>'\\u'+c.charCodeAt(0).toString(16).padStart(4,'0')).join(''),x:'<script>'},
und:{l:'Unicode unescape (\\uXXXX, \\u{...}, \\xNN)',f:s=>s.replace(/\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi,(m,a,b,c)=>{const v=parseInt(a||b||c,16);if(v>0x10ffff)fail('Code point out of range: '+m);return String.fromCodePoint(v)}),x:'\\u003cscript\\u003e'},
r13:{l:'ROT13 (a substitution, not encryption)',f:s=>s.replace(/[a-z]/gi,c=>String.fromCharCode((c<='Z'?90:122)>=(c=c.charCodeAt(0)+13)?c:c-26)),x:'Hello World'},
bine:{l:'Binary encode (8-bit groups, UTF-8 bytes)',f:s=>[...enc(s)].map(x=>x.toString(2).padStart(8,'0')).join(' '),x:'Hi'},
bind:{l:'Binary decode',f:s=>{const b=s.replace(/\s+/g,'');if(!b)return'';if(/[^01]/.test(b))fail('Binary input may contain only 0, 1 and whitespace');if(b.length%8)fail('Binary length must be a multiple of 8 bits (got '+b.length+')');return bytesToText(Uint8Array.from(b.match(/.{8}/g),x=>parseInt(x,2))).text},x:'01001000 01101001'},
dece:{l:'Decimal encode (UTF-8 byte values)',f:s=>[...enc(s)].join(' '),x:'Hi'},
decd:{l:'Decimal decode (byte values 0-255)',f:s=>{const p=s.trim().split(/[\s,]+/).filter(Boolean);if(!p.length)return'';const bad=p.find(x=>!/^\d+$/.test(x)||+x>255);if(bad!==undefined)fail('Invalid byte value '+JSON.stringify(bad)+' (expected whole numbers 0-255)');return bytesToText(Uint8Array.from(p,Number)).text},x:'72 105'}};
add('codec','crypto','Encoder / Decoder','Convert between URL, HTML, Base64, Base64URL, hex, Unicode, binary, decimal and ROT13. Pick a mode. Decoding is strict and reports malformed input instead of guessing.',(s,v)=>CODEC[v.mode].f(s),{fields:[{id:'mode',label:'Mode',type:'select',options:Object.entries(CODEC).map(([v,c])=>({v,l:c.l}))}],ex:'hello world',exm:Object.fromEntries(Object.entries(CODEC).map(([k,c])=>[k,c.x])),kw:'base64 url html hex unicode rot13 binary decimal ascii encode decode percent entity',note:'Text is handled as UTF-8. If decoded bytes are not valid UTF-8 text, a labelled hex preview is shown instead of garbled characters.'});
