"use strict";
// Connected projects shown on the dashboard: ReconQL is featured as the full-width hero, HashHunter as the secondary card.
// Links are plain https URLs opened in a new tab; nothing the visitor types here is ever passed to them.
const PROJECTS=[
{id:'reconql',featured:true,name:'ReconQL',icon:'🔎',url:'https://bhaktabsharma.github.io/ReconQL-Passive-Recon-Console/',headline:'Start With Reconnaissance',
desc:'Discover and organize your reconnaissance research with ReconQL — a dedicated passive reconnaissance and Google Dorking workspace.',tag:'Passive Reconnaissance & Google Dorking Console',features:['Google Dorking','Google, Bing and DuckDuckGo','Search operators','Passive reconnaissance'],cta:'Open ReconQL'},
{id:'hashhunter',name:'HashHunter',icon:'🔐',url:'https://bhaktabsharma.github.io/HashHunter/',desc:'Hash Analysis, Cryptography & Encoding Toolkit',tag:'Hash Analysis, Cryptography & Encoding Toolkit',features:['Hash generation and identification','Hash analysis','Encoding and decoding','Cryptographic utilities'],cta:'Open HashHunter'}];
const projOk=p=>typeof p.url==='string'&&/^https:\/\/[^\s/]+/i.test(p.url);
