"use strict";
// Loads ../index.html like a browser would, served from a GitHub Pages *project-site* URL prefix.
// Any request outside that prefix is recorded (and fails), so the suite also proves "no third-party requests".
const {JSDOM,requestInterceptor,VirtualConsole}=require('jsdom'),{IDBFactory,IDBKeyRange}=require('fake-indexeddb'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const ROOT=path.resolve(__dirname,'..'),BASE='https://user.github.io/BugBountyArsenal-Tools/';
const tick=ms=>new Promise(r=>setTimeout(r,ms));
async function load({seed}={}){
  const errs=[],ext=[],vc=new VirtualConsole();vc.on('jsdomError',e=>errs.push(e.message));
  const TYPES={'.js':'application/javascript','.css':'text/css','.html':'text/html','.json':'application/json'};
  const resources={interceptors:[requestInterceptor(request=>{const url=request.url;
    if(!url.startsWith(BASE)){ext.push(url);return new Response('blocked by test',{status:403})}
    const rel=decodeURIComponent(url.slice(BASE.length).split(/[?#]/)[0])||'index.html',f=path.join(ROOT,rel);
    if(!fs.existsSync(f)){errs.push('404 '+rel);return new Response('not found',{status:404})}
    return new Response(fs.readFileSync(f),{headers:{'Content-Type':TYPES[path.extname(f)]||'text/plain'}})})]};
  const dom=new JSDOM(fs.readFileSync(path.join(ROOT,'index.html'),'utf8'),{url:BASE,runScripts:'dangerously',resources,pretendToBeVisual:true,virtualConsole:vc,
    beforeParse(w){w.matchMedia=()=>({matches:false});w.Element.prototype.scrollIntoView=()=>{};w.TextEncoder=TextEncoder;w.TextDecoder=TextDecoder;
      Object.defineProperty(w,'crypto',{value:crypto.webcrypto,configurable:true});w.confirm=()=>true;w.Headers=Headers;w.indexedDB=new IDBFactory();w.IDBKeyRange=IDBKeyRange;if(seed)seed(w)}});
  await new Promise(r=>dom.window.addEventListener('load',r));await tick(250);
  const w=dom.window,go=async h=>{w.location.hash=h;w.eval('go()');await tick(15)};
  return {w,errs,ext,go,ev:s=>w.eval(s),ls:()=>Object.fromEntries(Object.keys(w.localStorage).map(k=>[k,w.localStorage.getItem(k)]))};
}
module.exports={load,tick,ROOT};
