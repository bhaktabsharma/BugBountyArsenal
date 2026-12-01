"use strict";
// Runs once per page load before the first render. Idempotent.
const MIGRATION_NOTES=[];
(function migrate(){
  try{if(localStorage.getItem('bba_reqhist')!==null){localStorage.removeItem('bba_reqhist');MIGRATION_NOTES.push('Saved request history from an earlier version was deleted. It stored request headers and bodies, which can include tokens and passwords, in plaintext in this browser.')}}catch(e){}
  const ids=new Set(T.map(t=>t.id)),dropped=new Set();
  for(const k of ['bba_fav','bba_rec']){
    const cur=LS.get(k,null);if(cur===null)continue;
    if(!Array.isArray(cur)){LS.set(k,[]);continue}
    const next=[...new Set(cur.map(i=>typeof i==='string'&&Object.hasOwn(ALIASES,i)?ALIASES[i].split('/')[0]:i).filter(i=>{const ok=typeof i==='string'&&ids.has(i);if(!ok&&typeof i==='string'&&Object.hasOwn(REMOVED,i))dropped.add(i);return ok}))];
    if(next.length!==cur.length||next.some((v,i)=>v!==cur[i]))LS.set(k,next);
  }
  if(dropped.size)MIGRATION_NOTES.push('Removed from your favorites/recents because the tool no longer exists: '+[...dropped].join(', ')+'.');
})();
