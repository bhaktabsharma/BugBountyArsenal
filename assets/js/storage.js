"use strict";
// Small preferences only (theme, favorites, recents). Optional request history lives in IndexedDB (see idb.js).
const LS={get(k,d){try{const v=JSON.parse(localStorage.getItem(k));return v==null?d:v}catch(e){return d}},set(k,v){try{localStorage.setItem(k,JSON.stringify(v))}catch(e){}}};
LS.keys=()=>{try{return Object.keys(localStorage).filter(k=>k.startsWith('bba_'))}catch(e){return []}};
LS.del=k=>{try{localStorage.removeItem(k)}catch(e){}};
