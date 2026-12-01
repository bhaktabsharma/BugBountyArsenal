"use strict";
const setT=t=>{document.documentElement.dataset.t=t;LS.set('bba_theme',t)};
setT(LS.get('bba_theme',matchMedia('(prefers-color-scheme: light)').matches?'light':'dark'));
$('#th').onclick=()=>setT(document.documentElement.dataset.t==='light'?'dark':'light');
$('#mb').onclick=()=>setSidebar(!$('#sb').classList.contains('open'));
$('#scrim').onclick=()=>setSidebar(false);
$('#skip').onclick=()=>$('#m').focus();
addEventListener('hashchange',go);go();
