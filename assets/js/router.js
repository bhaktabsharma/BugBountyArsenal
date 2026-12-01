"use strict";
function go(){closePal();setSidebar(false);const h=location.hash.slice(2).split('/'),own=Object.hasOwn;
if(h[0]==='tool'){const a=own(ALIASES,h[1])?ALIASES[h[1]].split('/'):[h[1],h[2]],t=T.find(x=>x.id===a[0]);
if(t){if(own(ALIASES,h[1]))history.replaceState(null,'','#/tool/'+a.join('/'));tool(t,a[1])}else home(own(REMOVED,h[1])?REMOVED[h[1]]:'That tool does not exist in this version.')}
else if(h[0]==='cat'&&own(CATS,h[1]))list(CATS[h[1]],T.filter(t=>t.cat===h[1]),'')
else if(h[0]==='fav')list('Favorites',byIds(fav()),'No favorites yet. Open a tool and press ☆.')
else if(h[0]==='settings')settingsPage()
else home();nav();const h1=$('#m h1');document.title=(h1&&h1.textContent!=='Bug Bounty Arsenal'?h1.textContent+' · ':'')+'Bug Bounty Arsenal';app.scrollTop=0}
