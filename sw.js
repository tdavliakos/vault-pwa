/* Cache only the version-matched static app shell for this deployment scope. */
const VERSION='20261218-r2';
const SCOPE=self.registration.scope;
const CACHE='te-vault-pwa:'+SCOPE+':'+VERSION;
const PREFIX='te-vault-pwa:'+SCOPE+':';
const STATIC=['./','./index.html','./app.js?v='+VERSION,'./manifest.json','./icon-192.png','./icon-512.png','./icon-192-flat.png','./icon-512-flat.png'];
const URLS=new Set(STATIC.map(p=>new URL(p,SCOPE).href));
const ROOT=new URL('./',SCOPE).href;
const INDEX=new URL('./index.html',SCOPE).href;
const SEARCH=new URL('./index.html?action=search',SCOPE).href;
const LEGACY=new Set(['vault-v9','vault-security-20261217-1']);
self.addEventListener('install',event=>{
  event.waitUntil(caches.open(CACHE).then(c=>c.addAll(STATIC.map(p=>new Request(new URL(p,SCOPE),{cache:'reload',credentials:'same-origin'})))).then(()=>self.skipWaiting()));
});
self.addEventListener('activate',event=>{
  event.waitUntil((async()=>{
    for(const key of await caches.keys()){
      if(key===CACHE)continue;
      if(key.startsWith(PREFIX)){await caches.delete(key);continue;}
      if(LEGACY.has(key)){
        // Legacy names are origin-wide on GitHub Pages; don't delete another project's cache.
        const cache=await caches.open(key);const keys=await cache.keys();
        if(keys.length&&keys.every(r=>new URL(r.url).href.startsWith(SCOPE)))await caches.delete(key);
      }
    }
    await self.clients.claim();
  })());
});
self.addEventListener('fetch',event=>{
  const request=event.request;
  if(request.method!=='GET'||request.headers.has('Authorization'))return;
  const navigation=request.mode==='navigate'&&[ROOT,INDEX,SEARCH].includes(request.url);
  if(!navigation&&!URLS.has(request.url))return;
  event.respondWith((async()=>{
    const cache=await caches.open(CACHE);
    if(navigation){
      try{return await fetch(request,{cache:'no-store'});}catch{return (await cache.match(request.url===SEARCH?INDEX:request))||Response.error();}
    }
    const cached=await cache.match(request);return cached||fetch(request,{cache:'no-store'});
  })());
});
