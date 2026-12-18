
/* ══ CONFIG ══ */
const CLIENT_ID  = '342666465731-ra1slcsblprck74jvur2gs31fc7hueud.apps.googleusercontent.com';
const SCOPE = 'https://www.googleapis.com/auth/drive.readonly';
const AUTO_LOCK  = 5 * 60 * 1000;
const WARN_BEFORE= 60 * 1000;
const CACHE_KEY='te_vault_pwa_ciphertext_v2';
const LEGACY_CACHE_KEY='vault_encrypted_cache';
const MAX_VAULT_BYTES=25*1024*1024;
const CAT_ICONS  = {'ALL':'✦','WHM Login':'⚡','Hosting / cPanel':'🖥','WordPress Sites':'🌐','Domains':'🔗','VMs / Servers':'🖧','Services / Proxies':'🔀','Apps & Themes':'🎨','IT Support':'🔧','General':'📁'};
const AV_COLORS  = ['#1e3a5f','#2d4f3e','#4a2d4f','#3d2d1e','#1e3d4a','#3d3d1e','#4a1e2d','#2d3d4a'];

/* ══ STATE ══ */
let vaultData=null,allEntries=[],filteredEntries=[],currentCat='ALL';
let lockTimer=null,warnTimer=null,cdTimer=null,lockHapticTimer=null;
let currentEntry=null,googleToken=null;
const _totpIvs=[];
let _recentChipTimer=null;
// Keyboard nav
let _kbIdx=-1;

/* Security baseline: master-password only. No recoverable local credential. */
let googleTokenExpiry=0, securityEpoch=0, busy=false, idleDeadline=0;
let focusSearchAfterUnlock=new URLSearchParams(location.search).get('action')==='search';
const OAUTH_STATE='te_vault_pwa_oauth_state_v3';
const LEGACY_OAUTH_STATE='vault_oauth_state_v2';
const OAUTH_STATE_TTL=10*60*1000;
let selectedDriveFile=null, discoveredDriveFiles=[], activeRequest=null, discoveryBusy=false;
let cacheReadBlocked=false;
const LEGACY_KEYS=['vault_session','bio_master_v2','bio_device_key','vault_pin_v1','google_token','google_token_expiry','vault_recent',LEGACY_OAUTH_STATE];
function purgeLegacy(){
  for(const key of LEGACY_KEYS){localStorage.removeItem(key);sessionStorage.removeItem(key);}
}
function clearEncryptedCache(){
  for(const key of [CACHE_KEY,LEGACY_CACHE_KEY,LEGACY_CACHE_KEY+'_time'])localStorage.removeItem(key);
}
function readEncryptedCache(){
  const stored=localStorage.getItem(CACHE_KEY);
  if(stored){
    const record=JSON.parse(stored);
    if(record?.version!==2||typeof record.ciphertext!=='string'||record.ciphertext.length>Math.ceil(MAX_VAULT_BYTES/3)*4)throw new Error('Μη έγκυρο τοπικό αντίγραφο');
    return {ciphertext:record.ciphertext,time:typeof record.modifiedTime==='string'?record.modifiedTime:'',legacy:false};
  }
  const legacy=localStorage.getItem(LEGACY_CACHE_KEY);
  if(!legacy)return null;
  if(legacy.length>Math.ceil(MAX_VAULT_BYTES/3)*4)throw new Error('Μη έγκυρο τοπικό αντίγραφο');
  return {ciphertext:legacy,time:localStorage.getItem(LEGACY_CACHE_KEY+'_time')||'',legacy:true};
}
function saveEncryptedCache(buf,modifiedTime){
  // One atomic storage item: never delete the prior good copy if quota/write fails.
  try{
    localStorage.setItem(CACHE_KEY,JSON.stringify({version:2,ciphertext:ab2b64(buf),modifiedTime:modifiedTime||''}));
  }catch{return false;}
  try{localStorage.removeItem(LEGACY_CACHE_KEY);localStorage.removeItem(LEGACY_CACHE_KEY+'_time');}catch{}
  return true;
}
function clearDriveState(){selectedDriveFile=null;discoveredDriveFiles=[];document.getElementById('drive-file').replaceChildren();}
function clearGoogleToken(){googleToken=null;googleTokenExpiry=0;clearDriveState();}
function cancelRequest(){if(activeRequest){activeRequest.abort();activeRequest=null;}discoveryBusy=false;}
function beginRequest(){cancelRequest();activeRequest=new AbortController();return activeRequest;}
function endRequest(controller){if(activeRequest===controller)activeRequest=null;}
function tokenUsable(){
  if(googleToken&&Date.now()>=googleTokenExpiry){clearGoogleToken();}
  return !!googleToken;
}
function ensureUnlocked(){
  if(!vaultData||document.hidden)return false;
  if(idleDeadline&&Date.now()>=idleDeadline){lockVault();return false;}
  return true;
}
function assertActive(epoch){
  if(epoch!==securityEpoch||document.hidden||(vaultData&&idleDeadline&&Date.now()>=idleDeadline)){
    if(epoch===securityEpoch)lockVault();
    throw new Error('Vault locked');
  }
}
function safeHttpUrl(value){
  try{const u=new URL(String(value));return ['https:','http:'].includes(u.protocol)&&!u.username&&!u.password?u.href:null;}catch{return null;}
}
window.addEventListener('load',()=>{
  hideLoading();
  try{purgeLegacy();}catch(e){showScreen('screen-login');showError('Αδυναμία καθαρισμού παλαιών δεδομένων. Καθάρισε τα δεδομένα ιστοτόπου.');return;}
  showScreen('screen-login');showPwSection();_bindKb();bindStaticUI();
  if(tokenUsable())void discoverVaultFiles();
});

/* ══ KEYBOARD SHORTCUTS ══ */
function _bindKb(){
  document.addEventListener('keydown',e=>{
    if(!ensureUnlocked())return;
    const onMain=document.getElementById('screen-main').classList.contains('active');
    const onDetail=document.getElementById('screen-detail').classList.contains('active');
    const searchEl=document.getElementById('search-input');
    const isInput=document.activeElement&&['INPUT','TEXTAREA'].includes(document.activeElement.tagName);

    // / → focus search (on main screen)
    if(e.key==='/'&&onMain&&!isInput){e.preventDefault();searchEl.focus();return;}
    // Escape → back / clear search
    if(e.key==='Escape'){
      if(onDetail){goBack();return;}
      if(searchEl.value){clearSearch();return;}
    }
    // Arrow keys → navigate list
    if((e.key==='ArrowDown'||e.key==='ArrowUp')&&onMain&&!isInput){
      e.preventDefault();
      const items=document.querySelectorAll('.entry-item');
      if(!items.length)return;
      if(e.key==='ArrowDown')_kbIdx=Math.min(_kbIdx+1,items.length-1);
      else _kbIdx=Math.max(_kbIdx-1,0);
      items.forEach((el,i)=>el.style.outline=i===_kbIdx?'2px solid var(--accent)':'');
      items[_kbIdx].scrollIntoView({block:'nearest'});
      return;
    }
    // Enter → open focused item
    if(e.key==='Enter'&&onMain&&!isInput&&_kbIdx>=0){
      const items=document.querySelectorAll('.entry-item');
      if(items[_kbIdx])items[_kbIdx].click();
      return;
    }
  });
}

/* Google access token is memory-only; OAuth state is non-secret, single-use. */
function signInGoogle(){
  lockVault();
  clearGoogleToken();
  try{
    clearEncryptedCache(); // account switch must not reuse another account's cache
    purgeLegacy();
    const state=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
    sessionStorage.setItem(OAUTH_STATE,JSON.stringify({nonce:state,createdAt:Date.now()}));
    let base=location.origin+location.pathname;
    if(base.endsWith('/'))base=base.slice(0,-1);
    if(!base.endsWith('index.html'))base=base.replace(/\/?$/,'/index.html');
    const params=new URLSearchParams({client_id:CLIENT_ID,redirect_uri:base,response_type:'token',scope:SCOPE,prompt:'select_account',state});
    location.href='https://accounts.google.com/o/oauth2/v2/auth?'+params;
  }catch{showError('Αδυναμία ασφαλούς σύνδεσης Google');}
}
(function handleOAuth(){
  const h=new URLSearchParams(location.hash.slice(1));
  if(!h.has('access_token')&&!h.has('error'))return;
  history.replaceState(null,'',location.pathname+location.search);
  try{
    const raw=sessionStorage.getItem(OAUTH_STATE);sessionStorage.removeItem(OAUTH_STATE);
    const expected=raw?JSON.parse(raw):null;
    purgeLegacy();
    if(!expected||typeof expected.nonce!=='string'||!Number.isFinite(expected.createdAt)||expected.createdAt>Date.now()||Date.now()-expected.createdAt>OAUTH_STATE_TTL||h.get('state')!==expected.nonce||h.has('error'))throw new Error('OAuth rejected');
    const ttl=Number(h.get('expires_in'));
    if(!Number.isFinite(ttl)||ttl<=0||!h.get('access_token')||h.get('access_token').length>8192||String(h.get('token_type')).toLowerCase()!=='bearer')throw new Error('Invalid token');
    const scope=h.get('scope');if(scope&&!scope.split(/\s+/).includes(SCOPE))throw new Error('Missing read-only scope');
    googleToken=h.get('access_token');googleTokenExpiry=Date.now()+Math.min(ttl,3600)*1000;
  }catch{clearGoogleToken();showError('Η σύνδεση Google απέτυχε. Δοκίμασε ξανά.');}
})();
function signOutGoogle(){
  clearGoogleToken();
  lockVault();
  try{clearEncryptedCache();purgeLegacy();sessionStorage.removeItem(OAUTH_STATE);}catch{showError('Καθάρισε τα δεδομένα ιστοτόπου πριν συνεχίσεις.');}
  showPwSection();
}
function showPwSection(){
  const online=tokenUsable();let cached=false;cacheReadBlocked=false;
  try{cached=!!readEncryptedCache();}catch{cacheReadBlocked=true;}
  document.getElementById('gdrive-section').style.display=online?'none':'block';
  document.getElementById('cache-warning').style.display=!online&&(cached||cacheReadBlocked)?'block':'none';
  document.getElementById('drive-file-section').style.display=online?'block':'none';
  document.getElementById('pw-section').style.display=online?selectedDriveFile?'block':'none':cached?'block':'none';
  setStatus(online?selectedDriveFile?'✓ Google Drive · '+selectedDriveFile.name:'Επίλεξε αρχείο Vault':cached?'📴 Τοπικό κρυπτογραφημένο αντίγραφο':cacheReadBlocked?'Το τοπικό αντίγραφο δεν είναι αναγνώσιμο':'Σύνδεση με Google');
}

/* GOOGLE DRIVE: explicit selection and stable ID for the entire authenticated session. */
async function driveGet(path,controller){
  if(!tokenUsable())throw new Error('Η σύνδεση Google έληξε');
  const token=googleToken;
  const response=await fetch('https://www.googleapis.com/drive/v3/'+path,{method:'GET',headers:{Authorization:'Bearer '+token},cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',signal:controller?.signal});
  if(response.status===401){if(googleToken===token)clearGoogleToken();throw new Error('Η σύνδεση Google έληξε — συνδέσου ξανά');}
  if(!response.ok)throw new Error('Το Drive δεν είναι διαθέσιμο ('+response.status+')');
  return response;
}
function validDriveFile(f){return !!f&&typeof f.id==='string'&&/^[A-Za-z0-9_-]+$/.test(f.id)&&typeof f.name==='string'&&/\.vault$/i.test(f.name)&&!String(f.mimeType||'').startsWith('application/vnd.google-apps.');}
async function discoverVaultFiles(){
  if(!tokenUsable()||document.hidden||vaultData||discoveryBusy||busy)return;
  clearDriveState();hideError();const search=document.getElementById('drive-query').value.trim();
  if(!search||search.length>120){showPwSection();showError('Γράψε το όνομα ή την αρχή του ονόματος του αρχείου .vault');return;}
  // Drive name contains matches prefixes, not suffixes. Use an exact name when supplied.
  const escaped=search.replace(/\\/g,'\\\\').replace(/'/g,"\\'");
  const exact=/\.vault$/i.test(search), query=(exact?"name = '":"name contains '")+escaped+"' and trashed=false";
  const matchesSearch=f=>exact?f.name.toLowerCase()===search.toLowerCase():f.name.toLowerCase().startsWith(search.toLowerCase());
  const epoch=securityEpoch;const controller=beginRequest();discoveryBusy=true;
  const retry=document.getElementById('drive-retry');retry.disabled=true;setStatus('Αναζήτηση κρυπτογραφημένων αρχείων…');
  try{
    let pageToken='',files=[],seen=new Set();
    for(let n=0;n<10;n++){
      const params=new URLSearchParams({q:query,fields:'nextPageToken,files(id,name,modifiedTime,size,mimeType)',orderBy:'modifiedTime desc',pageSize:'100'});
      if(pageToken)params.set('pageToken',pageToken);
      const r=await driveGet('files?'+params,controller);assertActive(epoch);
      const payload=await r.json();assertActive(epoch);
      if(!Array.isArray(payload.files))throw new Error('Μη έγκυρη απάντηση Drive');
      for(const f of payload.files)if(validDriveFile(f)&&matchesSearch(f)&&!seen.has(f.id)){seen.add(f.id);files.push(f);}
      pageToken=typeof payload.nextPageToken==='string'?payload.nextPageToken:'';
      if(!pageToken)break;
      if(n===9)throw new Error('Βρέθηκαν πάρα πολλά αρχεία. Γράψε πιο συγκεκριμένο όνομα.');
    }
    if(!files.length)throw new Error('Δεν βρέθηκε αρχείο .vault. Έλεγξε το όνομα ή την αρχή του ονόματος.');
    discoveredDriveFiles=files;
    const select=document.getElementById('drive-file');select.replaceChildren();
    const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='Επίλεξε αρχείο…';select.appendChild(placeholder);
    for(const f of files){const option=document.createElement('option');option.value=f.id;option.textContent=f.name+(f.modifiedTime?' · '+fmtDate(new Date(f.modifiedTime)):'');select.appendChild(option);}
    if(files.length===1){select.value=files[0].id;chooseDriveFile();}else{select.value='';showPwSection();}
  }catch(e){if(epoch===securityEpoch){showPwSection();showError(e.message||'Αποτυχία αναζήτησης αρχείων');}}
  finally{if(activeRequest===controller){endRequest(controller);discoveryBusy=false;retry.disabled=false;}}
}
function chooseDriveFile(){
  if(vaultData||busy||document.hidden)return;
  const chosen=document.getElementById('drive-file').value;selectedDriveFile=discoveredDriveFiles.find(f=>f.id===chosen)||null;
  const input=document.getElementById('master-pw');input.value='';input.type='password';hideError();showPwSection();
}
async function findVaultFile(controller){
  if(!selectedDriveFile)throw new Error('Επίλεξε πρώτα αρχείο Vault');
  const id=selectedDriveFile.id;
  const r=await driveGet('files/'+encodeURIComponent(id)+'?fields=id,name,modifiedTime,size,mimeType,trashed',controller);
  const file=await r.json();if(!validDriveFile(file)||file.id!==id||file.trashed)throw new Error('Το επιλεγμένο αρχείο δεν είναι πλέον διαθέσιμο');
  if(Number(file.size)>MAX_VAULT_BYTES)throw new Error('Το αρχείο Vault είναι πολύ μεγάλο');
  return file;
}
async function downloadVaultFile(id,controller){
  const r=await driveGet('files/'+encodeURIComponent(id)+'?alt=media',controller);
  if(Number(r.headers.get('Content-Length'))>MAX_VAULT_BYTES)throw new Error('Το αρχείο Vault είναι πολύ μεγάλο');
  if(!r.body?.getReader)throw new Error('Μη υποστηριζόμενη λήψη αρχείου');
  const reader=r.body.getReader(),chunks=[];let total=0;
  try{
    for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>MAX_VAULT_BYTES){await reader.cancel();throw new Error('Το αρχείο Vault είναι πολύ μεγάλο');}chunks.push(value);}
  }finally{reader.releaseLock();}
  if(total<100)throw new Error('Μη έγκυρο μέγεθος αρχείου Vault');
  const bytes=new Uint8Array(total);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}return bytes.buffer;
}

/* ══ CRYPTO ══ */
async function deriveKey(pw,salt){
  const enc=new TextEncoder();
  const m=await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveBits']);
  const b=await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:480000},m,256);
  return new Uint8Array(b);
}
function b64uDec(s){
  s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';
  const bin=atob(s),a=new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++)a[i]=bin.charCodeAt(i);return a;
}
/* Fernet: authenticate version/timestamp/IV/ciphertext before AES-CBC. */
async function decryptVault(buf,pw){
  const raw=new Uint8Array(buf);
  if(raw.length<16+100||raw.length>MAX_VAULT_BYTES)throw new Error('Invalid vault format');
  const salt=raw.slice(0,16);
  const encoded=new TextDecoder('ascii').decode(raw.slice(16)).trim();
  if(!/^[A-Za-z0-9_-]+={0,2}$/.test(encoded))throw new Error('Invalid vault format');
  const fr=b64uDec(encoded);
  if(fr.length<73||fr[0]!==0x80||(fr.length-57)%16!==0)throw new Error('Invalid vault format');
  const kb=await deriveKey(pw,salt);
  let pt;
  try{
    const hkey=await crypto.subtle.importKey('raw',kb.subarray(0,16),{name:'HMAC',hash:'SHA-256'},false,['verify']);
    const ok=await crypto.subtle.verify('HMAC',hkey,fr.subarray(fr.length-32),fr.subarray(0,fr.length-32));
    if(!ok)throw new Error('Authentication failed');
    const ak=await crypto.subtle.importKey('raw',kb.subarray(16),{name:'AES-CBC'},false,['decrypt']);
    pt=await crypto.subtle.decrypt({name:'AES-CBC',iv:fr.subarray(9,25)},ak,fr.subarray(25,fr.length-32));
    const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(pt));
    if(!data||typeof data!=='object'||Array.isArray(data)||!data.categories||typeof data.categories!=='object'||Array.isArray(data.categories))throw new Error('Invalid vault schema');
    return data;
  }catch{throw new Error('Λάθος master password ή μη έγκυρο vault');}
  finally{kb.fill(0);if(pt)new Uint8Array(pt).fill(0);}
}

/* ══ PASSWORD STRENGTH ══ */
function pwStrength(pw){
  if(!pw||pw.length<4)return{score:0,label:'Πολύ αδύναμο',color:'#e05555'};
  let s=0;
  if(pw.length>=8)s++;if(pw.length>=12)s++;if(pw.length>=16)s++;
  if(/[A-Z]/.test(pw))s++;if(/[a-z]/.test(pw))s++;
  if(/[0-9]/.test(pw))s++;if(/[^A-Za-z0-9]/.test(pw))s++;
  if(s<=2)return{score:s,label:'Αδύναμο',color:'#e05555'};
  if(s<=4)return{score:s,label:'Μέτριο',color:var_warn()};
  if(s<=5)return{score:s,label:'Καλό',color:'#4caf50'};
  return{score:s,label:'Ισχυρό',color:'#00c853'};
}
function var_warn(){return getComputedStyle(document.documentElement).getPropertyValue('--warn').trim()||'#c49a1a';}

/* ══ TOTP ══ */
function base32Dec(s){
  const C='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  s=s.toUpperCase().replace(/[\s=]/g,'');
  let bits='',bytes=[];
  for(const c of s){const i=C.indexOf(c);if(i<0)continue;bits+=i.toString(2).padStart(5,'0');}
  for(let i=0;i+8<=bits.length;i+=8)bytes.push(parseInt(bits.slice(i,i+8),2));
  return new Uint8Array(bytes);
}
async function genTOTP(secret){
  const kd=base32Dec(secret);
  const counter=Math.floor(Date.now()/1000/30);
  const cb=new Uint8Array(8);let c=counter;
  for(let i=7;i>=0;i--){cb[i]=c&0xff;c=Math.floor(c/256);}
  const key=await crypto.subtle.importKey('raw',kd,{name:'HMAC',hash:'SHA-1'},false,['sign']);
  const sig=new Uint8Array(await crypto.subtle.sign('HMAC',key,cb));
  const off=sig[19]&0xf;
  const code=((sig[off]&0x7f)<<24)|(sig[off+1]<<16)|(sig[off+2]<<8)|sig[off+3];
  return (code%1_000_000).toString().padStart(6,'0');
}
function isBase32(v){return /^[A-Z2-7\s=]{8,}$/i.test(String(v||'').trim());}
function isMfaKey(k){const kl=k.toLowerCase();return kl.includes('mfa')||kl.includes('totp')||kl.includes('2fa')||kl.includes('otp');}

function makeTotpCard(key,secret){
  const card=document.createElement('div');card.className='totp-card';
  const lbl=document.createElement('div');lbl.className='totp-lbl';lbl.textContent=`🔐 ${key}`;
  card.appendChild(lbl);
  const body=document.createElement('div');body.className='totp-body';
  const codeEl=document.createElement('div');codeEl.className='totp-code';codeEl.textContent='------';
  const right=document.createElement('div');right.className='totp-right';
  const R=13,C=2*Math.PI*R;
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('width','32');svg.setAttribute('height','32');svg.setAttribute('viewBox','0 0 32 32');svg.style.transform='rotate(-90deg)';
  const bg=document.createElementNS('http://www.w3.org/2000/svg','circle');
  bg.setAttribute('cx','16');bg.setAttribute('cy','16');bg.setAttribute('r',R);bg.style.cssText='fill:none;stroke:rgba(0,200,83,.15);stroke-width:3';
  const fg=document.createElementNS('http://www.w3.org/2000/svg','circle');
  fg.setAttribute('cx','16');fg.setAttribute('cy','16');fg.setAttribute('r',R);
  fg.style.cssText=`fill:none;stroke:var(--accent);stroke-width:3;stroke-linecap:round;stroke-dasharray:${C};transition:stroke-dashoffset .9s linear`;
  svg.appendChild(bg);svg.appendChild(fg);
  const secsEl=document.createElement('div');secsEl.className='totp-secs';
  const cpBtn=document.createElement('button');cpBtn.className='totp-copy';cpBtn.title='Copy TOTP';cpBtn.textContent='⎘';
  right.appendChild(svg);right.appendChild(secsEl);right.appendChild(cpBtn);
  body.appendChild(codeEl);body.appendChild(right);card.appendChild(body);
  let lastCode=null;
  const epoch=securityEpoch;
  async function tick(){
    if(epoch!==securityEpoch||!ensureUnlocked())return;
    const secs=30-(Math.floor(Date.now()/1000)%30);
    secsEl.textContent=`${secs}s`;
    fg.style.strokeDashoffset=C*(1-secs/30);
    fg.style.stroke=secs<=5?'var(--danger)':'var(--accent)';
    if(secs===30||lastCode===null){
      try{const code=await genTOTP(secret);if(epoch!==securityEpoch||!ensureUnlocked())return;lastCode=code;codeEl.textContent=code;}
      catch{if(epoch===securityEpoch&&ensureUnlocked())codeEl.textContent='ERR';}
    }
    codeEl.style.color=secs<=5?'var(--danger)':'var(--accent)';
  }
  tick();
  const iv=setInterval(tick,1000);_totpIvs.push(iv);
  cpBtn.onclick=()=>{
    if(epoch!==securityEpoch||!ensureUnlocked()||!lastCode)return;
    copyToClipboard(lastCode,'TOTP',null);
    resetLockTimer();
  };
  return card;
}

/* ══ FAVICON AVATAR ══ */
function makeFaviconAvatar(entry,av){
  const el=document.createElement('div');el.className='entry-avatar';
  el.style.background=av.color;el.style.color='#fff';el.textContent=av.letter;
  return el; // no requests containing customer domains
}

/* ══ UNLOCK ══ */
/* Cache only authenticated ciphertext. Never fallback on failed authentication. */
async function doUnlock(){
  if(busy||discoveryBusy||vaultData||document.hidden)return;
  const input=document.getElementById('master-pw');
  const pw=input.value;input.value='';input.type='password';if(!pw)return;
  const btn=document.getElementById('btn-unlock');
  const epoch=securityEpoch;const controller=beginRequest();busy=true;btn.disabled=true;hideError();
  try{
    purgeLegacy();
    let buf,cacheTime,fromCache=false,legacyCache=false;
    if(tokenUsable()){
      showLoading('Σύνδεση με Drive…');
      const file=await findVaultFile(controller);assertActive(epoch);
      buf=await downloadVaultFile(file.id,controller);assertActive(epoch);
      cacheTime=file.modifiedTime;
    }else{
      const cached=readEncryptedCache();
      if(!cached)throw new Error('Συνδέσου με Google');
      buf=b642ab(cached.ciphertext);cacheTime=cached.time;legacyCache=cached.legacy;fromCache=true;
    }
    showLoading('Αποκρυπτογράφηση…');
    const data=await decryptVault(buf,pw);assertActive(epoch);
    const cacheSaved=(fromCache&&!legacyCache)||saveEncryptedCache(buf,cacheTime);
    vaultData=data;currentCat='ALL';buildEntries();setSyncInfo(cacheTime,fromCache);
    showScreen('screen-main','fade');resetLockTimer();
    if(focusSearchAfterUnlock){focusSearchAfterUnlock=false;document.getElementById('search-input').focus();}
    if(!cacheSaved)showToast('Δεν αποθηκεύτηκε νέο αντίγραφο για offline χρήση');else if(fromCache)showToast('📴 Offline mode');haptic('light');
  }catch(e){
    if(epoch===securityEpoch){lockVault();showError(e.message||'Unlock failed');}
  }finally{
    if(epoch===securityEpoch){endRequest(controller);busy=false;btn.disabled=false;hideLoading();}
  }
}
function openRefreshModal(){
  if(!ensureUnlocked()||busy)return;
  if(!tokenUsable()){showToast('Κλείδωσε και συνδέσου ξανά με Google');return;}
  document.getElementById('refresh-modal').classList.add('open');
  document.getElementById('refresh-pw').focus();
}
async function doRefreshConfirm(){
  const input=document.getElementById('refresh-pw');const pw=input.value;
  input.value='';input.type='password';closeModal('refresh-modal');
  if(pw)await doRefreshWith(pw);
}
async function doRefreshWith(pw){
  if(!ensureUnlocked()||busy||!tokenUsable())return;
  const epoch=securityEpoch;const controller=beginRequest();busy=true;
  const btn=document.getElementById('btn-refresh');btn.textContent='⏳';btn.disabled=true;
  showLoading('Ανανέωση από Drive…');
  try{
    const file=await findVaultFile(controller);assertActive(epoch);
    const buf=await downloadVaultFile(file.id,controller);assertActive(epoch);
    const data=await decryptVault(buf,pw);assertActive(epoch);
    const cacheSaved=saveEncryptedCache(buf,file.modifiedTime);
    // Remove detail view and its closures before replacing dataset.
    while(_totpIvs.length)clearInterval(_totpIvs.pop());releaseWakeLock();
    currentEntry=null;_activeSwipeWrap=null;_kbIdx=-1;currentCat='ALL';
    document.getElementById('detail-scroll').replaceChildren();
    document.getElementById('det-title').textContent='';document.getElementById('det-cat').textContent='';
    document.getElementById('det-fav-btn').onclick=null;
    vaultData=data;buildEntries();setSyncInfo(file.modifiedTime,false);showScreen('screen-main');resetLockTimer();
    showToast(cacheSaved?'✓ Ανανεώθηκε':'Ανανεώθηκε, αλλά δεν αποθηκεύτηκε νέο offline αντίγραφο');haptic('success');
  }catch(e){if(epoch===securityEpoch){showToast('❌ '+e.message);haptic('error');}}
  finally{if(epoch===securityEpoch){endRequest(controller);busy=false;btn.textContent='🔄';btn.disabled=false;hideLoading();}}
}


/* ══ DATA ══ */
function buildEntries(){
  allEntries=[];
  for(const [cat,info] of Object.entries(vaultData.categories||{})){
    if(!info||typeof info!=='object'||Array.isArray(info))continue;
    for(const e of (Array.isArray(info.entries)?info.entries:[]))if(e&&typeof e==='object'&&!Array.isArray(e)&&hasRC(e))allEntries.push({entry:e,cat});
    for(const [sub,se] of Object.entries(info.subcategories||{}))
      if(Array.isArray(se))for(const e of se)if(e&&typeof e==='object'&&!Array.isArray(e)&&hasRC(e))allEntries.push({entry:e,cat,sub});
  }
  buildCatTabs();filterEntries();renderRecentBar();
}
function getCats(){return Object.keys(vaultData?.categories||{}).filter(k=>vaultData.categories[k]&&typeof vaultData.categories[k]==='object');}
function buildCatTabs(){
  const scroll=document.getElementById('cat-scroll');scroll.replaceChildren();
  for(const cat of['ALL',...getCats()]){
    const count=cat==='ALL'?allEntries.length:allEntries.filter(e=>e.cat===cat).length;
    if(cat!=='ALL'&&count===0)continue;
    const p=document.createElement('div');p.className='cat-pill'+(cat===currentCat?' active':'');
    const icon=CAT_ICONS[cat]||'📂';
    p.append(document.createTextNode(`${icon} ${cat==='ALL'?'Όλα':cat} `),mkEl('span','pcount',String(count)));
    p.onclick=()=>{currentCat=cat;_kbIdx=-1;buildCatTabs();filterEntries();haptic('selection');};
    scroll.appendChild(p);
  }
}
function hasRC(e){return Object.entries(e).some(([k,v])=>!k.startsWith('_')&&v&&String(v).trim());}
function isSensitiveField(key){return /pass|secret|totp|\botp\b|mfa|2fa|answer|recovery|token|api[ _-]?key|private[ _-]?key|security[ _-]?question/i.test(String(key));}
function getTitle(e){
  const tf=['Title','ΕΠΩΝΥΜΙΑ','Domain Name','Service','Name','Apps','ΔΙΑΧΕΙΡΙΣΗ','LOGIN WHM','Account','ΛΟΓΑΡΙΑΣΜΟΣ'];
  for(const f of tf)if(e[f]&&typeof e[f]==='string'&&e[f].trim())return e[f].trim();
  const skip=new Set(['Tags','Notes','URL','LINK','C PANEL','FTP','Password','PASS','EXTRA PASS','MFA - TOP PASS','Security Questions','Answers','email codes','email account','USER1 PASS','USER2 PASS']);
  const uRe=/^[0-9a-f]{8}-[0-9a-f]{4}-/i;
  for(const [k,v] of Object.entries(e)){
    if(k.startsWith('_')||skip.has(k)||isSensitiveField(k)||typeof v!=='string'||!v.trim())continue;
    if(uRe.test(v.trim())||v.startsWith('http')||v.startsWith('ftp'))continue;
    if(v.includes('@')&&v.includes('.'))continue;
    return v.trim();
  }
  return '—';
}
function getSub(e){
  const url=e.LINK||e.URL||e['Public URL']||e['C PANEL'];
  if(url&&typeof url==='string')try{return new URL(url).hostname;}catch{return url;}
  return e.Username||e.User||e.USER||e.USER1||e['Owner Email']||e.Email||e.IP||e['IP (Public)']||'';
}
function getAv(t){const ch=(t||'?')[0].toUpperCase();return{letter:ch,color:AV_COLORS[ch.charCodeAt(0)%AV_COLORS.length]};}
function getEntryPw(e){
  const d=e.Password||e.PASS||e['EXTRA PASS'];if(d)return d;
  return Object.entries(e).find(([k,v])=>{const kl=k.toLowerCase();return kl.includes('pass')&&!kl.includes('mfa')&&!kl.includes('totp')&&v;})?.[1]||null;
}
function getEntryUser(e){return e.Username||e.User||e.USER||e.USER1||e['Owner Email']||e.Email||null;}
function getEntryUrl(e){return e.LINK||e.URL||e['Public URL']||null;}

/* ══ SEARCH ══ */
function onSearchInput(){
  const v=document.getElementById('search-input').value;
  document.getElementById('search-clear').classList.toggle('visible',!!v);
  _kbIdx=-1;filterEntries();
}
function clearSearch(){
  document.getElementById('search-input').value='';
  document.getElementById('search-clear').classList.remove('visible');
  _kbIdx=-1;filterEntries();document.getElementById('search-input').focus();
}
function filterEntries(){
  const q=(document.getElementById('search-input').value||'').toLowerCase().trim();
  filteredEntries=allEntries.filter(({entry:e,cat})=>{
    if(currentCat!=='ALL'&&cat!==currentCat)return false;
    if(!q)return true;
    return Object.entries(e).some(([k,v])=>!isSensitiveField(k)&&v!=null&&String(v).toLowerCase().includes(q));
  });
  renderList(q);
}
function renderList(q=''){
  const list=document.getElementById('entry-list');list.replaceChildren();
  const sorted=filteredEntries.slice().sort((a,b)=>{
    const af=a.entry._favorite?0:1,bf=b.entry._favorite?0:1;
    if(af!==bf)return af-bf;
    return getTitle(a.entry).localeCompare(getTitle(b.entry),'el');
  });
  if(!sorted.length){
    const es=document.createElement('div');es.className='empty-state';
    const icon=document.createElement('div');icon.className='es-icon';icon.textContent=q?'🔍':'📭';
    const p=document.createElement('p');p.textContent=q?'Δεν βρέθηκαν αποτελέσματα για '+q:'Δεν υπάρχουν εγγραφές';
    es.appendChild(icon);es.appendChild(p);list.appendChild(es);return;
  }
  const useGroups=!q&&currentCat==='ALL'&&sorted.length>10;
  let lastG='';
  sorted.forEach(({entry:e,cat,sub},idx)=>{
    const title=getTitle(e),sub_=getSub(e),isFav=!!e._favorite,av=getAv(title);
    const pw=getEntryPw(e),user=getEntryUser(e);
    if(useGroups){
      const g=isFav?'★':title[0]?.toUpperCase()||'#';
      if(g!==lastG){const h=document.createElement('div');h.className='list-shdr';h.textContent=isFav?'★ Αγαπημένα':g;list.appendChild(h);lastG=g;}
    }

    // Wrap for swipe actions
    const wrap=document.createElement('div');wrap.className='entry-wrap';

    // Swipe-left actions background
    const swipeActs=document.createElement('div');swipeActs.className='entry-swipe-actions';
    const favBtn2=document.createElement('button');favBtn2.className='swipe-btn fav';
    favBtn2.append(document.createTextNode(isFav?'★':'☆'),mkEl('span','',isFav?'Unfav':'Fav'));
    favBtn2.title='Προσωρινό αγαπημένο (μόνο όσο είναι ανοιχτό το Vault)';
    favBtn2.onclick=ev=>{ev.stopPropagation();if(!ensureUnlocked())return;e._favorite=!e._favorite;haptic('selection');renderList(q);};
    const cpBtn2=document.createElement('button');cpBtn2.className='swipe-btn copy';
    cpBtn2.append(document.createTextNode('⎘'),mkEl('span','','Copy'));
    cpBtn2.onclick=ev=>{ev.stopPropagation();if(pw){copyToClipboard(pw,'Password',e);}resetSwipe(wrap);};
    swipeActs.appendChild(favBtn2);swipeActs.appendChild(cpBtn2);
    wrap.appendChild(swipeActs);

    const item=document.createElement('div');item.className='entry-item';
    const ava=makeFaviconAvatar(e,av);
    const info=document.createElement('div');info.className='entry-info';
    const tEl=document.createElement('div');tEl.className='entry-title';appendHighlighted(tEl,title,q);info.appendChild(tEl);
    if(sub_){const s=document.createElement('div');s.className='entry-sub';s.textContent=sub_;info.appendChild(s);}
    const acts=document.createElement('div');acts.className='entry-actions';
    if(isFav){const f=document.createElement('span');f.className='badge-fav';f.textContent='★';acts.appendChild(f);}
    if(user){
      const ub=document.createElement('button');ub.className='qcopy';ub.title='Copy username';ub.textContent='👤';
      ub.onclick=ev=>{ev.stopPropagation();copyToClipboard(String(user),'Username',e);resetLockTimer();};
      acts.appendChild(ub);
    }
    if(pw){
      const pb=document.createElement('button');pb.className='qcopy';pb.title='Copy password';pb.textContent='⎘';
      pb.onclick=ev=>{ev.stopPropagation();copyToClipboard(String(pw),'Password',e);resetLockTimer();};
      acts.appendChild(pb);
    }
    item.appendChild(ava);item.appendChild(info);item.appendChild(acts);
    item.onclick=()=>{if(Math.abs(_swipeX(item))>5)return;openEntry(e,cat,sub);haptic('light');};
    wrap.appendChild(item);
    list.appendChild(wrap);

    // Swipe-left gesture on this item
    _attachSwipe(wrap,item);
  });
}

/* ══ SWIPE-LEFT ON ENTRY (reveal actions) ══ */
let _activeSwipeWrap=null;
function resetSwipe(wrap){
  if(!wrap)return;
  wrap.querySelector('.entry-item').style.transform='';
  _activeSwipeWrap=null;
}
function _swipeX(el){
  const t=el.style.transform;
  const m=t.match(/translateX\((-?[\d.]+)/);
  return m?parseFloat(m[1]):0;
}
function _attachSwipe(wrap,item){
  let sx=0,sy=0,dragging=false,startedSwipe=false;
  item.addEventListener('touchstart',e=>{
    // close any other open swipe
    if(_activeSwipeWrap&&_activeSwipeWrap!==wrap){resetSwipe(_activeSwipeWrap);}
    sx=e.touches[0].clientX;sy=e.touches[0].clientY;dragging=true;startedSwipe=false;
  },{passive:true});
  item.addEventListener('touchmove',e=>{
    if(!dragging)return;
    const dx=e.touches[0].clientX-sx,dy=Math.abs(e.touches[0].clientY-sy);
    if(!startedSwipe&&dy>10){dragging=false;return;} // vertical scroll wins
    if(Math.abs(dx)>5)startedSwipe=true;
    if(!startedSwipe)return;
    const swActsW=112; // 2 × 56px buttons
    const newX=Math.max(-swActsW,Math.min(0,dx+_swipeX(item)));
    item.style.transform=`translateX(${newX}px)`;
    if(newX<-10)_activeSwipeWrap=wrap;
  },{passive:true});
  item.addEventListener('touchend',e=>{
    if(!dragging)return;dragging=false;
    const x=_swipeX(item);
    if(x<-56){item.style.transform='translateX(-112px)';}// snap open
    else{item.style.transform='';_activeSwipeWrap=null;} // snap closed
  },{passive:true});
}

/* ══ DETAIL VIEW ══ */
function openEntry(entry,cat,sub){
  if(!ensureUnlocked())return;
  currentEntry={entry,cat,sub};resetLockTimer();
  if(entry._uid)addRecent(entry._uid,getTitle(entry),cat);
  while(_totpIvs.length)clearInterval(_totpIvs.pop());
  document.getElementById('det-title').textContent=getTitle(entry);
  document.getElementById('det-cat').textContent=sub?`${cat}  ›  ${sub}`:cat;
  const fb=document.getElementById('det-fav-btn');
  fb.textContent=entry._favorite?'★':'☆';fb.style.color=entry._favorite?'#f0c040':'';
  fb.title='Προσωρινό αγαπημένο';fb.onclick=()=>{if(!ensureUnlocked()||currentEntry?.entry!==entry)return;entry._favorite=!entry._favorite;fb.textContent=entry._favorite?'★':'☆';fb.style.color=entry._favorite?'#f0c040':'';renderList(document.getElementById('search-input').value);};
  // Share button — only show if there's a URL
  const shareBtn=document.getElementById('det-share-btn');
  shareBtn.style.display=getEntryUrl(entry)?'flex':'none';

  const scroll=document.getElementById('detail-scroll');scroll.replaceChildren();
  const isPwK=k=>isSensitiveField(k)&&!isMfaKey(k);
  const skipSet=new Set(['_uid','_favorite','_pinned','_tags','_linked','_client','_client_cat','_favorite_ts','_pinned_ts','Notes','Tags']);
  const fo=['Title','ΕΠΩΝΥΜΙΑ','Domain Name','Service','Name','Apps','URL','LINK','Username','User','ΧΡΗΣΤΗΣ','Owner Email','Email','Password','PASS','EXTRA PASS','MFA'];
  const allK=Object.keys(entry).filter(k=>!k.startsWith('_')&&!skipSet.has(k));
  const ordK=[...fo.filter(k=>allK.includes(k)),...allK.filter(k=>!fo.includes(k))];
  for(const key of ordK){
    const val=entry[key];const vs=val!=null?String(val):'';if(!vs.trim())continue;
    if(isMfaKey(key)&&isBase32(vs)){scroll.appendChild(makeTotpCard(key,vs.trim().replace(/\s/g,'').toUpperCase()));continue;}
    const isUrl=key==='URL'||key==='LINK'||vs.startsWith('http');
    const isPw=isPwK(key);
    scroll.appendChild(mkFieldCard(key,vs,isUrl,isPw));
  }
  if(!scroll.children.length){
    const es=mkEl('div','empty-state');es.style.paddingTop='50px';
    es.appendChild(mkEl('div','es-icon','📭'));es.appendChild(mkEl('p','','Δεν υπάρχουν πεδία'));
    scroll.appendChild(es);showScreen('screen-detail','slide');return;
  }
  const tags=Array.isArray(entry._tags)?entry._tags.filter(t=>typeof t==='string'):entry.Tags?String(entry.Tags).split(',').map(t=>t.trim()).filter(Boolean):[];
  if(tags.length){const c=mkCard('Tags');const r=mkEl('div','tag-row');tags.forEach(t=>{r.appendChild(mkEl('span','tag',t));});c.appendChild(r);scroll.appendChild(c);}
  if(typeof entry.Notes==='string'&&entry.Notes.trim()){const c=mkCard('Notes');c.appendChild(mkEl('div','notes-val',entry.Notes));scroll.appendChild(c);}
  if(typeof entry._client==='string'&&entry._client.trim()){const c=mkCard('👤 Client');c.appendChild(mkEl('div','field-value',entry._client));scroll.appendChild(c);}
  const res=(Array.isArray(entry._linked)?entry._linked:[]).map(uid=>allEntries.find(({entry:e})=>e._uid===uid)).filter(Boolean);
  if(res.length){
    const c=mkCard('🔗 Συνδεδεμένες');const r=mkEl('div','linked-row');
    res.forEach(({entry:le,cat:lc})=>{
      const ch=mkEl('div','linked-chip');ch.appendChild(mkEl('span','',CAT_ICONS[lc]||'🔑'));
      const d=document.createElement('div');d.appendChild(mkEl('div','linked-chip-title',getTitle(le)));d.appendChild(mkEl('div','linked-chip-cat',lc));
      ch.appendChild(d);ch.onclick=()=>openEntry(le,lc);r.appendChild(ch);
    });
    c.appendChild(r);scroll.appendChild(c);
  }
  showScreen('screen-detail','slide');scroll.scrollTop=0;
  acquireWakeLock();
}

/* ══ SHARE URL ══ */
function shareEntryUrl(){
  if(!ensureUnlocked()||!currentEntry)return;
  const url=safeHttpUrl(getEntryUrl(currentEntry.entry));
  if(!url){showToast('Μη ασφαλές ή άκυρο URL');return;}
  const title=getTitle(currentEntry.entry);
  if(navigator.share){navigator.share({title,url}).catch(()=>{});}
  else copyToClipboard(url,'URL',currentEntry.entry);
  resetLockTimer();
}

/* DOM helpers */
function mkEl(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e;}
function mkCard(labelText){const c=mkEl('div','field-card');c.appendChild(mkEl('div','field-label',labelText));return c;}
function mkFieldCard(key,val,isUrl,isPw){
  const card=mkCard(key);const row=mkEl('div','field-row');
  if(isUrl&&safeHttpUrl(val)){
    const a=document.createElement('a');a.className='field-value url-val';a.href=safeHttpUrl(val);a.target='_blank';a.rel='noopener noreferrer';a.textContent=val;
    a.addEventListener('click',()=>resetLockTimer());
    row.appendChild(a);row.appendChild(mkCopyBtn(val,key,null));
  }else if(isPw){
    const vEl=mkEl('div','field-value masked');vEl.textContent='••••••••';
    const eyeBtn=mkEl('button','field-btn','👁');eyeBtn.title='Εμφάνιση';
    eyeBtn.onclick=()=>{
      if(!ensureUnlocked())return;
      const shown=!vEl.classList.contains('masked');
      if(shown){vEl.textContent='••••••••';vEl.classList.add('masked');eyeBtn.textContent='👁';}
      else{vEl.textContent=val;vEl.classList.remove('masked');eyeBtn.textContent='🙈';}
      resetLockTimer();
    };
    row.appendChild(vEl);row.appendChild(eyeBtn);row.appendChild(mkCopyBtn(val,key,null));
    // Password strength bar
    const str=pwStrength(val);
    const bar=document.createElement('div');bar.className='pw-strength';
    const pct=Math.min(100,Math.round((str.score/7)*100));
    bar.style.cssText=`background:${str.color};width:${pct}%`;
    bar.title=`${str.label} (${pct}%)`;
    card.appendChild(row);card.appendChild(bar);return card;
  }else{
    const vTap=mkEl('div','field-value',val);
    vTap.style.cssText='cursor:pointer;-webkit-tap-highlight-color:rgba(0,200,83,.15)';
    vTap.title='Tap για αντιγραφή';
    vTap.onclick=()=>{copyToClipboard(val,key,currentEntry?.entry||null);resetLockTimer();};
    row.appendChild(vTap);row.appendChild(mkCopyBtn(val,key,null));
  }
  card.appendChild(row);return card;
}
function mkCopyBtn(val,label,entry){
  const b=mkEl('button','field-btn','⎘');b.title='Copy';
  b.onclick=()=>{copyToClipboard(val,label,entry||currentEntry?.entry||null);resetLockTimer();};
  return b;
}

/* ══ CLIPBOARD + RECENT COPY CHIP ══ */
const CLIP_TTL=30; // seconds before clipboard auto-clear
let _clipCdInterval=null;

function copyToClipboard(val,label,entry){
  if(!ensureUnlocked())return;
  if(typeof navigator.clipboard?.writeText!=='function'){showToast('Η αντιγραφή δεν είναι διαθέσιμη');return;}
  const epoch=securityEpoch;
  navigator.clipboard.writeText(String(val)).then(()=>{
    if(epoch!==securityEpoch||document.hidden){navigator.clipboard.writeText('').catch(()=>{});return;}
    showToast(`${label} αντιγράφηκε`);haptic('success');
    showRecentChip(label,entry?getTitle(entry):'',val);
  }).catch(()=>{if(epoch===securityEpoch&&ensureUnlocked())showToast('Σφάλμα αντιγραφής');});
}
function _clearClipNow(){
  try{navigator.clipboard?.writeText('').catch(()=>{});}catch{}
  clearInterval(_clipCdInterval);
  const chip=document.getElementById('recent-chip');
  chip.classList.remove('show');
  showToast('🗑 Clipboard καθαρίστηκε');
}
function showRecentChip(label,entryTitle,val){
  const chip=document.getElementById('recent-chip');
  document.getElementById('rc-label').textContent=`📋 ${label}`;
  document.getElementById('rc-sub').textContent=entryTitle?` · ${entryTitle}`:'';
  chip.classList.add('show');
  clearTimeout(_recentChipTimer);
  clearInterval(_clipCdInterval);
  // countdown
  let secs=CLIP_TTL;
  const cdEl=document.getElementById('rc-cd');
  cdEl.textContent=` · 🗑 ${secs}s`;
  _clipCdInterval=setInterval(()=>{
    secs--;
    if(secs<=0){
      clearInterval(_clipCdInterval);_clipCdInterval=null;
      try{navigator.clipboard?.writeText('').catch(()=>{});}catch{}
      chip.classList.remove('show');
    } else {
      cdEl.textContent=` · 🗑 ${secs}s`;
    }
  },1000);
  _recentChipTimer=setTimeout(()=>chip.classList.remove('show'),CLIP_TTL*1000+200);
}

function goBack(){while(_totpIvs.length)clearInterval(_totpIvs.pop());releaseWakeLock();showScreen('screen-main','back');resetLockTimer();}

/* ══ AUTO-LOCK with haptic warning ══ */
function resetLockTimer(){
  if(!vaultData||document.hidden)return;
  if(idleDeadline&&Date.now()>=idleDeadline){lockVault();return;}
  idleDeadline=Date.now()+AUTO_LOCK;
  clearTimeout(lockTimer);clearTimeout(warnTimer);clearInterval(cdTimer);clearInterval(lockHapticTimer);
  document.getElementById('lock-banner').classList.remove('show');
  warnTimer=setTimeout(()=>{
    let s=Math.round(WARN_BEFORE/1000);
    const cdEl=document.getElementById('lock-cd');
    cdEl.textContent=`${s}s`;document.getElementById('lock-banner').classList.add('show');
    cdTimer=setInterval(()=>{s--;cdEl.textContent=`${s}s`;if(s<=0)clearInterval(cdTimer);},1000);
    // Haptic pulse every 2s during last 10s
    lockHapticTimer=setInterval(()=>{
      const remaining=parseInt(document.getElementById('lock-cd').textContent)||0;
      if(remaining<=10&&remaining>0)haptic('selection');
      else if(remaining<=0)clearInterval(lockHapticTimer);
    },2000);
  },AUTO_LOCK-WARN_BEFORE);
  lockTimer=setTimeout(lockVault,AUTO_LOCK);
}
function lockVault(){
  securityEpoch++;cancelRequest();busy=false;idleDeadline=0;
  document.getElementById('drive-retry').disabled=false;
  clearTimeout(lockTimer);clearTimeout(warnTimer);clearInterval(cdTimer);clearInterval(lockHapticTimer);
  while(_totpIvs.length)clearInterval(_totpIvs.pop());
  clearTimeout(_recentChipTimer);
  if(_clipCdInterval){clearInterval(_clipCdInterval);_clipCdInterval=null;try{navigator.clipboard.writeText('').catch(()=>{});}catch{}}
  clearTimeout(_toastTimer);
  releaseWakeLock();vaultData=null;allEntries=[];filteredEntries=[];currentEntry=null;
  _kbIdx=-1;currentCat='ALL';_activeSwipeWrap=null;recentEntries=[];
  for(const id of ['cat-scroll','entry-list','recent-row','detail-scroll'])document.getElementById(id).replaceChildren();
  for(const id of ['det-title','det-cat','det-fav-btn','gen-result','rc-label','rc-sub','rc-cd','vault-sync-txt','toast'])document.getElementById(id).textContent='';
  document.getElementById('det-fav-btn').onclick=null;
  for(const id of ['master-pw','refresh-pw','search-input']){
    const el=document.getElementById(id);el.value='';if(id!=='search-input')el.type='password';
  }
  for(const id of ['lock-banner','recent-chip','toast'])document.getElementById(id).classList.remove('show');
  for(const id of ['recent-bar','vault-info-row'])document.getElementById(id).style.display='none';
  document.getElementById('search-clear').classList.remove('visible');
  document.querySelectorAll('.modal-overlay').forEach(el=>el.classList.remove('open'));
  const refresh=document.getElementById('btn-refresh');refresh.textContent='🔄';refresh.disabled=false;
  document.getElementById('btn-unlock').disabled=false;
  hideLoading();hideError();showScreen('screen-login');showPwSection();
  try{purgeLegacy();}catch{showError('Καθάρισε τα δεδομένα ιστοτόπου.');}
}
document.addEventListener('visibilitychange',()=>{if(document.hidden)lockVault();});
window.addEventListener('pagehide',lockVault);
window.addEventListener('pageshow',event=>{if(event.persisted)lockVault();});

/* ══ SWIPE-BACK (detail → main) ══ */
(function(){
  let sx=0,sy=0,sw=false,det=null;
  document.addEventListener('touchstart',e=>{
    sx=e.touches[0].clientX;sy=e.touches[0].clientY;sw=sx<28;
    det=document.getElementById('screen-detail');
    if(sw)document.getElementById('swipe-hint').classList.add('show');
  },{passive:true});
  document.addEventListener('touchmove',e=>{
    if(!sw||!det?.classList.contains('active'))return;
    const dx=e.touches[0].clientX-sx,dy=Math.abs(e.touches[0].clientY-sy);
    if(dx>0&&dy<80){det.style.transform=`translateX(${Math.min(dx,window.innerWidth)}px)`;det.style.opacity=Math.max(0,1-dx/300);}
  },{passive:true});
  document.addEventListener('touchend',e=>{
    document.getElementById('swipe-hint').classList.remove('show');
    if(sw&&det?.classList.contains('active')){
      const dx=e.changedTouches[0].clientX-sx;
      det.style.transform='';det.style.opacity='';
      if(dx>90)goBack();
    }else if(det){det.style.transform='';det.style.opacity='';}
    sw=false;
  },{passive:true});
})();

/* ══ PULL-TO-REFRESH ══ */
(function(){
  let sy=0,pulling=false;
  const list=document.getElementById('entry-list'),ind=document.getElementById('ptr-indicator');
  list.addEventListener('touchstart',e=>{if(list.scrollTop===0){sy=e.touches[0].clientY;pulling=true;}},{passive:true});
  list.addEventListener('touchmove',e=>{
    if(!pulling)return;const dy=e.touches[0].clientY-sy;
    if(dy>10&&dy<80){ind.style.height=dy+'px';ind.style.opacity=Math.min(1,dy/50);}
  },{passive:true});
  list.addEventListener('touchend',e=>{
    const dy=e.changedTouches[0].clientY-sy;
    ind.style.height='0';ind.style.opacity='0';
    if(dy>60&&pulling)openRefreshModal();pulling=false;
  },{passive:true});
  // Close any open swipe when tapping outside
  list.addEventListener('touchstart',e=>{
    if(_activeSwipeWrap&&!_activeSwipeWrap.contains(e.target))resetSwipe(_activeSwipeWrap);
  },{passive:true});
})();

/* ══ THEME TOGGLE ══ */
function toggleTheme(){
  const cur=document.documentElement.getAttribute('data-theme')||'dark';
  const next=cur==='dark'?'light':'dark';
  document.documentElement.setAttribute('data-theme',next);
  localStorage.setItem('vault_theme',next);
  document.getElementById('btn-theme').textContent=next==='dark'?'☀️':'🌙';
}
(function initTheme(){
  const t=localStorage.getItem('vault_theme')||
    (matchMedia('(prefers-color-scheme:light)').matches?'light':'dark');
  document.documentElement.setAttribute('data-theme',t);
  window.addEventListener('load',()=>{
    const b=document.getElementById('btn-theme');
    if(b)b.textContent=t==='dark'?'☀️':'🌙';
  });
})();

/* ══ SCREENSHOT PROTECTION ══ */
document.addEventListener('visibilitychange',()=>{
  document.querySelectorAll('.screen').forEach(s=>
    s.classList.toggle('screen-hidden', document.hidden));
});


/* ══ RECENTLY VIEWED ══ */
let recentEntries=[];
const RECENT_MAX=6;
function addRecent(entryUid,title,cat){
  if(!vaultData)return;
  recentEntries=recentEntries.filter(r=>r.uid!==entryUid);
  recentEntries.unshift({uid:entryUid,title,cat});recentEntries=recentEntries.slice(0,RECENT_MAX);
}
function renderRecentBar(){
  const bar=document.getElementById('recent-bar'),row=document.getElementById('recent-row');
  row.replaceChildren();
  const valid=recentEntries.filter(r=>allEntries.some(e=>e.entry._uid===r.uid));
  bar.style.display=valid.length&&vaultData?'block':'none';
  if(!vaultData)return;
  for(const r of valid){
    const pill=document.createElement('div');pill.className='recent-pill';pill.textContent=r.title;
    pill.onclick=()=>{const found=allEntries.find(e=>e.entry._uid===r.uid);if(found)openEntry(found.entry,found.cat,found.sub);};row.appendChild(pill);
  }
}

/* ══ SEARCH HIGHLIGHT ══ */
function appendHighlighted(node,value,q){
  const text=String(value);if(!q){node.textContent=text;return;}
  const escaped=String(q).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
  const re=new RegExp(escaped,'gi');let last=0;
  for(const match of text.matchAll(re)){
    node.appendChild(document.createTextNode(text.slice(last,match.index)));
    node.appendChild(mkEl('mark','',match[0]));last=match.index+match[0].length;
  }
  node.appendChild(document.createTextNode(text.slice(last)));
}

/* ══ PASSWORD GENERATOR ══ */
function openGenModal(){
  if(!ensureUnlocked())return;
  genPw();
  document.getElementById('gen-modal').classList.add('open');
}
function genPw(){
  if(!ensureUnlocked())return;
  const len=Math.max(12,Math.min(64,parseInt(document.getElementById('gen-len').value)||20));
  document.getElementById('gen-len-val').textContent=len;
  const groups=[];
  if(document.getElementById('gen-upper').checked)groups.push('ABCDEFGHIJKLMNOPQRSTUVWXYZ');
  if(document.getElementById('gen-lower').checked)groups.push('abcdefghijklmnopqrstuvwxyz');
  if(document.getElementById('gen-num').checked)groups.push('0123456789');
  if(document.getElementById('gen-sym').checked)groups.push('!@#$%^&*-_=+?');
  if(!groups.length)groups.push('abcdefghijklmnopqrstuvwxyz');
  const chars=groups.join(''),limit=Math.floor(0x100000000/chars.length)*chars.length;
  let pw='';do{pw='';while(pw.length<len){const arr=new Uint32Array(1);crypto.getRandomValues(arr);if(arr[0]<limit)pw+=chars[arr[0]%chars.length];}}while(!groups.every(group=>Array.from(pw).some(c=>group.includes(c))));
  document.getElementById('gen-result').textContent=pw;
}
function copyGenPw(){
  const pw=document.getElementById('gen-result').textContent;
  if(!pw)return;
  copyToClipboard(pw,'Generated PW',null);
  closeModal('gen-modal');
}


/* ══ HAPTIC ══ */
function haptic(t){
  if(!navigator.vibrate)return;
  if(t==='light')navigator.vibrate(6);
  else if(t==='success')navigator.vibrate([8,40,8]);
  else if(t==='error')navigator.vibrate([20,60,20]);
  else if(t==='selection')navigator.vibrate(4);
}

/* ══ UI HELPERS ══ */
function showScreen(id,anim){
  if((id==='screen-main'||id==='screen-detail')&&!ensureUnlocked())return;
  const prev=document.querySelector('.screen.active'),next=document.getElementById(id);
  if(prev===next)return;
  if(prev){
    if(anim==='back'){prev.classList.add('anim-si');setTimeout(()=>prev.classList.remove('anim-si'),300);}
    prev.classList.remove('active');
  }
  next.classList.add('active');
  if(anim==='slide'){next.classList.add('anim-si');setTimeout(()=>next.classList.remove('anim-si'),300);}
  else if(anim==='fade'){next.classList.add('anim-fi');setTimeout(()=>next.classList.remove('anim-fi'),250);}
}
function showLoading(t){document.getElementById('loading-text').textContent=t||'Φόρτωση…';document.getElementById('loading').classList.remove('hidden');}
function hideLoading(){document.getElementById('loading').classList.add('hidden');}
function showError(m){const e=document.getElementById('login-error');e.textContent=m;e.style.display='block';}
function hideError(){document.getElementById('login-error').style.display='none';}
function setStatus(m){document.getElementById('login-status').textContent=m;}
function setSyncInfo(time,offline){
  if(!time)return;
  const txt=fmtDate(new Date(time))+(offline?' · offline':'');
  document.getElementById('vault-sync-txt').textContent=`Sync: ${txt}`;
  document.getElementById('vault-info-row').style.display='flex';
}
function fmtDate(dt){return dt.toLocaleDateString('el',{day:'numeric',month:'short'})+' '+dt.toLocaleTimeString('el',{hour:'2-digit',minute:'2-digit'});}
function closeModal(id){
  if(id==='refresh-modal'){const input=document.getElementById('refresh-pw');input.value='';input.type='password';}
  if(id==='gen-modal')document.getElementById('gen-result').textContent='';
  document.getElementById(id).classList.remove('open');
}
function modalBgClick(e,id){if(e.target===document.getElementById(id))closeModal(id);}
function toggleFPw(id){const i=document.getElementById(id);i.type=i.type==='password'?'text':'password';}
function escHtml(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function ab2b64(buf){const b=new Uint8Array(buf);let s='';const ch=8192;for(let i=0;i<b.length;i+=ch)s+=String.fromCharCode(...b.subarray(i,i+ch));return btoa(s);}
function b642ab(b64){const bin=atob(b64),a=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)a[i]=bin.charCodeAt(i);return a.buffer;}
let _toastTimer;
function showToast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('show');clearTimeout(_toastTimer);_toastTimer=setTimeout(()=>t.classList.remove('show'),2400);}
/* ══ WAKE LOCK ══ */
let _wakeLock=null;
async function acquireWakeLock(){
  if(!('wakeLock' in navigator))return;
  try{
    const epoch=securityEpoch;
    if(!vaultData||document.hidden)return;
    const acquired=await navigator.wakeLock.request('screen');
    if(epoch!==securityEpoch||document.hidden||!vaultData){await acquired.release();return;}
    _wakeLock=acquired;
    document.getElementById('wake-dot').classList.add('on');
    acquired.addEventListener('release',()=>{
      if(_wakeLock===acquired){document.getElementById('wake-dot').classList.remove('on');_wakeLock=null;}
    });
  }catch(e){}
}
function releaseWakeLock(){
  if(_wakeLock){_wakeLock.release();_wakeLock=null;}
  document.getElementById('wake-dot').classList.remove('on');
}
// Re-acquire after visibility change (OS can release it)
document.addEventListener('visibilitychange',()=>{
  if(!document.hidden&&_wakeLock===null&&
     document.getElementById('screen-detail').classList.contains('active'))
    acquireWakeLock();
});


['touchstart','click'].forEach(ev=>document.addEventListener(ev,()=>{if(vaultData)resetLockTimer();},{passive:true}));


if('serviceWorker' in navigator)
  window.addEventListener('load',()=>navigator.serviceWorker.register('./sw.js').catch(()=>{}));

/* Static markup listeners, kept outside HTML so CSP disallows inline script. */
function bindStaticUI(){
  document.querySelector('[data-vault-click="ui1"]').addEventListener('click',event=>{_clearClipNow();});
  document.querySelector('[data-vault-click="ui2"]').addEventListener('click',event=>{modalBgClick(event,'refresh-modal');});
  document.querySelector('[data-vault-keydown="ui3"]').addEventListener('keydown',event=>{if(event.key==='Enter')doRefreshConfirm();});
  document.querySelector('[data-vault-click="ui4"]').addEventListener('click',event=>{toggleFPw('refresh-pw');});
  document.querySelector('[data-vault-click="ui5"]').addEventListener('click',event=>{closeModal('refresh-modal');});
  document.querySelector('[data-vault-click="ui6"]').addEventListener('click',event=>{doRefreshConfirm();});
  document.querySelector('[data-vault-click="ui7"]').addEventListener('click',event=>{modalBgClick(event,'gen-modal');});
  document.querySelector('[data-vault-input="ui8"]').addEventListener('input',event=>{genPw();});
  document.querySelector('[data-vault-change="ui9"]').addEventListener('change',event=>{genPw();});
  document.querySelector('[data-vault-change="ui10"]').addEventListener('change',event=>{genPw();});
  document.querySelector('[data-vault-change="ui11"]').addEventListener('change',event=>{genPw();});
  document.querySelector('[data-vault-change="ui12"]').addEventListener('change',event=>{genPw();});
  document.querySelector('[data-vault-click="ui13"]').addEventListener('click',event=>{copyGenPw();});
  document.querySelector('[data-vault-click="ui14"]').addEventListener('click',event=>{closeModal('gen-modal');});
  document.querySelector('[data-vault-click="ui15"]').addEventListener('click',event=>{genPw();});
  document.querySelector('[data-vault-click="ui16"]').addEventListener('click',event=>{copyGenPw();});
  document.querySelector('[data-vault-click="ui17"]').addEventListener('click',event=>{signInGoogle();});
  document.querySelector('[data-vault-change="ui18"]').addEventListener('change',event=>{chooseDriveFile();});
  document.querySelector('[data-vault-click="ui19"]').addEventListener('click',event=>{discoverVaultFiles();});
  document.querySelector('[data-vault-click="ui20"]').addEventListener('click',event=>{signOutGoogle();});
  document.querySelector('[data-vault-keydown="ui21"]').addEventListener('keydown',event=>{if(event.key==='Enter')doUnlock();});
  document.querySelector('[data-vault-click="ui22"]').addEventListener('click',event=>{toggleFPw('master-pw');});
  document.querySelector('[data-vault-click="ui23"]').addEventListener('click',event=>{doUnlock();});
  document.querySelector('[data-vault-click="ui24"]').addEventListener('click',event=>{signOutGoogle();});
  document.querySelector('[data-vault-input="ui25"]').addEventListener('input',event=>{onSearchInput();});
  document.querySelector('[data-vault-click="ui26"]').addEventListener('click',event=>{clearSearch();});
  document.querySelector('[data-vault-click="ui27"]').addEventListener('click',event=>{openGenModal();});
  document.querySelector('[data-vault-click="ui28"]').addEventListener('click',event=>{openRefreshModal();});
  document.querySelector('[data-vault-click="ui29"]').addEventListener('click',event=>{lockVault();});
  document.querySelector('[data-vault-click="ui30"]').addEventListener('click',event=>{toggleTheme();});
  document.querySelector('[data-vault-click="ui31"]').addEventListener('click',event=>{goBack();});
  document.querySelector('[data-vault-keydown="ui33"]').addEventListener('keydown',event=>{if(event.key==='Enter')discoverVaultFiles();});
  document.querySelector('[data-vault-click="ui32"]').addEventListener('click',event=>{shareEntryUrl();});
}
