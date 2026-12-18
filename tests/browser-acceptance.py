"""Synthetic end-to-end UI test; never connects to real Google, Vault, or customer data."""
import base64, functools, http.server, json, os, pathlib, sys, threading, time
from playwright.sync_api import sync_playwright, expect
ROOT=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parent.parent).resolve()
VECTOR=json.loads((pathlib.Path(__file__).resolve().parent/'fernet-vector.json').read_text())
RAW=base64.b64decode(VECTOR['vault']); PW=VECTOR['pw']; CACHE='te_vault_pwa_ciphertext_v2'
LEGACY=['vault_session','bio_master_v2','bio_device_key','vault_pin_v1','google_token','google_token_expiry','vault_recent']
class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self,*args): pass
httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),functools.partial(Handler,directory=str(ROOT)))
threading.Thread(target=httpd.serve_forever,daemon=True).start()
URL=f'http://127.0.0.1:{httpd.server_port}/index.html'; ORIGIN=URL.rsplit('/',1)[0]
FILES=[{'id':'other','name':'passwords-other.vault','modifiedTime':'2026-12-17T00:00:00Z'},{'id':'fixture','name':'passwords.vault','modifiedTime':'2026-12-17T01:00:00Z'}]
def verify(browser,mobile):
    context=browser.new_context(viewport={'width':390,'height':844} if mobile else {'width':1280,'height':900},is_mobile=mobile,has_touch=mobile,service_workers='allow')
    context.grant_permissions(['clipboard-read','clipboard-write'],origin=ORIGIN)
    page=context.new_page();page.set_default_timeout(10000);errors=[];drive=[]
    page.on('pageerror',lambda e: errors.append(str(e)))
    def route_mock(route):
        url=route.request.url;method=route.request.method
        if not url.startswith('https://www.googleapis.com/drive/v3/'):
            route.abort();return
        headers={'access-control-allow-origin':ORIGIN,'access-control-allow-headers':'authorization','access-control-allow-methods':'GET, OPTIONS','cache-control':'no-store'}
        if method=='OPTIONS': route.fulfill(status=204,headers=headers);return
        assert method=='GET',method
        drive.append(url)
        if '/files?' in url: route.fulfill(status=200,headers=headers,json={'files':FILES})
        elif '/files/fixture?alt=media' in url: route.fulfill(status=200,headers=headers,content_type='application/octet-stream',body=RAW)
        elif '/files/fixture?' in url: route.fulfill(status=200,headers=headers,json=FILES[1])
        else: raise AssertionError('Unexpected Drive target: '+url)
    context.route('https://**/*',route_mock)
    page.goto(URL);expect(page.locator('#screen-login')).to_be_visible()
    deadline=time.monotonic()+20
    while not page.evaluate('() => Boolean(navigator.serviceWorker.controller)'):
        assert time.monotonic()<deadline, 'Service worker did not control page'
        time.sleep(0.1)
    page.evaluate('(keys)=>{for(const k of keys){localStorage.setItem(k,"synthetic");sessionStorage.setItem(k,"synthetic")}}',LEGACY)
    page.evaluate('(v)=>localStorage.setItem("vault_encrypted_cache",v)',VECTOR['vault']);page.reload();expect(page.locator('#master-pw')).to_be_visible()
    assert page.evaluate('keys=>keys.every(k=>!localStorage.getItem(k)&&!sessionStorage.getItem(k))',LEGACY)
    def unlock(pw=PW):
        page.locator('#master-pw').fill(pw);page.locator('#btn-unlock').click()
    unlock('wrong-demo-password');expect(page.locator('#login-error')).to_be_visible();assert page.evaluate('localStorage.getItem("vault_encrypted_cache")')==VECTOR['vault']
    unlock();expect(page.locator('#screen-main')).to_be_visible();expect(page.locator('#entry-list')).to_contain_text('Fixture only')
    assert page.evaluate('(key)=>JSON.parse(localStorage.getItem(key)).ciphertext',CACHE)==VECTOR['vault']
    assert page.evaluate('localStorage.getItem("vault_encrypted_cache")') is None
    page.locator('#search-input').fill('not-a-real-secret');expect(page.locator('#entry-list')).not_to_contain_text('Fixture only')
    page.locator('#search-input').fill('Fixture');expect(page.locator('#entry-list')).to_contain_text('Fixture only')
    page.locator('.entry-item').click();expect(page.locator('#screen-detail')).to_be_visible();expect(page.locator('#detail-scroll')).to_contain_text('Password');expect(page.locator('#detail-scroll')).not_to_contain_text('not-a-real-secret')
    page.get_by_title('Εμφάνιση',exact=True).click();expect(page.locator('#detail-scroll')).to_contain_text('not-a-real-secret')
    page.evaluate('lockVault()');expect(page.locator('#screen-login')).to_be_visible();assert page.locator('#detail-scroll').inner_text()=='' and page.locator('#entry-list').inner_text()==''
    # Install/update actually worked; navigate through manifest shortcut in offline mode.
    context.set_offline(True)
    page.goto(URL+'?action=search');expect(page.locator('#master-pw')).to_be_visible();unlock();expect(page.locator('#screen-main')).to_be_visible();expect(page.locator('#search-input')).to_be_focused()
    page.evaluate("window.dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}))");expect(page.locator('#screen-login')).to_be_visible()
    context.set_offline(False)
    # Same-document fragment then reload: the OAuth callback runs exactly once.
    page.goto(URL);page.evaluate("sessionStorage.setItem('te_vault_pwa_oauth_state_v3',JSON.stringify({nonce:'synthetic-nonce',createdAt:Date.now()}))")
    page.goto(URL+'#access_token=synthetic-token&state=synthetic-nonce&expires_in=3600&token_type=Bearer');page.reload()
    expect(page.locator('#drive-file-section')).to_be_visible();expect(page.locator('#drive-file option')).to_have_count(3);expect(page.locator('#pw-section')).not_to_be_visible()
    assert 'access_token' not in page.url
    page.locator('#drive-file').select_option('fixture');expect(page.locator('#master-pw')).to_be_visible();unlock();expect(page.locator('#screen-main')).to_be_visible();assert len(drive)==3,drive
    page.locator('#btn-refresh').click();expect(page.locator('#refresh-modal')).to_have_class('modal-overlay open');page.locator('#refresh-pw').fill(PW);page.locator('#refresh-modal .btn-primary').click();expect(page.locator('#toast')).to_contain_text('Ανανεώθηκε');assert len(drive)==5,drive
    assert all('/files/fixture?' in u for u in drive[1:]);assert page.evaluate("!Object.values(localStorage).some(x=>x.includes('synthetic-token'))&&!Object.values(sessionStorage).some(x=>x.includes('synthetic-token'))")
    page.evaluate('lockVault()');page.locator('#drive-signout').click();expect(page.locator('#gdrive-section')).to_be_visible();assert not page.evaluate('(key)=>localStorage.getItem(key)',CACHE)
    caches=page.evaluate('async()=>{const result={};for(const k of await caches.keys())result[k]=(await (await caches.open(k)).keys()).map(r=>new URL(r.url).pathname+new URL(r.url).search);return result}')
    assert any(k.startswith('te-vault-pwa:') for k in caches),caches
    assert all(i in ['/','/index.html','/app.js?v=20261218-r2','/manifest.json','/icon-192.png','/icon-512.png','/icon-192-flat.png','/icon-512-flat.png'] for a in caches.values() for i in a),caches
    assert not errors,errors
    context.close();print('PASS browser acceptance:', 'mobile emulation' if mobile else 'desktop',flush=True)
try:
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or None)
        verify(browser,False);verify(browser,True);browser.close()
finally:
    httpd.shutdown()
