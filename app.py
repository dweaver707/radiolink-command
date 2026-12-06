import os, sqlite3, secrets, hashlib, hmac, time, re, json, ipaddress
from contextlib import contextmanager
from urllib.parse import parse_qs
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pathlib import Path
BASE=Path(__file__).parent
DB=os.environ.get('DATABASE_PATH',str(BASE/'data'/'radio.db'))
SECURE=os.environ.get('COOKIE_SECURE','1')!='0'
ADMIN_EMAIL=os.environ.get('ADMIN_EMAIL','').strip().lower()
ADMIN_PASSWORD=os.environ.get('ADMIN_PASSWORD','')
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
app.mount('/static',StaticFiles(directory=BASE/'static'),name='static')
env=Environment(loader=FileSystemLoader(BASE/'templates'),autoescape=select_autoescape(['html']))
@contextmanager
def db():
    c=sqlite3.connect(DB,timeout=15); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c; c.commit()
    except: c.rollback(); raise
    finally: c.close()
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def pw_hash(p):
    salt=secrets.token_hex(16); return salt+':'+hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()
def verify(p,stored):
    try:
        salt,key=stored.split(':'); return hmac.compare_digest(key,hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex())
    except Exception: return False
def now(): return int(time.time())
def init():
    Path(DB).parent.mkdir(parents=True,exist_ok=True)
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,name TEXT NOT NULL,agency TEXT NOT NULL,reason TEXT NOT NULL,pw TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',role TEXT NOT NULL DEFAULT 'monitor',network INTEGER,code_hash TEXT,code_exp INTEGER,device_hash TEXT,created INTEGER NOT NULL,can_priority INTEGER DEFAULT 1,can_monitor INTEGER DEFAULT 1,can_volume INTEGER DEFAULT 1,priority_channel INTEGER); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INTEGER REFERENCES users(id),expires INTEGER); CREATE TABLE IF NOT EXISTS networks(id INTEGER PRIMARY KEY,name TEXT UNIQUE,agency TEXT); CREATE TABLE IF NOT EXISTS channels(id INTEGER PRIMARY KEY,network INTEGER REFERENCES networks(id),name TEXT,radio TEXT,gateway TEXT); CREATE TABLE IF NOT EXISTS assignments(uid INTEGER REFERENCES users(id),channel INTEGER REFERENCES channels(id),access TEXT,PRIMARY KEY(uid,channel)); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts INTEGER,actor TEXT,action TEXT); CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY,count INTEGER,start INTEGER);''')
        if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            if not ADMIN_EMAIL or len(ADMIN_PASSWORD)<14: raise RuntimeError('Set ADMIN_EMAIL and ADMIN_PASSWORD (14+ characters) before first startup.')
            c.execute("INSERT INTO users(email,name,agency,reason,pw,status,role,created) VALUES(?,?,?,?,?,'approved','admin',?)",(ADMIN_EMAIL,'Platform Administrator','RadioLink','Initial administrator',pw_hash(ADMIN_PASSWORD),now()))
        c.executescript("""CREATE TABLE IF NOT EXISTS gateways(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, model TEXT NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL, UNIQUE(site,ip));
        CREATE TABLE IF NOT EXISTS resources(id INTEGER PRIMARY KEY, gateway INTEGER NOT NULL REFERENCES gateways(id), endpoint INTEGER NOT NULL, UNIQUE(gateway,endpoint));
        CREATE TABLE IF NOT EXISTS network_resources(network INTEGER REFERENCES networks(id), resource INTEGER REFERENCES resources(id), PRIMARY KEY(network,resource));
        CREATE TABLE IF NOT EXISTS network_access(uid INTEGER REFERENCES users(id), network INTEGER REFERENCES networks(id), access TEXT CHECK(access IN ('rx','tx')), PRIMARY KEY(uid,network));
        CREATE TABLE IF NOT EXISTS schema_updates(version INTEGER PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS network_preferences(uid INTEGER REFERENCES users(id), network INTEGER REFERENCES networks(id), mode TEXT CHECK(mode IN ('none','rx','tx')), PRIMARY KEY(uid,network));
        """)
        if 'priority_network' not in [r['name'] for r in c.execute('PRAGMA table_info(users)')]:
            c.execute('ALTER TABLE users ADD COLUMN priority_network INTEGER')
        # Never promote a legacy channel grant into access to a whole network.
        # Preserve old grants for reference; admin explicitly reauthorizes networks.
        if not c.execute('SELECT 1 FROM schema_updates WHERE version=2').fetchone():
            c.execute('INSERT INTO schema_updates VALUES(2)')
            audit(c,'system','V0.2 migration: legacy channel grants preserved; network access requires administrator review')
@app.on_event('startup')
def startup(): init()
def audit(c,actor,action): c.execute('INSERT INTO audit(ts,actor,action) VALUES(?,?,?)',(now(),actor,action))
def cookie(response,name,value,max_age): response.set_cookie(name,value,max_age=max_age,httponly=True,secure=SECURE,samesite='strict',path='/')
def csrf(r): return r.cookies.get('rl_csrf') or secrets.token_urlsafe(32)
def user(r):
    t=r.cookies.get('rl_session',''); d=r.cookies.get('rl_device','')
    if not t:return None
    with db() as c:
        u=c.execute('SELECT u.* FROM users u JOIN sessions s ON s.uid=u.id WHERE s.token=? AND s.expires>? AND u.status=\'approved\'',(digest(t),now())).fetchone()
        if u and (u['role']=='admin' or (u['device_hash'] and d and hmac.compare_digest(u['device_hash'],digest(d)))): return dict(u)
    return None
def view(r,template,**kw):
    token=csrf(r); res=HTMLResponse(env.get_template(template).render(csrf=token,user=user(r),**kw)); cookie(res,'rl_csrf',token,86400); return res
def redirect(path): return RedirectResponse(path,status_code=303)
async def form(r):
    raw=await r.body()
    if len(raw)>32000: raise HTTPException(413)
    data={k:v[-1] for k,v in parse_qs(raw.decode(),keep_blank_values=True).items()}
    token=r.cookies.get('rl_csrf','')
    if not token or not hmac.compare_digest(token,data.get('csrf','')):raise HTTPException(403,'Invalid form token. Refresh the page.')
    return data
def limit(key,max_count=12,seconds=900):
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); a=c.execute('SELECT * FROM attempts WHERE key=?',(key,)).fetchone()
        if a and a['start']>now()-seconds:
            if a['count']>=max_count: raise HTTPException(429,'Too many attempts. Try again later.')
            c.execute('UPDATE attempts SET count=count+1 WHERE key=?',(key,))
        else:c.execute('INSERT OR REPLACE INTO attempts VALUES(?,1,?)',(key,now()))
def admin(r):
    u=user(r)
    if not u or u['role']!='admin':raise HTTPException(403,'Administrator access required')
    return u
def session(c,u,res):
    token=secrets.token_urlsafe(32); c.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(token),u['id'],now()+43200));cookie(res,'rl_session',token,43200)
@app.middleware('http')
async def security(r,call_next):
    response=await call_next(r); response.headers['X-Content-Type-Options']='nosniff';response.headers['X-Frame-Options']='DENY';response.headers['Referrer-Policy']='no-referrer';response.headers['Cache-Control']='no-store';response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";return response
@app.get('/')
def home(r:Request):
    u=user(r)
    return redirect('/admin' if u['role']=='admin' else '/console') if u else view(r,'home.html')
@app.get('/request')
def request_page(r:Request):return view(r,'request.html')
@app.post('/request')
async def request_account(r:Request):
    f=await form(r);limit('request:'+str(r.client.host),8);email=f.get('email','').strip().lower();name=f.get('name','').strip();agency=f.get('agency','').strip();reason=f.get('reason','').strip();p=f.get('password','')
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or len(email)>254 or not name or not agency or not reason or max(len(name),len(agency),len(reason))>500 or not 12<=len(p)<=128:return view(r,'request.html',error='Complete all fields and use a password of 12–128 characters.')
    with db() as c:
        if not c.execute('SELECT 1 FROM users WHERE email=?',(email,)).fetchone():
            c.execute('INSERT INTO users(email,name,agency,reason,pw,created) VALUES(?,?,?,?,?,?)',(email,name,agency,reason,pw_hash(p),now()));audit(c,email,'Account requested')
    return view(r,'message.html',title='Request received',message='If this is a new account, your request is pending administrator review. Contact your administrator for approval and a device activation code. No access is granted yet.')
@app.get('/login')
def login_page(r:Request):return view(r,'login.html')
@app.post('/login')
async def login(r:Request):
    f=await form(r);email=f.get('email','').strip().lower();p=f.get('password','');limit('login-ip:'+str(r.client.host),30);limit('login:'+email,10)
    with db() as c:
        u=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        if not u or len(p)>128 or not verify(p,u['pw']):return view(r,'login.html',error='Invalid credentials.')
        if u['status']!='approved':return view(r,'login.html',error='Account is not approved or has been disabled.')
        d=r.cookies.get('rl_device','')
        if u['role']!='admin' and (not d or not u['device_hash'] or not hmac.compare_digest(digest(d),u['device_hash'])):return view(r,'activate.html',email=email)
        res=redirect('/admin' if u['role']=='admin' else '/console');session(c,u,res);audit(c,email,'Signed in');return res
@app.get('/activate')
def activate_page(r:Request):return view(r,'activate.html',email='')
@app.post('/activate')
async def activate(r:Request):
    f=await form(r);email=f.get('email','').strip().lower();p=f.get('password','');code=f.get('code','').strip().upper();limit('activate-ip:'+str(r.client.host),25);limit('activate:'+email,8)
    with db() as c:
        c.execute('BEGIN IMMEDIATE');u=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
        if not u or u['role']=='admin' or u['status']!='approved' or len(p)>128 or not verify(p,u['pw']) or not u['code_hash'] or (u['code_exp'] or 0)<now() or not hmac.compare_digest(u['code_hash'],digest(code)):
            return view(r,'activate.html',email=email,error='Activation failed. Check your password and code, or request a new code from your administrator.')
        device=secrets.token_urlsafe(32);c.execute('UPDATE users SET device_hash=?,code_hash=NULL,code_exp=NULL WHERE id=?',(digest(device),u['id']));c.execute('DELETE FROM sessions WHERE uid=?',(u['id'],));res=redirect('/console');cookie(res,'rl_device',device,31536000);session(c,u,res);audit(c,email,'Device activated');return res
@app.post('/logout')
async def logout(r:Request):
    await form(r)
    with db() as c:c.execute('DELETE FROM sessions WHERE token=?',(digest(r.cookies.get('rl_session','')),))
    res=redirect('/');res.delete_cookie('rl_session',path='/');return res
@app.get('/admin')
def admin_page(r:Request):
    admin(r)
    with db() as c:
        users=[dict(u) for u in c.execute("SELECT id,email,name,agency,reason,status,role,network,device_hash,code_exp,can_priority,can_monitor,can_volume,priority_network FROM users WHERE role!='admin' ORDER BY status='pending' DESC,id DESC")]
        nets=[dict(n) for n in c.execute('SELECT * FROM networks ORDER BY name')]
        gateways=[dict(g) for g in c.execute('SELECT * FROM gateways ORDER BY name')]
        resources=[dict(x) for x in c.execute('SELECT r.*,g.name AS gateway_name,g.model FROM resources r JOIN gateways g ON g.id=r.gateway ORDER BY g.name,r.endpoint')]
        links={(x['network'],x['resource']) for x in c.execute('SELECT * FROM network_resources')}
        assignments={(x['uid'],x['network']):x['access'] for x in c.execute('SELECT * FROM network_access')}
        legacy=[dict(x) for x in c.execute('SELECT u.email,n.name AS network,ch.name AS channel,a.access FROM assignments a JOIN users u ON u.id=a.uid JOIN channels ch ON ch.id=a.channel JOIN networks n ON n.id=ch.network ORDER BY u.email,n.name')]
        logs=[dict(l) for l in c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 30')]
    return view(r,'admin.html',users=users,nets=nets,gateways=gateways,resources=resources,links=links,assignments=assignments,legacy=legacy,logs=logs)
@app.post('/admin/user/{uid}')
async def manage(r:Request,uid:int):
    a=admin(r);f=await form(r);action=f.get('action');code=None
    with db() as c:
        u=c.execute("SELECT * FROM users WHERE id=? AND role!='admin'",(uid,)).fetchone()
        if not u:raise HTTPException(404)
        if action in ('approve','reissue'):
            if action=='reissue' and u['status']!='approved':raise HTTPException(400,'Approve account first')
            code=secrets.token_hex(8).upper();c.execute("UPDATE users SET status='approved',code_hash=?,code_exp=?,device_hash=NULL WHERE id=?",(digest(code),now()+86400,uid));c.execute('DELETE FROM sessions WHERE uid=?',(uid,));audit(c,a['email'],action+' '+u['email'])
        elif action=='disable':
            c.execute("UPDATE users SET status='disabled',device_hash=NULL,code_hash=NULL,code_exp=NULL WHERE id=?",(uid,));c.execute('DELETE FROM sessions WHERE uid=?',(uid,));audit(c,a['email'],'Disabled '+u['email'])
        elif action=='assign':
            role=f.get('role','operator')
            if role not in ('monitor','operator','team lead','coml'):raise HTTPException(400,'Invalid role')
            c.execute('DELETE FROM network_access WHERE uid=?',(uid,));allowed=[]
            for n in c.execute('SELECT id FROM networks').fetchall():
                access=f.get('net_'+str(n['id']),'none')
                if access not in ('none','rx','tx'):raise HTTPException(400,'Invalid permission')
                if access!='none':
                    if role=='monitor':access='rx'
                    c.execute('INSERT INTO network_access VALUES(?,?,?)',(uid,n['id'],access));allowed.append(n['id'])
            # User preferences never survive a grant change in a way that expands access.
            c.execute('DELETE FROM network_preferences WHERE uid=?',(uid,))
            try:priority=int(f.get('priority','0'))
            except ValueError:priority=0
            if priority not in allowed:priority=allowed[0] if allowed else None
            c.execute('UPDATE users SET role=?,can_priority=?,can_monitor=?,can_volume=?,priority_network=? WHERE id=?',(role,int('can_priority' in f),int('can_monitor' in f),int('can_volume' in f),priority,uid));audit(c,a['email'],'Network grants updated for '+u['email'])
        else:raise HTTPException(400)
    if code:return view(r,'code.html',code=code,email=u['email'])
    return redirect('/admin')
@app.post('/admin/network')
async def add_network(r:Request):
    a=admin(r);f=await form(r);name=f.get('name','').strip();agency=f.get('agency','').strip()
    if not name or not agency or max(len(name),len(agency))>120:raise HTTPException(400)
    try:
        with db() as c:c.execute('INSERT INTO networks(name,agency) VALUES(?,?)',(name,agency));audit(c,a['email'],'Created network '+name)
    except sqlite3.IntegrityError:raise HTTPException(400,'Network name already exists')
    return redirect('/admin')
@app.post('/admin/gateway')
async def add_gateway(r:Request):
    a=admin(r);f=await form(r);name=f.get('name','').strip();model=f.get('model');site=f.get('site','').strip()
    try:ip=str(ipaddress.ip_address(f.get('ip','')))
    except ValueError:raise HTTPException(400,'Enter a valid IP address')
    if not name or not site or max(len(name),len(site))>120 or model not in ('RSP-Z2','ACU-M'):raise HTTPException(400,'Invalid gateway configuration')
    try:
        with db() as c:
            gid=c.execute('INSERT INTO gateways(name,model,site,ip) VALUES(?,?,?,?)',(name,model,site,ip)).lastrowid
            for port in (1,2):c.execute('INSERT INTO resources(gateway,endpoint) VALUES(?,?)',(gid,port))
            audit(c,a['email'],'Registered unverified gateway '+name)
    except sqlite3.IntegrityError:raise HTTPException(400,'Gateway name or site/address already registered')
    return redirect('/admin#gateways')
@app.post('/admin/network/{nid}/resources')
async def link_resources(r:Request,nid:int):
    a=admin(r);f=await form(r)
    with db() as c:
        if not c.execute('SELECT 1 FROM networks WHERE id=?',(nid,)).fetchone():raise HTTPException(404)
        c.execute('DELETE FROM network_resources WHERE network=?',(nid,))
        for x in c.execute('SELECT id FROM resources').fetchall():
            if 'resource_'+str(x['id']) in f:c.execute('INSERT INTO network_resources VALUES(?,?)',(nid,x['id']))
        audit(c,a['email'],'Resource membership updated for network '+str(nid)+' (no RF patch)')
    return redirect('/admin#networks')
@app.get('/console')
def console(r:Request):
    u=user(r)
    if not u:return redirect('/login')
    if u['role']=='admin':return redirect('/admin')
    with db() as c:
        nets=[dict(x) for x in c.execute("SELECT n.*,a.access,COALESCE(p.mode,a.access) AS mode,(SELECT COUNT(*) FROM network_resources nr WHERE nr.network=n.id) AS resource_count FROM networks n JOIN network_access a ON a.network=n.id LEFT JOIN network_preferences p ON p.uid=a.uid AND p.network=n.id WHERE a.uid=? ORDER BY n.name",(u['id'],))]
        for n in nets:
            if n['access']=='rx' and n['mode']=='tx':n['mode']='rx'
    return view(r,'console.html',nets=nets)
@app.post('/console/preferences')
async def preferences(r:Request):
    u=user(r)
    if not u or u['role']=='admin':raise HTTPException(403)
    f=await form(r)
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        u2=c.execute("SELECT * FROM users WHERE id=? AND status='approved' AND device_hash=?",(u['id'],u['device_hash'])).fetchone()
        if not u2:raise HTTPException(403)
        grants={x['network']:x['access'] for x in c.execute('SELECT * FROM network_access WHERE uid=?',(u['id'],))}
        if u2['can_monitor']:
            for nid,access in grants.items():
                mode=f.get('mode_'+str(nid),access)
                if mode not in ('none','rx','tx') or (mode=='tx' and access!='tx'):raise HTTPException(403,'Preference exceeds administrator grant')
                c.execute('INSERT OR REPLACE INTO network_preferences VALUES(?,?,?)',(u['id'],nid,mode))
        if u2['can_priority']:
            try:priority=int(f.get('priority','0'))
            except ValueError:raise HTTPException(400)
            if priority and priority not in grants:raise HTTPException(403)
            c.execute('UPDATE users SET priority_network=? WHERE id=?',(priority or None,u['id']))
    return redirect('/console')
