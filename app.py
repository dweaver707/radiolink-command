import os, sqlite3, secrets, hashlib, hmac, time, re, json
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
        if not c.execute('SELECT 1 FROM networks').fetchone():
            c.execute("INSERT INTO networks VALUES(1,'MARC 3 — Training','Florida MARC 3')")
            for i,(n,r,g) in enumerate([('MARC Command','APX 8000','RSP-Z2'),('VTAC 11','APX 8000','RSP-Z2'),('UTAC 41','APX 6000','ACU-M'),('Logistics','APX N70','RSP-Z2'),('Fire Dispatch','APX 6000','ACU-M')],1): c.execute('INSERT INTO channels VALUES(?,?,?,?,?)',(i,1,n,r,g))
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
        users=[dict(u) for u in c.execute("SELECT id,email,name,agency,reason,status,role,network,device_hash,code_exp,can_priority,can_monitor,can_volume,priority_channel FROM users WHERE role!='admin' ORDER BY status='pending' DESC,id DESC")];nets=[dict(n) for n in c.execute('SELECT * FROM networks')];channels=[dict(ch) for ch in c.execute('SELECT * FROM channels')];assignments={(a['uid'],a['channel']):a['access'] for a in c.execute('SELECT * FROM assignments')};logs=[dict(l) for l in c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 30')]
    return view(r,'admin.html',users=users,nets=nets,channels=channels,assignments=assignments,logs=logs)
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
            try:net=int(f.get('network','0'))
            except ValueError:raise HTTPException(400)
            if not c.execute('SELECT 1 FROM networks WHERE id=?',(net,)).fetchone():raise HTTPException(400,'Select a network')
            role=f.get('role','monitor');role=role if role in ('monitor','operator','team lead','coml') else 'monitor';c.execute('DELETE FROM assignments WHERE uid=?',(uid,));allowed=[]
            for ch in c.execute('SELECT id FROM channels WHERE network=?',(net,)).fetchall():
                access=f.get('ch_'+str(ch['id']),'none')
                if access in ('rx','tx'):
                    if role=='monitor':access='rx'
                    c.execute('INSERT INTO assignments VALUES(?,?,?)',(uid,ch['id'],access));allowed.append(ch['id'])
            try:priority=int(f.get('priority','0'))
            except ValueError:priority=0
            if priority not in allowed:priority=allowed[0] if allowed else None
            c.execute('UPDATE users SET network=?,role=?,can_priority=?,can_monitor=?,can_volume=?,priority_channel=? WHERE id=?',(net,role,int('can_priority' in f),int('can_monitor' in f),int('can_volume' in f),priority,uid));audit(c,a['email'],'Assignments updated for '+u['email'])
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
@app.post('/admin/channel')
async def add_channel(r:Request):
    a=admin(r);f=await form(r);name=f.get('name','').strip();radio=f.get('radio','');gateway=f.get('gateway','')
    if not name or len(name)>80 or radio not in ('APX 8000','APX 6000','APX N70') or gateway not in ('RSP-Z2','ACU-M'):raise HTTPException(400)
    with db() as c:c.execute('INSERT INTO channels(network,name,radio,gateway) VALUES(?,?,?,?)',(int(f['network']),name,radio,gateway));audit(c,a['email'],'Created simulated channel '+name)
    return redirect('/admin')
@app.get('/console')
def console(r:Request):
    u=user(r)
    if not u:return redirect('/login')
    if u['role']=='admin':return redirect('/admin')
    with db() as c:
        channels=[dict(x) for x in c.execute('SELECT ch.*,a.access FROM channels ch JOIN assignments a ON a.channel=ch.id WHERE a.uid=? AND ch.network=?',(u['id'],u['network']))];n=c.execute('SELECT * FROM networks WHERE id=?',(u['network'],)).fetchone()
    return view(r,'console.html',channels=channels,network=n)
