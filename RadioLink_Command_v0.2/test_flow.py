import os,tempfile,re,asyncio
os.environ.update(ADMIN_EMAIL='admin@example.test',ADMIN_PASSWORD='Test-admin-password-123',COOKIE_SECURE='0',DATABASE_PATH=tempfile.mkdtemp()+'/test.db')
import app,httpx
async def main():
 app.init(); transport=httpx.ASGITransport(app=app.app)
 async with httpx.AsyncClient(transport=transport,base_url='http://test') as a,httpx.AsyncClient(transport=transport,base_url='http://test') as u,httpx.AsyncClient(transport=transport,base_url='http://test') as other:
  async def post(client,path,**data):
   if not client.cookies.get('rl_csrf'): await client.get('/')
   return await client.post(path,data=dict(csrf=client.cookies.get('rl_csrf'),**data))
  assert (await u.get('/')).status_code==200
  assert (await post(u,'/request',email='operator@example.test',name='Test Operator',agency='MARC',reason='Exercise',password='Operator-test-password')).status_code==200
  creds=dict(email='operator@example.test',password='Operator-test-password')
  assert 'not approved' in (await post(u,'/login',**creds)).text
  assert (await u.get('/admin')).status_code==403
  assert (await post(a,'/login',email='admin@example.test',password='Test-admin-password-123')).status_code==303
  assert (await a.get('/admin')).status_code==200
  for name in ('MARC Command','MARC Operations','Private Network'):
   assert (await post(a,'/admin/network',name=name,agency='MARC')).status_code==303
  assert (await post(a,'/admin/gateway',name='Z2-01',model='RSP-Z2',site='Trailer',ip='192.168.50.101')).status_code==303
  assert (await post(a,'/admin/network/1/resources',resource_1='on')).status_code==303
  assert (await post(a,'/admin/network/2/resources',resource_1='on')).status_code==303
  with app.db() as c:
   assert c.execute('SELECT COUNT(*) FROM resources').fetchone()[0]==2
   assert c.execute('SELECT COUNT(*) FROM network_resources WHERE resource=1').fetchone()[0]==2
  assert (await post(a,'/admin/user/2',action='assign',role='operator',net_1='tx',net_2='rx',priority='1',can_volume='on',can_monitor='on',can_priority='on')).status_code==303
  assert (await a.get('/admin')).status_code==200
  response=await post(a,'/admin/user/2',action='approve');code=re.search(r'class="code">([A-F0-9]+)',response.text).group(1)
  assert 'Activate this device' in (await post(u,'/login',**creds)).text
  assert (await post(u,'/activate',code=code,**creds)).status_code==303
  response=await u.get('/console');assert 'MARC Command' in response.text and 'MARC Operations' in response.text and 'Private Network' not in response.text
  assert (await post(u,'/console/preferences',mode_1='rx',mode_2='tx',priority='1')).status_code==403
  assert (await post(u,'/console/preferences',mode_1='rx',mode_2='none',priority='3')).status_code==403
  assert (await post(u,'/console/preferences',mode_1='rx',mode_2='none',priority='1')).status_code==303
  assert (await u.get('/console')).status_code==200
  assert (await post(u,'/admin/network/1/resources',resource_2='on')).status_code==403
  app.init()
  with app.db() as c:
   assert c.execute('SELECT COUNT(*) FROM network_access').fetchone()[0]==2
   assert c.execute('SELECT COUNT(*) FROM network_preferences').fetchone()[0]==2
  assert 'Activation failed' in (await post(other,'/activate',code=code,**creds)).text
  assert (await other.get('/console')).status_code==303
  assert (await post(a,'/admin/user/2',action='disable')).status_code==303
  assert (await u.get('/console')).status_code==303
  print('PASS: request, pending denial, admin access control, assignments, approval, activation, replay denial, device isolation, revocation')
asyncio.run(main())
