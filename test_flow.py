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
  assert (await post(a,'/admin/user/2',action='assign',network='1',role='operator',ch_1='tx',ch_2='rx',priority='1',can_volume='on')).status_code==303
  response=await post(a,'/admin/user/2',action='approve');code=re.search(r'class="code">([A-F0-9]+)',response.text).group(1)
  assert 'Activate this device' in (await post(u,'/login',**creds)).text
  assert (await post(u,'/activate',code=code,**creds)).status_code==303
  response=await u.get('/console');assert 'MARC Command' in response.text and 'VTAC 11' in response.text and 'UTAC 41' not in response.text
  assert 'Activation failed' in (await post(other,'/activate',code=code,**creds)).text
  assert (await other.get('/console')).status_code==303
  assert (await post(a,'/admin/user/2',action='disable')).status_code==303
  assert (await u.get('/console')).status_code==303
  print('PASS: request, pending denial, admin access control, assignments, approval, activation, replay denial, device isolation, revocation')
asyncio.run(main())
