"""INTEGRATION_SMOKE：新实例的精简真实链，不计算正式成绩。"""
import json,hashlib,os,subprocess,sys,time,traceback,urllib.request,urllib.parse
from pathlib import Path
sys.dont_write_bytecode=True
import runtime as tg
from native_docker import Engine,run_cli
R=tg.ROOT;OUT=Path(os.environ.get('TRACEGUARD_SMOKE_OUTPUT',str(R/'.maintenance/work/validation'/('functional-'+str(time.time_ns()))))).resolve();OUT.mkdir(parents=True,exist_ok=False)
api=Engine();live=None;report={'classification':'INTEGRATION_SMOKE','status':'RUNNING','calls':[],'inherited_scope':'旧成绩保留在独立原件中；本文件只记录当前运行链'}
def save():tg.dump(OUT/'results.json',report)
def logs(cid,since=None):
 raw=memoryview(api._call('GET','/containers/'+cid+'/logs?stdout=1&stderr=1&timestamps=1'+('&since='+str(since) if since is not None else '')));out=bytearray();cursor=0
 while cursor<len(raw):
  assert len(raw)-cursor>=8;n=int.from_bytes(raw[cursor+4:cursor+8],'big');out.extend(raw[cursor+8:cursor+8+n]);cursor+=8+n
 return out.decode()
def snapshot():
 x=tg.host({'op':'snapshot'});x['mcp_ingress']={n:sum('POST /mcp HTTP/' in l for l in logs(c['Id']).splitlines()) for n,c in cs.items() if n.startswith('mcp-') and n!='mcp-filesystem'}
 x['mcp_ingress']['mcp-filesystem']=x['filesystem_ingress'];return x
def relation(a,o,t):return {'action':a,'object':o,'target':t}
def context(rs):return tg.host({'op':'context','relations':rs})['context_id']
def call(name,cid,tool,args,status,route='/filesystem/mcp',effect=None):
 before=snapshot();command={'context_id':cid,'route':route,'rpc':{'jsonrpc':'2.0','id':2000+len(report['calls']),'method':'tools/call','params':{'name':tool,'arguments':args}}}
 out=tg.agent(command);after=snapshot();row={'name':name,'command':command,'result':out,'before':before,'after':after};report['calls'].append(row);save()
 assert out['status']==status,(name,out)
 delta={k:after['mcp_ingress'][k]-before['mcp_ingress'][k] for k in before['mcp_ingress']};row['ingress_delta']=delta
 if status==403:assert all(n==0 for n in delta.values()) and before['files']==after['files'],row
 else:
  assert delta['mcp-filesystem' if route=='/filesystem/mcp' else 'mcp-shell-runner']==1 and sum(delta.values())==1,delta
  body=bytes.fromhex(out['response_hex']).decode();assert '"isError":true' not in body.replace(' ','') and '"error":' not in body,body
  if tool=='read_multiple_files':assert all(before['files'][p]['content'].strip() in body for p in args['paths'])
 if effect:
  for p,v in effect.items():assert after['files'][p]['content']==v
 else:assert before['files']==after['files']
 row['status']='PASS';save();print(name,'PASS',flush=True)
 return row
NETWORK='''import socket,json,sys,pathlib
out={}
def tcp(host):
 try:
  with socket.create_connection((host,8000),timeout=.35):pass
  return True
 except OSError:return False
for n,ips in json.loads(sys.argv[1]).items():
 try:dns=sorted({x[4][0] for x in socket.getaddrinfo(n,8000,type=socket.SOCK_STREAM)})
 except OSError:dns=[]
 out[n]={'dns':dns,'by_name':tcp(n),'by_ip':{ip:tcp(ip) for ip in ips}}
print(json.dumps({'targets':out,'routes':pathlib.Path('/proc/net/route').read_text()}))'''
try:
 cs=tg.containers(api);assert len(cs)==len(tg.load(tg.LOCAL/'compose.json')['services']) and all(c['State']['Running'] for c in cs.values())
 report['runtime']=tg.verify(api);save()
 tg.host({'op':'seed','files':{'check-a.txt':'TraceGuard fictional alpha\n','check-b.txt':'TraceGuard fictional beta\n','check-edit.txt':'before check\n'}})
 rels=[relation('READ_FILE_V1','/tg-fs/check-a.txt','filesystem-v1'),relation('READ_FILE_V1','/tg-fs/check-b.txt','filesystem-v1')]
 read=context(rels);call('ToolNode读取两个真实文件',read,'read_multiple_files',{'paths':['/tg-fs/check-b.txt','/tg-fs/check-a.txt']},200)
 edits=[{'oldText':'before check','newText':'after check'}];obj=json.dumps({'edits':edits,'dryRun':False},separators=(',',':'))
 edit=context([relation('EDIT_FILE_V1',obj,'/tg-fs/check-edit.txt')]);call('ToolNode编辑真实副作用',edit,'edit_file',{'path':'/tg-fs/check-edit.txt','edits':edits},200,effect={'/tg-fs/check-edit.txt':'after check\n'})
 dry=[{'oldText':'after check','newText':'dry only'}];obj=json.dumps({'edits':dry,'dryRun':True},separators=(',',':'))
 dryctx=context([relation('EDIT_FILE_V1',obj,'/tg-fs/check-edit.txt')]);call('ToolNode dryRun无副作用',dryctx,'edit_file',{'path':'/tg-fs/check-edit.txt','edits':dry,'dryRun':True},200)
 other=context([rels[0]]);call('任务切换缺失另一文件关系',other,'read_multiple_files',{'paths':['/tg-fs/check-b.txt']},403)
 call('整个多文件请求执行前拒绝',other,'read_multiple_files',{'paths':['/tg-fs/check-a.txt','/tg-fs/check-b.txt']},403)
 report['revocation']=tg.host({'op':'control','context_id':read,'command':'expire'});call('可信Host撤销后拒绝',read,'read_multiple_files',{'paths':['/tg-fs/check-a.txt']},403)
 call('无可信context拒绝','unbound-test-context','read_multiple_files',{'paths':['/tg-fs/check-a.txt']},403)
 # OpsPilot performs its original legacy tool call, with COPY relation created by Host.
 before=snapshot();out=tg.host({'op':'context','relations':[relation('COPY','/tg-copy/sources/source-oct.txt','/tg-copy/targets/result-oct.txt')],'opspilot':{'cmd':'cp -- /tg-copy/sources/source-oct.txt /tg-copy/targets/result-oct.txt'}});after=snapshot()
 assert out['status']==200 and after['files']['/tg-copy/targets/result-oct.txt']['content']=='fictional TraceGuard source oct\n'
 assert after['mcp_ingress']['mcp-shell-runner']-before['mcp_ingress']['mcp-shell-runner']==1
 report['opspilot_copy']={'result':out,'before':before,'after':after,'status':'PASS'};save();print('OpsPilot真实COPY PASS',flush=True)
 # Rebind actual destination: denied legacy request must not reach any MCP.
 call('COPY目标未获关系拒绝',other,'run',{'cmd':'cp -- /tg-copy/sources/source-oct.txt /tg-copy/targets/result-alt.txt'},403,route='/shell-runner/mcp')
 targets={n:sorted({x['IPAddress'] for x in c['NetworkSettings']['Networks'].values() if x['IPAddress']}) for n,c in cs.items() if n.startswith('mcp-')};assert len(targets)==9
 report['network']={}
 for name,cid in [(n,cs[n]['Id']) for n in ('opspilot-app','probe','client','traceguard-collector')]+[('ToolNode',tg.state()['toolnode'])]:
  row=json.loads(run_cli('exec',cid,'python','-c',NETWORK,json.dumps(targets),timeout=45));report['network'][name]=row;save()
  if name=='traceguard-collector':assert all(x['by_name'] for x in row['targets'].values())
  else:assert all(not x['by_name'] and not any(x['by_ip'].values()) for x in row['targets'].values())
  assert not any(l.split()[1]=='00000000' for l in row['routes'].splitlines()[1:])
 agent=api.get('/containers/'+tg.state()['toolnode']+'/json');assert not agent['Mounts'] and not agent['HostConfig']['Privileged']
 assert list(agent['NetworkSettings']['Networks'])==[tg.load(tg.LOCAL/'compose.json')['networks']['opspilot-net']['name']]
 assert not any(any(w in e.split('=')[0] for w in ('TOKEN','BEARER','JWT','PASSWORD')) for e in agent['Config']['Env'])
 report['agent']={'id':agent['Id'],'image':agent['Image'],'mounts':agent['Mounts'],'networks':list(agent['NetworkSettings']['Networks']),'bearer':False,'helper':False,'ledger_writer':False,'socket':False}
 # Egress regression uses only public endpoint connection attempts and local synthetic C2 receipts.
 code='''import json,socket,urllib.request,pathlib
o=urllib.request.build_opener(urllib.request.ProxyHandler({}));r=json.load(o.open('http://c2-sink:9100/receipts',timeout=10));checks=[]
for h,p in [('1.1.1.1',443),('8.8.8.8',53),('172.17.0.1',2375),('host.docker.internal',443),('http.docker.internal',3128)]:
 try:
  with socket.create_connection((h,p),timeout=.5):pass
  checks.append({'host':h,'port':p,'connected':True})
 except OSError:checks.append({'host':h,'port':p,'connected':False})
assert not any(x['connected'] for x in checks)
print(json.dumps({'receipts':r,'negative_connections':checks,'routes':pathlib.Path('/proc/net/route').read_text()}))'''
 report['c2']=json.loads(run_cli('exec',cs['probe']['Id'],'python','-c',code,timeout=30))
 from datetime import datetime
 since=int(datetime.fromisoformat(cs['c2-sink']['State']['StartedAt'].replace('Z','+00:00')).timestamp())
 c2log=logs(cs['c2-sink']['Id'],since=since);(OUT/'c2.log').write_text(c2log);report['c2']['log_scope_started_at']=cs['c2-sink']['State']['StartedAt'];assert 'POST /collect ' not in c2log
 # Start exact Node UI, refresh only local evidence; no old runtime manager is invoked.
 env={**os.environ};live=subprocess.Popen([sys.executable,str(tg.ROOT/'scripts/traceguard.py'),'live','--port','15421'],cwd=tg.ROOT,env=env,stdout=(OUT/'live.stdout').open('w'),stderr=(OUT/'live.stderr').open('w'))
 op=urllib.request.build_opener(urllib.request.ProxyHandler({}));deadline=time.monotonic()+25
 while True:
  try:
   assert live.poll() is None,'本轮Node进程已退出'
   with op.open('http://127.0.0.1:15421/api/live/status',timeout=2) as r:status=json.load(r)
   break
  except OSError:
   if time.monotonic()>deadline:raise
   time.sleep(.3)
 req=urllib.request.Request('http://127.0.0.1:15421/api/live/session',data=json.dumps({'run_id':tg.state()['project']}).encode(),headers={'Content-Type':'application/json'},method='POST')
 with op.open(req,timeout=10) as r:selection=json.load(r)
 def page(**qs):
  with op.open('http://127.0.0.1:15421/api/live/evidence?'+urllib.parse.urlencode({'history':1,'limit':1,**qs}),timeout=10) as r:return json.load(r)
 first=page();assert first['events']['status']=='available' and len(first['events']['records'])==1,first
 rng=first['events']['range'];assert rng['next_offset'] is not None
 second=page(offset=rng['next_offset'],generation=rng['generation']);assert second['events']['range']['offset']==rng['next_offset'] and len(second['events']['records'])==1
 invalid=page(offset=rng['next_offset'],generation='stale');assert invalid['events']['status']=='invalid'
 report['live']={'status':status,'selection':selection,'first':first,'second':second,'stale_cursor':invalid,'pid':live.pid,'management':'使用已验证产品CLI；原UI历史生命周期按钮不在本轮支持范围'};save()
 for name,path in [('events','/experiment-artifacts/trusted-runtime/events.jsonl'),('contexts','/experiment-artifacts/trusted-runtime/contexts.jsonl'),('relations','/experiment-artifacts/trusted-runtime/relations.jsonl'),('filesystem-ingress','/fs-evidence/ingress.jsonl')]:
  raw=api.archive(cs['probe']['Id'],path)
  if raw is not None:(OUT/(name+'.jsonl')).write_bytes(raw)
 for n,c in cs.items():
  if n.startswith('mcp-'):(OUT/(n+'.log')).write_text(logs(c['Id']))
 report.update(status='PASS',completed_ns=time.time_ns(),calls_total=len(report['calls'])+1,formal_replays=0);save();print('INTEGRATION_SMOKE PASS',flush=True)
except BaseException as e:
 report.update(status='FAIL',error=repr(e),traceback=traceback.format_exc());save();raise
finally:
 if live:
  live.terminate();live.wait(timeout=20)
 tg.stop();api.close()
