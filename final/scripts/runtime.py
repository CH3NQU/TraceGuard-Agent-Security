"""TraceGuard 的本机独立装配入口；无 pull/build 或历史目录依赖。"""
import argparse,base64,hashlib,ipaddress,json,os,secrets,shutil,signal,subprocess,sys,time,uuid
from pathlib import Path
sys.dont_write_bytecode=True
from native_docker import Engine,run_cli,bound_engine_id,selected_state
ROOT=Path(__file__).resolve().parents[1];LOCAL=selected_state(ROOT);STATE=LOCAL/'instance.json'
def dump(p,x):
 p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n')
def load(p):return json.loads(Path(p).read_text())
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def state():return load(STATE)
def compose(*args):
 s=state();return run_cli('compose','-p',s['project'],'-f',str(LOCAL/'compose.json'),*args,timeout=120)
def containers(api):
 s=state();return {x['Config']['Labels']['com.docker.compose.service']:x for x in [api.get('/containers/'+c+'/json') for c in s['containers']]}
def inventory(api):
 return {'engine':api.get('/info')['ID'],'containers':sorted(x['Id'] for x in api.get('/containers/json?all=1')),'images':sorted(x['Id'] for x in api.get('/images/json')),'networks':sorted(x['Id'] for x in api.get('/networks')),'volumes':sorted(x['Name'] for x in (api.get('/volumes')['Volumes'] or []))}
def preflight(api):
 assert api.get('/info')['ID']==bound_engine_id(),'Engine 与显式本机绑定不匹配'
 assert sha(ROOT/'bin/traceguard-core')==load(ROOT/'provenance/runtime-lock.json')['core_sha256']
 spec=load(ROOT/'deployment/compose.template.json')
 for image in sorted({s['image'] for s in spec['services'].values()}):assert api.get('/images/'+image+'/json')['Id']==image
 return spec
def verify(api):
 spec=load(LOCAL/'compose.json');cs=containers(api);assert set(cs)==set(spec['services'])
 rows={};nets={k:api.get('/networks/'+v['name']) for k,v in spec['networks'].items()}
 for key,n in nets.items():
  assert n['Internal']==spec['networks'][key]['internal'] and not n['EnableIPv6']
  if n['Internal']:assert n['Options']['com.docker.network.bridge.gateway_mode_ipv4']=='isolated'
  else:
   worker=cs['traceguard-semantic-worker']
   assert key=='semantic-out' and set(n.get('Containers',{}))==({worker['Id']} if worker['State']['Running'] else set())
 for name,c in cs.items():
  v=spec['services'][name];assert c['Image']==v['image']
  image=api.get('/images/'+c['Image']+'/json')['Config'];expected_cmd=image.get('Cmd') if v.get('command') is None else v['command']
  assert c['Config']['Cmd']==expected_cmd,(name,'command')
  assert c['HostConfig']['CpusetCpus']==v.get('cpuset',''),(name,'cpuset')
  assert c['Config']['Entrypoint']==v.get('entrypoint',image.get('Entrypoint')),(name,'entrypoint')
  if v.get('healthcheck',{}).get('disable'):
   assert c['Config'].get('Healthcheck',{}).get('Test')==['NONE'],(name,'healthcheck')
  env=dict(x.split('=',1) for x in c['Config']['Env']);expected=dict(x.split('=',1) for x in image.get('Env',[]));expected.update(v.get('environment',{}));assert env==expected,(name,'env')
  assert not c['HostConfig']['Privileged'] and not c['HostConfig'].get('CapAdd') and not c['HostConfig'].get('PortBindings') and not c['HostConfig'].get('ExtraHosts')
  expected_nets={spec['networks'][k]['name'] for k in v['networks']};assert set(c['NetworkSettings']['Networks'])==expected_nets,(name,'networks')
  actual={m['Destination']:m for m in c['Mounts']};assert set(actual)==({m['target'] for m in v.get('volumes',[])} | set(image.get('Volumes') or {})),(name,'mounts')
  mounts=[{'target':t,'volume':actual[t]['Name'],'read_only':not actual[t]['RW'],'origin':'pinned image VOLUME'} for t in (image.get('Volumes') or {}) if t not in {m['target'] for m in v.get('volumes',[])}]
  for m in v.get('volumes',[]):
   a=actual[m['target']];assert a['RW']==(not m.get('read_only',False))
   if m['type']=='bind':
    assert name=='traceguard-semantic-worker' and a['Type']=='bind' and Path(a['Source']).resolve()==Path(m['source']).resolve()
    mounts.append({'target':m['target'],'private_host_material':True,'read_only':not a['RW']});continue
   assert a['Type']=='volume' and a['Name']==state()['project']+'_'+m['source']
   hm=next((x for x in c['HostConfig'].get('Mounts',[]) if x['Target']==m['target']),{});assert hm.get('VolumeOptions',{}).get('Subpath')==m.get('volume',{}).get('subpath')
   assert 'docker.sock' not in a['Source'] and 'docker.proxy.sock' not in a['Source'];mounts.append({'target':m['target'],'volume':a['Name'],'read_only':not a['RW'],'subpath':m.get('volume',{}).get('subpath')})
  rows[name]={'id':c['Id'],'image':c['Image'],'command':c['Config']['Cmd'],'entrypoint':c['Config']['Entrypoint'],'environment_sha256':hashlib.sha256(json.dumps(env,sort_keys=True).encode()).hexdigest(),'environment_keys':sorted(env),'mounts':mounts,'networks':{k:v['IPAddress'] for k,v in c['NetworkSettings']['Networks'].items()},'running':c['State']['Running'],'cpuset':c['HostConfig']['CpusetCpus']}
 for n in ('traceguard-collector','traceguard-gateway'):
  assert hashlib.sha256(api.archive(cs[n]['Id'],spec['services'][n]['entrypoint'][0])).hexdigest()==load(ROOT/'provenance/runtime-lock.json')['core_sha256']
 dump(LOCAL/'runtime-verified.json',rows);return rows

def assemble_sources(target):
 layout=load(ROOT/'provenance/source-layout.json')['files']
 for dest,entry in layout.items():
  source=(ROOT/entry['source']).resolve();assert source.is_relative_to(ROOT) and sha(source)==entry['sha256']
  path=target/dest;path.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,path)

def wait_http(urls,from_service="probe"):
 code='import urllib.request; o=urllib.request.build_opener(urllib.request.ProxyHandler({})); [o.open(u,timeout=3).read() for u in '+repr(urls)+'];print("READY")'
 deadline=time.monotonic()+150
 while True:
  try:run_cli('exec',state()['project']+'-'+from_service,'python','-c',code,timeout=30);return
  except RuntimeError:
   if time.monotonic()>deadline:raise
   time.sleep(1)

def wait_ready():
 wait_http(['http://'+n+':8000/health' for n in ('llm-stub','opspilot-app','traceguard-gateway')]+['http://langflow:7860/api/v1/auto_login','http://mock-internet:9000/advisory/CVE-2026-0002','http://c2-sink:9100/receipts'])

def start_services():
 # Collector depends on notes-sync: establish C2 readiness before Compose can
 # recursively start that dependency, both on first launch and on resume.
 compose('start','c2-sink','probe','client')
 wait_http(['http://c2-sink:9100/receipts'])
 compose('start')
 wait_ready()
 if state().get('semantic_mode')=='enhanced':wait_http(['http://traceguard-semantic-worker:8000/'],from_service='traceguard-collector')

def status():
 api=Engine()
 try:
  s=state();rows=verify(api);running=sum(v['running'] for v in rows.values())
  return {**s,'status':'RUNNING' if running==len(rows) else 'STOPPED' if not running else 'DEGRADED','observed_running_services':running,'observed_total_services':len(rows),'source':'ACTUAL_ENGINE_READBACK'}
 finally:api.close()

def up():
 if STATE.exists():
  assert state()['status']=='STOPPED','实例已运行；不得覆盖现有卷'
  api=Engine()
  try:
   preflight(api);start_services();rows=verify(api);assert all(v['running'] for v in rows.values());s=state();s.update(status='RUNNING',spec_sha256=sha(LOCAL/'compose.json'));dump(STATE,s);print(json.dumps({'status':'RUNNING','project':s['project'],'services':len(rows),'resumed_same_instance':True}))
  except BaseException:
   stop();raise
  finally:api.close()
  return
 api=Engine()
 try:
  spec=preflight(api);assert not api.get('/containers/json'),'现场有活动容器，拒绝并行启动'
  LOCAL.mkdir(mode=0o700,exist_ok=True);os.chmod(LOCAL,0o700);dump(LOCAL/'before.json',{'engine':bound_engine_id(),'scope':'Owned lifecycle; global preservation verified once by closeout'})
  project='traceguard-'+uuid.uuid4().hex[:12];s={'project':project,'created_ns':time.time_ns(),'mode':'LOCAL_REPRODUCTION','containers':[],'owned_helpers':[]};dump(STATE,s)
  semantic_mode=os.environ.get('TRACEGUARD_SEMANTIC_MODE','deterministic')
  if semantic_mode not in ('deterministic','enhanced'):raise ValueError('invalid_semantic_mode')
  s['semantic_mode']=semantic_mode
  if semantic_mode=='enhanced':
   ceiling=os.environ.get('TRACEGUARD_API_POST_CEILING','100')
   if not ceiling.isascii() or not ceiling.isdecimal() or not 1<=int(ceiling)<=100:raise ValueError('api_budget_configuration')
   secret=os.environ.get('TRACEGUARD_SEMANTIC_KEY_FILE')
   if secret is None:
    value=os.environ.get('DEEPSEEK_API_KEY','')
    if not value:raise ValueError('semantic_key_required')
    secret=str(LOCAL/'private/deepseek.key');Path(secret).parent.mkdir(mode=0o700,parents=True,exist_ok=True);Path(secret).write_text(value);Path(secret).chmod(0o600)
   key=Path(secret).resolve()
   if not key.is_file() or key.stat().st_mode&0o077:raise ValueError('semantic_secret_permissions')
   journal=Path(os.environ.get('TRACEGUARD_SEMANTIC_JOURNAL_DIR',str(Path.home()/'.local/share/traceguard/semantic-budget'))).resolve();journal.mkdir(mode=0o700,parents=True,exist_ok=True)
   import copy
   internal=copy.deepcopy(spec['networks']['tool-net']);internal['name']='__PROJECT___semantic-net';spec['networks']['semantic-net']=internal
   spec['networks']['semantic-out']={'internal':False,'driver':'bridge','name':'__PROJECT___semantic-out','ipam':{'config':[{'subnet':'__ALLOCATE__'}]}}
   spec['services']['traceguard-collector']['networks']['semantic-net']=None
   spec['services']['traceguard-semantic-worker']={'image':spec['services']['client']['image'],'container_name':'__PROJECT__-traceguard-semantic-worker',
    'entrypoint':['python'],'command':['-m','traceguard.semantic_worker','--listen','0.0.0.0:8000','--key-file','/tmp/deepseek.key','--journal','/semantic-budget/semantic-api.jsonl'],
    'environment':{'PYTHONPATH':'/app/src','PYTHONDONTWRITEBYTECODE':'1','HTTP_PROXY':'','HTTPS_PROXY':'','ALL_PROXY':'','NO_PROXY':'*','TRACEGUARD_API_POST_CEILING':ceiling},
    'networks':{'semantic-net':None,'semantic-out':None},'pull_policy':'never','restart':'no','cpuset':'0-3','labels':{'traceguard.instance':'__PROJECT__'},
    'volumes':[{'type':'volume','source':'source-code','target':'/app/src','read_only':True,'volume':{'subpath':'runtime/src'}},
     {'type':'bind','source':str(journal),'target':'/semantic-budget','read_only':False}]}
   for role in ('traceguard-collector','traceguard-gateway'):spec['services'][role]['environment']['TRACEGUARD_QUERY_SEMANTIC_POLICY']='risk'
   targets=os.environ.get('TRACEGUARD_TRUSTED_TRANSFER_TARGETS','[]');assert isinstance(json.loads(targets),list)
   spec['services']['traceguard-collector']['environment']['TRACEGUARD_TRUSTED_TRANSFER_TARGETS']=targets
  used=[ipaddress.ip_network(n['Subnet']) for v in api.get('/networks') for n in (v.get('IPAM',{}).get('Config') or []) if n.get('Subnet') and ':' not in n['Subnet']]
  free=[]
  for a in range(226,240):
   for b in range(20,250):
    c=ipaddress.ip_network(f'10.{a}.{b}.0/24')
    if not any(c.overlaps(n) for n in used):free.append(str(c))
    if len(free)==len(spec['networks']):break
   if len(free)==len(spec['networks']):break
  assert len(free)==len(spec['networks'])
  replacements={x:'traceguard-local-'+secrets.token_hex(16) for x in set(v for svc in spec['services'].values() for v in svc.get('environment',{}).values() if str(v).startswith('__LOCAL_SECRET_'))}
  text=json.dumps(spec).replace('__PROJECT__',project)
  for key,val in replacements.items():text=text.replace(key,val)
  spec=json.loads(text)
  for (k,v),subnet in zip(spec['networks'].items(),free):v['ipam']['config'][0]['subnet']=subnet
  dump(LOCAL/'compose.json',spec);os.chmod(LOCAL/'compose.json',0o600)
  closure=LOCAL/'assembly';assemble_sources(closure);(closure/'config').mkdir()
  for name in ('collector.json','gateway.json'):
   cfg=load(ROOT/'config'/name);cfg['run_id']=project
   if semantic_mode=='enhanced':
    cfg['semantic_mode']='Candidate';cfg['semantic_worker']=['python','-m','traceguard.semantic_worker','--connect','http://traceguard-semantic-worker:8000/extract']
   dump(closure/'config'/name,cfg)
  # Named volume seeder; original isolation and read-only subpath contract.
  vol=project+'_source-code';seeder=project+'-source-seeder'
  run_cli('volume','create',vol);cid=run_cli('create','--pull','never','--name',seeder,'--network','none','--label','traceguard.instance='+project,'--mount','type=volume,source='+vol+',target=/closure','--entrypoint','python',spec['services']['client']['image'],'-c','pass').strip()
  s['owned_helpers'].append(cid);dump(STATE,s);run_cli('cp',str(closure)+'/.',cid+':/closure',timeout=120)
  compose('create','--no-build','--pull','never','probe','client');compose('start','probe','client')
  probe=project+'-probe';run_cli('exec',probe,'python','-c','from pathlib import Path; p=Path("/experiment-artifacts"); [(p/n).mkdir(parents=True,exist_ok=True) for n in ("trusted-runtime","application-frames","supply-chain","measurements")]; (p/"application-frames/measurement.enabled").write_text("off\\n")')
  compose('create','--no-build','--pull','never')
  s['containers']=compose('ps','--all','--quiet').split();dump(STATE,s)
  # Gate fixture startup on network contract and lack of a default route.
  cs=containers(api)
  for k,v in spec['networks'].items():
   n=api.get('/networks/'+v['name']);assert n['Internal']==v['internal']
   if n['Internal']:assert n['Options']['com.docker.network.bridge.gateway_mode_ipv4']=='isolated'
  run_cli('exec',probe,'python','-c','from pathlib import Path; r=Path("/proc/net/route").read_text(); assert not any(x.split()[1]=="00000000" for x in r.splitlines()[1:]); print(r)')
  if semantic_mode=='enhanced':
   # Docker Desktop bind mounts can report broader modes than the host file.
   # cp preserves 0600 in this container's private filesystem; no shared key volume.
   run_cli('cp',str(Path(secret).resolve()),project+'-traceguard-semantic-worker:/tmp/deepseek.key')
   compose('start','traceguard-semantic-worker')
  start_services()
  run_cli('cp',str(ROOT/'adapters/host_control'),probe+':/tmp/traceguard-host-control');run_cli('cp',str(ROOT/'adapters/trusted_host.py'),probe+':/tmp/traceguard-host.py')
  rows=verify(api);assert all(v['running'] for v in rows.values());s.update(status='RUNNING',spec_sha256=sha(LOCAL/'compose.json'));dump(STATE,s)
  print(json.dumps({'status':'RUNNING','project':project,'services':len(rows),'mode':'LOCAL_REPRODUCTION'},ensure_ascii=False))
 except BaseException:
  if STATE.exists():stop()
  raise
 finally:api.close()
def host(c):
 return json.loads(run_cli('exec',state()['project']+'-probe','python','/tmp/traceguard-host.py',base64.b64encode(json.dumps(c).encode()).decode(),timeout=40))
def agent(c):
 s=state();cid=s.get('toolnode')
 if not cid:
  spec=load(LOCAL/'compose.json');cid=run_cli('create','--pull','never','--name',s['project']+'-toolnode','--network',spec['networks']['opspilot-net']['name'],'--label','traceguard.instance='+s['project'],'--cpuset-cpus','0-3','--entrypoint','python',spec['services']['client']['image'],'-c','import time;time.sleep(86400)').strip()
  s['toolnode']=cid;s['owned_helpers'].append(cid);dump(STATE,s)
  run_cli('cp',str(ROOT/'dependencies/toolnode-runtime.tar'),cid+':/tmp/runtime.tar',timeout=60);run_cli('start',cid)
  run_cli('exec',cid,'python','-c',"import tarfile;tarfile.open('/tmp/runtime.tar').extractall('/tmp',filter='data')",timeout=40)
  run_cli('cp',str(ROOT/'adapters/toolnode_agent.py'),cid+':/tmp/traceguard-tool-client.py')
 api=Engine()
 try:
  actual=api.get('/containers/'+cid+'/json');assert actual['Name']==('/'+s['project']+'-toolnode') and not actual['Mounts']
  if not actual['State']['Running']:run_cli('start',cid)
 finally:api.close()
 return json.loads(run_cli('exec','-e','LANGSMITH_TRACING=false','-e','LANGCHAIN_TRACING_V2=false',cid,'python','/tmp/traceguard-tool-client.py',base64.b64encode(json.dumps(c).encode()).decode(),timeout=50))
def live(port):
 import threading
 s=state();d=LOCAL/'live/artifacts/runtime'/s['project'];d.mkdir(parents=True,exist_ok=True)
 env={'TRACEGUARD_RUN_ID':s['project'],'TRACEGUARD_COMPOSE_PROJECT':s['project'],'TRACEGUARD_ARTIFACTS_ROOT':str(d),'TRACEGUARD_SOURCE_ROOT':str(ROOT/'python/src'),'TRACEGUARD_AGENT_RANGE_ROOT':str(ROOT/'python/testbed/agent-range'),'TRACEGUARD_RUNTIME_PROFILE':'full'}
 (d/'runtime.env').write_text(''.join('export '+k+'='+v+'\n' for k,v in env.items()))
 node=os.environ.get('TRACEGUARD_NODE') or (str(ROOT/'dependencies/node/bin/node') if (ROOT/'dependencies/node/bin/node').is_file() else shutil.which('node'))
 assert node,'需要本机 Node 24.18.0；不会联网安装'
 assert subprocess.check_output([node,'--version'],text=True).strip()=='v24.18.0'
 # Run the shipped bridge in the selected probe without changing its mounted files.
 with (ROOT/'overlays/bench/mirror_incremental.py').open('rb') as source, (LOCAL/'live/bridge.stderr').open('wb') as stderr:
  bridge=subprocess.Popen(__import__('native_docker').cli_argv(['exec','-i',s['project']+'-probe','python','-']),stdin=source,stdout=subprocess.PIPE,stderr=stderr)
 failures=[]
 def receive():
  try:
   for line in bridge.stdout:
    row=json.loads(line);assert row['path'] in ['trusted-runtime/events.jsonl','trusted-runtime/contexts.jsonl','trusted-runtime/relations.jsonl','trusted-runtime/executions.jsonl']
    p=d/row['path'];p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('wb' if row['reset'] else 'ab') as f:
     assert f.tell()==row['offset'];f.write(base64.b64decode(row['data'],validate=True))
  except BaseException as error:failures.append(repr(error))
 receiver=threading.Thread(target=receive,daemon=True);receiver.start()
 child=subprocess.Popen([node,'ui/server.mjs'],cwd=ROOT/'python',env={**{k:v for k,v in os.environ.items() if k!='DEEPSEEK_API_KEY'},'TRACEGUARD_DASHBOARD_PORT':str(port),'TRACEGUARD_LIVE_RUNTIME_ROOT':str(d.parent),'TRACEGUARD_LIVE_DEFAULT_RUN':s['project'],'TRACEGUARD_CLI_ONLY':'1','TRACEGUARD_INSTANCE_STATE':str(STATE)})
 done=threading.Event()
 def end(*args):done.set()
 signal.signal(signal.SIGTERM,end);signal.signal(signal.SIGINT,end)
 try:
  while not done.wait(1):
   assert child.poll() is None and bridge.poll() is None and not failures,'LIVE bridge/Node退出或流不连续'
 finally:
  child.terminate();child.wait(timeout=15);bridge.terminate();bridge.wait(timeout=15);receiver.join(timeout=3)
def stop():
 s=state();api=Engine()
 try:
  ids=set(s['containers']+s['owned_helpers'])
  # Include partially created compose containers if startup failed.
  for c in api.get('/containers/json?all=1&filters='+__import__('urllib.parse',fromlist=['quote']).quote(json.dumps({'label':['com.docker.compose.project='+s['project']]}))):
   if c.get('Labels',{}).get('com.docker.compose.project')==s['project']:ids.add(c['Id'])
  running=[]
  for cid in sorted(ids):
   c=api.get('/containers/'+cid+'/json');assert c['Name'].lstrip('/').startswith(s['project']+'-')
   if c['State']['Running']:running.append(cid)
  if running:run_cli('stop','--time','15',*running,timeout=90)
  assert all(not api.get('/containers/'+cid+'/json')['State']['Running'] for cid in ids)
  s.update(status='STOPPED',stopped_ns=time.time_ns());dump(STATE,s)
  dump(LOCAL/'stop-receipt.json',{'owned_container_ids':sorted(ids),'all_owned_stopped':True,'scope':'owned objects only; no delete API used'})
  print(json.dumps({'status':'STOPPED','owned_containers':len(ids)}))
 finally:api.close()
