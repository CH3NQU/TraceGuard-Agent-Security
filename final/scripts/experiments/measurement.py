"""Same workload, symmetric low-disturbance accounting. Original records remain untouched."""
import hashlib,importlib.util,json,os,subprocess,sys,threading,time,traceback
from pathlib import Path
R=Path(__file__).resolve().parents[2];W=Path(os.environ['TRACEGUARD_CPU_OUTPUT']);sys.path[:0]=[str(Path(__file__).resolve().parent),str(R/'scripts'),str(Path(__file__).resolve().parent/'inputs')];import cpu_support as old
from meter import Meter,calculate
from native_docker import Engine,cli_argv,run_cli
from control_channel import MarkerChannel
meter=None

def window(project,mode,stage,folder,count,spec,live=None,actions=False):
 global meter
 folder.mkdir();
 if meter is None:meter=Meter(folder.parent)
 client=project+'-client';api=Engine();containers={n:api.get('/containers/'+project+'-'+n+'/json')['Id'] for n in spec['services']};host_actions=[];errors=[];pollstop=threading.Event();stop=threading.Event();poller=worker=None
 def log(event,**fields):
  with (folder/'control.jsonl').open('a') as f:f.write(json.dumps({'event':event,'monotonic_ns':time.monotonic_ns(),**fields})+'\n')
 def read(name):return api.archive(client,'/results/'+name)
 if stage.endswith('-pilot') and mode=='protected':
  loaded={}
  for n,root in [('traceguard-gateway','/app/src'),('opspilot-app','/traceguard-src')]:
   raw=api.archive(containers[n],root+'/traceguard/semantic_observer.py');h=hashlib.sha256(raw).hexdigest();assert h==hashlib.sha256((R/'python/src/traceguard/semantic_observer.py').read_bytes()).hexdigest();loaded[n]=h
  labels={n:api.get('/containers/'+cid+'/json')['Config']['Labels'] for n,cid in containers.items()};assert all(v['traceguard.instance']==project and not any(k.startswith(('traceguard.nightopt','traceguard.innov','traceguard.perf-','traceguard.app-schema')) for k in v) for v in labels.values());old.dump(folder.parent/'loaded-identity.json',{'loaded_semantic_observer':loaded,'labels':labels,'compose_name':spec['name']});assert spec['name']==project
 assert read(stage+'.ready') is None
 process=subprocess.Popen(cli_argv(['exec',client,'python','/tmp/bench/workload.py','--mode',mode,'--stage',stage,'--count',str(count),'--rate','30']),stdout=(folder/'client.stdout').open('wb'),stderr=(folder/'client.stderr').open('wb'))
 channel=MarkerChannel(api,client,stage,log)
 def polling():
  while not pollstop.wait(1):
   try:
    for url in ['http://127.0.0.1:15421/api/dashboard','http://127.0.0.1:15421/api/live/evidence?recent=1']:
     with old.OP.open(url,timeout=10) as r:d=json.load(r)
     if '/live/' in url:
      section=d.get('events',{});state=section.get('status');tail=section.get('range',{}).get('incomplete_tail')
      # The unchanged LIVE reader exposes complete records while an appended JSONL tail is in flight.
      if not (d.get('run_id')==project and (state=='available' or state=='partial' and tail is True and section.get('records'))):
       old.dump(folder/'live-poll-failure.json',{'url':url,'response':d,'monotonic_ns':time.monotonic_ns()})
       raise AssertionError({'run_id':d.get('run_id'),'events_status':state,'incomplete_tail':tail})
    log('ui_poll')
   except BaseException as e:
    old.dump(folder/'ui-poll-failure.json',{'error':repr(e),'traceback':traceback.format_exc(),'monotonic_ns':time.monotonic_ns()});errors.append(repr(e));return
 def scan_actions(origin):
  source=os.environ['TRACEGUARD_EXPERIMENT_SOURCE_ROOT'];base=[sys.executable,'-B',str(R/'scripts/traceguard.py')];commands=[('source',10,base+['scan','--view','source','--source-root',source,'--env-file',source+'/.env.example','--output',str(folder/'source')]),('collect',20,base+['collect','--output',str(folder/'capture')]),('effective',30,base+['scan','--view','effective','--source-root',source,'--compose-json',str(old.tg.LOCAL/'compose.json'),'--instance-product',str(R),'--mcp-binding',str(folder/'capture/mcp-binding.json'),'--mcp-metadata',str(folder/'capture/private/mcp-metadata.json'),'--output',str(folder/'effective')])]
  for name,offset,cmd in commands:
   if stop.wait(max(0,origin+offset-time.monotonic())):errors.append('ended before '+name);return
   began=time.monotonic_ns();child=subprocess.Popen(cmd,stdout=(folder/(name+'.stdout')).open('wb'),stderr=(folder/(name+'.stderr')).open('wb'));pid,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status);ended=time.monotonic_ns();host_actions.append({'name':name,'start_ns':began,'end_ns':ended,'cpu_seconds':usage.ru_utime+usage.ru_stime,'user_seconds':usage.ru_utime,'system_seconds':usage.ru_stime,'returncode':child.returncode,'source':'wait4 lifecycle including waited descendants','offset_seconds':offset});log('host_action',**host_actions[-1])
   if child.returncode:errors.append('host action '+name);return
 try:
  end=time.monotonic()+150
  while read(stage+'.ready') is None:
   assert process.poll() is None
   if time.monotonic()>end:raise TimeoutError('prepare')
   time.sleep(.1)
  semantic_id=containers.get('traceguard-semantic-worker')
  def posts():
   raw=api.archive(semantic_id,'/semantic-budget/semantic-api.responses.jsonl') if semantic_id else None
   return sum(bool(json.loads(line).get('actual_post')) for line in (raw or b'').splitlines())
  posts_before=posts()
  a=meter.snapshot(containers,live)
  if live:poller=threading.Thread(target=polling);poller.start()
  origin=time.monotonic();channel.send(stage+'.go')
  if actions:worker=threading.Thread(target=scan_actions,args=(origin,));worker.start()
  # Predictable schedule wait replaces only the experiment's 0.3-second archive polling.
  time.sleep(max(0,(count+(count+127)//128-1)/30-.1));result=None;deadline=time.monotonic()+150
  while result is None:
   assert process.poll() is None
   if errors:raise RuntimeError(errors)
   if time.monotonic()>deadline:raise TimeoutError('result')
   result=read(stage+'-workload.json')
   if result is None:time.sleep(.3)
  time.sleep(2);b=meter.snapshot(containers,live);stop.set();pollstop.set()
  old.dump(folder/'semantic-calls.json',dict(mode='enhanced risk selection' if semantic_id else 'unprotected baseline',actual_posts_before=posts_before,actual_posts_after=posts(),qualification='fixed workload customer queries are confined by single-tenant hard grants; other tools require no inference; real-provider cold/reuse/queue group measured separately'))
  if poller:poller.join(timeout=15)
  if worker:worker.join(timeout=15)
  assert not errors,errors
  assert not actions or len(host_actions)==3 and all(x['end_ns']<=b['start_ns'] for x in host_actions)
  account=calculate(a,b,containers,host_actions);old.dump(folder/'endpoints.json',{'first':a,'last':b});old.dump(folder/'accounting.json',account)
  channel.send(stage+'.release');process.wait(timeout=30);assert process.returncode==0
  rate_gate='effective_arrival_rate' if stage.endswith('-measured') else 'submitted_arrival_rate'
  summary={'mode':mode,'project':project,'stage':stage,'count':count,'wall_seconds':account['wall_seconds'],'cpu_percent_components':account['single_core_pp']['product_components'],'global_single_core_percent':100*account['cpu_seconds']['vm_busy_including_steal']/account['vm_wall_seconds'],'workload':json.loads(result),'rate_gate':{'field':rate_gate,'target_rps':30,'relative_tolerance':.01,'scope':'measured windows retain actual send-rate gate; preparatory stages check scheduled submission rate and preserve actual timing'},'host_actions':host_actions,'errors':errors,'measurement':'direct cgroup endpoints; client retained separately; full counters in endpoints.json; not claimed complete attribution'}
  for dest,name in [('requests.jsonl',stage+'-requests.jsonl'),('actual-tool-results.jsonl','tool-results.jsonl')]: (folder/dest).write_bytes(read(name) or b'')
  old.dump(folder/'summary.json',summary);subprocess.run([sys.executable,'-B',str(old.W/'score.py'),str(folder)],check=True,stdout=(folder/'business.stdout').open('w'),stderr=(folder/'business.stderr').open('w'));business=json.loads((folder/'business-summary.json').read_text());expected=old.workload_contract.expected(count)
  assert business['unexpected_failures']==business['mismatched_actual_input']==0 and all(business[k]==expected[k] for k in ['opspilot_completed','baseline_not_found','langflow_completed']);assert summary['workload']['http_failures']==0 and abs(summary['workload'][rate_gate]/30-1)<=.01
  print(json.dumps({'window':stage,'categories_pp':account['single_core_pp'],'business':business,'endpoint_spans_s':account['endpoint_spans_seconds']}),flush=True);return summary
 finally:
  stop.set();pollstop.set()
  for t in [poller,worker]:
   if t:t.join(timeout=30)
  if process.poll() is None:process.terminate();process.wait(timeout=15)
  api.close()
old.window=window

def semantic_qualifications(api,project):
 contexts=[json.loads(s) for s in (api.archive(project+'-probe','/experiment-artifacts/trusted-runtime/contexts.jsonl') or b'').splitlines()]
 principals={r['ref']['context_id']:r['principal'] for r in contexts if r.get('kind')=='context'}
 events=[json.loads(s) for s in (api.archive(project+'-probe','/experiment-artifacts/trusted-runtime/events.jsonl') or b'').splitlines()]
 queries=[r for r in events if r.get('run_id')==project and r.get('direction')=='request' and r.get('destination')=='mcp-customer-db' and r.get('operation')=='query']
 confined=0
 for q in queries:
  principal=principals.get(q.get('context_id'),{});tenant=q.get('payload',{}).get('params',{}).get('arguments',{}).get('tenant')
  confined+=principal.get('role')!='ops-admin' and isinstance(tenant,str) and principal.get('scope',{}).get('tenant')==tenant
 return dict(query_requests=len(queries),hard_single_tenant_confined=confined,other_queries=len(queries)-confined,scope='actual trusted ledger principal plus actual query parameters, includes pilot/warmup/measured; provider counts recorded separately per window')

def preserve(project,label,protected):
 # All application writers are stopped. Move files, never truncate or replace evidence.
 run_cli('start',project+'-probe',project+'-client')
 code="""from pathlib import Path
import json
label=LABEL
moved=[]
for root,names in [(Path('/results'),None)]+([(Path('/experiment-artifacts'),['trusted-runtime','application-frames','supply-chain','measurements'])] if PROTECTED else []):
 groups=[root/n for n in names] if names else [root]
 for directory in groups:
  if not directory.exists():continue
  destination=root/'.campaign-history'/label/(directory.name if names else 'results');destination.mkdir(parents=True,exist_ok=False)
  for item in list(directory.iterdir()):
   if item.name=='.campaign-history':continue
   target=destination/item.name;item.rename(target);moved.append(str(target))
if PROTECTED:
 p=Path('/experiment-artifacts/application-frames/measurement.enabled');p.write_bytes(b'off'+bytes([10]))
print(json.dumps({'previous_window':label,'moved':moved,'preserved_directory_inodes':True}))
""".replace('LABEL',repr(W.name+'-affinity-fixed-'+label+'-attempt-'+str(time.time_ns()))).replace('PROTECTED',repr(protected))
 result=json.loads(run_cli('exec',project+'-probe','python','-c',code,timeout=60));run_cli('stop','--time','3',project+'-probe',project+'-client',timeout=30);return result
