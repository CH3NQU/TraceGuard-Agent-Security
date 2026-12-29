"""当前受管运行器与采集合同的少量成对检查；不连接Docker、不执行被扫源。"""
import contextlib,copy,hashlib,io,json,os,sys,tempfile
from pathlib import Path
from unittest.mock import patch
sys.dont_write_bytecode=True
os.environ.pop('TRACEGUARD_STATE_DIR',None)  # 本文件的实例均来自隔离临时根。
R=Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'scripts'))
import host_snapshot as host
import static_inventory as cli
host.docker.bound_engine_id=lambda:'test-engine'
IMAGE='sha256:'+'a'*64;CID='a'*64;SEED='b'*64
checks=[]
def passed(name):checks.append({'id':name,'status':'PASS'})
class API:
 def __init__(self,root,project='selected-instance'):
  self.root=root;self.project=project;self.calls=[];self.events=[];self.engine='test-engine'
  services=['traceguard-collector','probe','client','opspilot-app','traceguard-gateway','llm-stub','mcp-unfamiliar'];self.ids={n:f'{i:064x}' for i,n in enumerate(services,1)}
  self.spec={'services':{n:{'image':IMAGE} for n in services},'networks':{'opspilot-net':{'name':project+'_opspilot-net'}}}
  self.state={'mode':'LOCAL_REPRODUCTION','project':project,'containers':list(self.ids.values()),'owned_helpers':[CID,SEED,CID],'toolnode':CID,'status':'STOPPED'}
  self.config={'run_id':project,'listen':'0.0.0.0:8000','routes':{'/random/mcp':{'destination':'mcp-routed-alias','upstream':'http://mcp-unfamiliar:8000'}}}
  self.containers={cid:{'Id':cid,'Image':IMAGE,'Name':'/'+project+'-'+n,'Config':{'Cmd':None,'Entrypoint':None,'Labels':{'com.docker.compose.project':project,'com.docker.compose.service':n}},'State':{'Running':False}} for n,cid in self.ids.items()}
  for cid in [CID,SEED]:self.containers[cid]={'Id':cid,'Image':IMAGE,'Name':'/not-a-role-name','Config':{'Labels':{'traceguard.instance':project}},'State':{'Running':False},'HostConfig':{'Privileged':False},'Mounts':[],'NetworkSettings':{'Networks':{project+'_opspilot-net':{}}}}
  (root/'.local/assembly/config').mkdir(parents=True);(root/'adapters').mkdir()
  for n in ['toolnode_agent.py','langgraph_adapter.py','trusted_host.py']:(root/'adapters'/n).write_text('raise RuntimeError("source must never execute")\n# '+n)
  self.entry={(CID,'/tmp/traceguard-tool-client.py'):(root/'adapters/toolnode_agent.py').read_bytes(),(CID,'/tmp/traceguard-toolnode/langgraph_adapter.py'):(root/'adapters/langgraph_adapter.py').read_bytes(),(self.ids['probe'],'/tmp/traceguard-host.py'):(root/'adapters/trusted_host.py').read_bytes()};self.sync()
 def sync(self):
  self.state['spec_sha256']=hashlib.sha256(json.dumps(self.spec).encode()).hexdigest()
  for name,obj in [('instance.json',self.state),('compose.json',self.spec)]: (self.root/'.local'/name).write_text(json.dumps(obj))
  (self.root/'.local/assembly/config/collector.json').write_text(json.dumps(self.config))
 def get(self,path):self.calls.append(('GET',path));assert path=='/info';return {'ID':self.engine}
 def _call(self,method,path,allow_missing=False):
  self.calls.append((method,path));assert method=='GET';cid=path.split('/')[2];return json.dumps(self.containers[cid]).encode() if cid in self.containers else None
 def archive(self,cid,path):
  self.calls.append(('archive',cid,path))
  if path=='/etc/traceguard/collector.json':return json.dumps(self.config).encode()
  if path.endswith('/events.jsonl'):return b''.join(json.dumps(e).encode()+b'\n' for e in self.events)
  if '/trusted-runtime/' in path:return b''
  return self.entry.get((cid,path))
 def running(self):
  for c in self.containers.values():c['State']['Running']=True
 def close(self):pass
class Reply:
 def __init__(self,payload):self.status=200;self.data=json.dumps(payload).encode()
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def read(self):return self.data
with tempfile.TemporaryDirectory() as folder:
 root=Path(folder)/'trusted';root.mkdir();api=API(root)
 def snapshot():return host.inspect_instance(root,api)
 original=host.managed_assets(snapshot());assert len(original)==1 and original[0]['attributes']['runtime_state']=='STOPPED' and not original[0]['attributes']['executed_this_scan']
 assert original[0]['attributes']['execution_mode']=='PREDETERMINED_TOOLCALL' and not original[0]['attributes']['autonomous_model_agent']
 api.containers[CID]['Name']='/arbitrary-renamed-client';assert host.managed_assets(snapshot())==original
 renamed=copy.deepcopy(snapshot());renamed['instance_id']='different-instance';assert host.managed_assets(renamed)[0]['asset_id']!=original[0]['asset_id']
 api.state.pop('toolnode');api.sync();assert not host.managed_assets(snapshot())
 api.state['toolnode']=CID;api.sync();passed('structured_role_stopped_renamed_deduplicated_and_instance_scoped_identity')
 def unknown(reason):
  snap=snapshot();assert not host.managed_assets(snap) and snap['managed_access_instances'][0]['issue']==reason
 owner=api.containers[CID]['Config']['Labels']['traceguard.instance'];api.containers[CID]['Config']['Labels']['traceguard.instance']='forged';unknown('MANAGED_OWNERSHIP_OR_CONTRACT_CONFLICT');api.containers[CID]['Config']['Labels']['traceguard.instance']=owner
 api.state['owned_helpers']=[SEED];api.sync();unknown('ROLE_NOT_OWNED_HELPER');api.state['owned_helpers']=[CID,SEED];api.sync()
 c=api.containers.pop(CID);unknown('MANAGED_CONTAINER_MISSING');api.containers[CID]=c
 b=api.entry[(CID,'/tmp/traceguard-tool-client.py')];api.entry[(CID,'/tmp/traceguard-tool-client.py')]=b'other entry';unknown('ENTRY_OR_ADAPTER_CONFLICT');api.entry[(CID,'/tmp/traceguard-tool-client.py')]=b
 for ordinary in [SEED,api.ids['probe']]:
  api.state['toolnode']=ordinary;api.sync();assert not host.managed_assets(snapshot())
 api.state['toolnode']=CID;api.sync();passed('forged_ownership_stale_id_wrong_entry_seeder_and_probe_not_agents')
 engine=api.engine;api.engine='wrong-engine'
 try:snapshot()
 except ValueError as e:assert 'ENGINE_MISMATCH' in str(e)
 else:raise AssertionError('wrong Engine accepted')
 api.engine=engine
 for path in [Path(folder)/'missing-product',root]:
  with patch.object(host.docker,'run_cli',side_effect=AssertionError('must not launch services')):
   try:host.collect(path,Path(folder)/'stopped',api)
   except (ValueError,OSError) as e:assert path!=root or 'INSTANCE_STOPPED' in str(e)
   else:raise AssertionError('stopped or missing instance accepted')
 assert not (Path(folder)/'stopped').exists()
 existing=Path(folder)/'existing';existing.mkdir();(existing/'keep').write_text('preserve')
 with patch.object(host,'inspect_instance',side_effect=AssertionError('must fail before Docker')):
  try:host.collect(root,existing,api)
  except ValueError as e:assert 'OUTPUT_EXISTS' in str(e)
 assert (existing/'keep').read_text()=='preserve';passed('wrong_engine_missing_stopped_instance_and_existing_output_fail_safely')
 api.running();requests=[];mode={'pagination':True,'fail':False,'old_run':False}
 def native(*args,**kwargs):
  assert args[:4]==('exec',api.ids['probe'],'python','/tmp/traceguard-host.py') or args[:4]==('exec',api.ids['probe'],'python','-c')
  if args[3]=='/tmp/traceguard-host.py':return json.dumps({'host_status':200,'context_id':'current-context','instance_id':'synthetic-context'})
  assert args[4]==host.PROTOCOL_READER;c=json.loads(args[5])
  class Opener:
   def open(self,request,timeout):
    rpc=json.loads(request.data);requests.append((request.full_url,rpc));assert request.full_url=='http://traceguard-collector:8000/random/mcp' and rpc['method'] in ['initialize','tools/list']
    if mode['fail']:raise OSError('simulated transport loss')
    if rpc['method']=='initialize':result={'serverInfo':{'name':'actual-unfamiliar-service','version':'1'}}
    else:
     paged=mode['pagination'] and not rpc['params'].get('cursor');result={'tools':[{'name':'page-one' if paged else 'page-two','description':'Report object shape.','inputSchema':{'type':'object'}}]}
     if paged:result['nextCursor']='next-page'
    payload={'jsonrpc':'2.0','id':rpc['id'],'result':result}
    api.events.append({'direction':'response','source':'mcp-routed-alias','operation':rpc['method'],'status':200,'run_id':'old-run' if mode['old_run'] else api.project,'context_id':c['context_id'],'event_id':'event-'+str(len(api.events)),'request_event_id':'request-'+str(len(api.events)),'payload':payload})
    return Reply(payload)
  buf=io.StringIO()
  with patch('urllib.request.build_opener',return_value=Opener()),patch.object(sys,'argv',['probe',json.dumps(c)]),contextlib.redirect_stdout(buf):exec(compile(host.PROTOCOL_READER,'trusted_product_reader','exec'),{})
  return buf.getvalue()
 with patch.object(host.docker,'run_cli',side_effect=native):out=host.collect(root,Path(folder)/'capture',api)
 assert out['status']=='COLLECTED' and len(out['sessions'])==1 and out['sessions'][0]['pages']==2 and len(requests)==3 and out['automatic_lifecycle_actions']==0
 assert (Path(folder)/'capture/private/mcp-metadata.json').stat().st_mode&0o777==0o600
 assert not any(rpc['method']=='tools/call' for _,rpc in requests)
 passed('actual_product_protocol_reader_paginates_via_collector_then_validates_import')
 # Unrelated history must be parsed/validated without retaining every decoded object.
 api.events[:0]=[{'context_id':'older-context','_allocation_probe':True,'payload':{'row':i}} for i in range(200)]
 live=[0,0];ordinary_loads=json.loads
 class Event(dict):
  def __init__(self,value):
   super().__init__(value);live[0]+=1;live[1]=max(live)
  def __del__(self):live[0]-=1
 def tracked_loads(raw,*args,**kwargs):
  value=ordinary_loads(raw,*args,**kwargs)
  return Event(value) if isinstance(value,dict) and value.get('_allocation_probe') else value
 with patch.object(host.json,'loads',side_effect=tracked_loads),patch.object(host.docker,'run_cli',side_effect=native):bounded=host.collect(root,Path(folder)/'bounded-history',api)
 assert bounded['status']=='COLLECTED' and bounded['old_evidence_prefix_preserved']
 assert live[0]==0 and live[1]<=2, 'unrelated event objects retained: '+str(live)
 ordinary_archive=api.archive
 def malformed_archive(cid,path):
  raw=ordinary_archive(cid,path)
  return b'not-json\n'+raw if path.endswith('/events.jsonl') else raw
 with patch.object(api,'archive',side_effect=malformed_archive),patch.object(host.docker,'run_cli',side_effect=native):
  try:host.collect(root,Path(folder)/'malformed-old-history',api)
  except json.JSONDecodeError:pass
  else:raise AssertionError('unrelated malformed history skipped')
 assert json.loads((Path(folder)/'malformed-old-history/collection-manifest.json').read_text())['status']=='FAILED'
 assert not (Path(folder)/'malformed-old-history/private/mcp-metadata.json').exists()
 event_reads=[0]
 def truncated_archive(cid,path):
  raw=ordinary_archive(cid,path)
  if path.endswith('/events.jsonl'):
   event_reads[0]+=1
   if event_reads[0]>1:return b''
  return raw
 with patch.object(api,'archive',side_effect=truncated_archive),patch.object(host.docker,'run_cli',side_effect=native):
  try:host.collect(root,Path(folder)/'truncated-old-history',api)
  except ValueError as e:assert 'OLD_EVIDENCE_PREFIX_CHANGED' in str(e)
  else:raise AssertionError('old history truncation accepted')
 assert not (Path(folder)/'truncated-old-history/private/mcp-metadata.json').exists()
 passed('bounded_decoded_history_and_unrelated_malformed_or_truncated_prefix_fail_closed')
 mode['old_run']=True
 with patch.object(host.docker,'run_cli',side_effect=native):
  try:host.collect(root,Path(folder)/'old-run',api)
  except ValueError as e:assert 'EVENT_IDENTITY' in str(e)
  else:raise AssertionError('cross-run announcement accepted')
 assert json.loads((Path(folder)/'old-run/collection-manifest.json').read_text())['status']=='FAILED' and not (Path(folder)/'old-run/private/mcp-metadata.json').exists()
 mode['old_run']=False;mode['fail']=True;count=len(requests)
 with patch.object(host.docker,'run_cli',side_effect=native):
  try:host.collect(root,Path(folder)/'transport-failure',api)
  except ValueError as e:assert 'TRANSPORT_FAILED' in str(e)
  else:raise AssertionError('transport failure accepted')
 assert len(requests)==count+1 and json.loads((Path(folder)/'transport-failure/private/http-observations.json').read_text())['status']=='TRANSPORT_FAILED'
 passed('cross_run_failure_retained_and_transport_failure_has_no_retry_or_complete_metadata')
 # A caller-selected metadata binding must also agree with the currently loaded Collector route.
 official=Path(folder)/'official';(official/'mcp').mkdir(parents=True);(official/'skills').mkdir();(official/'opspilot-app/api').mkdir(parents=True);(official/'opspilot-app/api/app.py').write_text('DEFAULT_MODEL="ordinary-model"')
 capture=Path(folder)/'capture';binding=json.loads((capture/'mcp-binding.json').read_text());meta=json.loads((capture/'private/mcp-metadata.json').read_text());binding['services'][0]['route']='/forged-route';meta['sessions'][0]['route']='/forged-route'
 binding_path=Path(folder)/'changed-binding.json';binding_path.write_text(json.dumps(binding));meta['binding_sha256']=hashlib.sha256(binding_path.read_bytes()).hexdigest();metadata_path=Path(folder)/'changed-metadata.json';metadata_path.write_text(json.dumps(meta))
 args=['--view','effective','--source-root',str(official),'--compose-json',str(root/'.local/compose.json'),'--mcp-binding',str(binding_path),'--mcp-metadata',str(metadata_path),'--instance-product',str(root),'--output',str(Path(folder)/'forged-route-output')]
 with patch.object(cli,'effective_configuration',return_value=(api.spec,{})),patch.object(cli.native_docker,'Engine',return_value=api),patch.object(cli.subprocess,'run',return_value=type('Done',(),{'stdout':api.engine})()),contextlib.redirect_stderr(io.StringIO()),contextlib.redirect_stdout(io.StringIO()):assert cli.main(args)==2, 'binding route conflicts with loaded Collector but was accepted'
 assert not (Path(folder)/'forged-route-output').exists()
 validargs=args[:];validargs[validargs.index('--mcp-binding')+1]=str(capture/'mcp-binding.json');validargs[validargs.index('--mcp-metadata')+1]=str(capture/'private/mcp-metadata.json');validargs[-1]=str(Path(folder)/'valid-current-output')
 with patch.object(cli,'effective_configuration',return_value=(api.spec,{})),patch.object(cli.native_docker,'Engine',return_value=api),patch.object(cli.subprocess,'run',return_value=type('Done',(),{'stdout':api.engine})()),contextlib.redirect_stdout(io.StringIO()):assert cli.main(validargs)==0
 binding=json.loads((capture/'mcp-binding.json').read_text());meta=json.loads((capture/'private/mcp-metadata.json').read_text());binding['collector_config_sha256']='0'*64;binding_path.write_text(json.dumps(binding));meta['binding_sha256']=hashlib.sha256(binding_path.read_bytes()).hexdigest();metadata_path.write_text(json.dumps(meta))
 with patch.object(cli,'effective_configuration',return_value=(api.spec,{})),patch.object(cli.native_docker,'Engine',return_value=api),patch.object(cli.subprocess,'run',return_value=type('Done',(),{'stdout':api.engine})()),contextlib.redirect_stderr(io.StringIO()),contextlib.redirect_stdout(io.StringIO()):assert cli.main(args)==2

 # A matching metadata image/route is insufficient when Compose belongs to another selected instance.
 foreign=copy.deepcopy(api.spec);foreign['name']='historical-other-instance'
 foreign_path=Path(folder)/'foreign-compose.json';foreign_path.write_text(json.dumps(foreign))
 mixed=validargs[:];mixed[mixed.index('--compose-json')+1]=str(foreign_path);mixed[-1]=str(Path(folder)/'mixed-compose-output')
 err=io.StringIO()
 with patch.object(cli,'effective_configuration',return_value=(foreign,{})),patch.object(cli.native_docker,'Engine',return_value=api),contextlib.redirect_stderr(err),contextlib.redirect_stdout(io.StringIO()):assert cli.main(mixed)==2, 'old Compose accepted with current instance and announcements'
 assert 'COMPOSE_SELECTION_CONFLICT' in err.getvalue() and not Path(mixed[-1]).exists()
 bare=mixed[:]
 for option in ['--mcp-binding','--mcp-metadata']:
  i=bare.index(option);del bare[i:i+2]
 bare[-1]=str(Path(folder)/'mixed-compose-no-metadata-output')
 with patch.object(cli,'effective_configuration',return_value=(foreign,{})),patch.object(cli.native_docker,'Engine',return_value=api),contextlib.redirect_stderr(io.StringIO()),contextlib.redirect_stdout(io.StringIO()):assert cli.main(bare)==2
 assert not Path(bare[-1]).exists()
 passed('effective_compose_must_match_selected_instance_with_or_without_announcements')
 # Real CLI main path, with only Docker transport substituted. Source never absorbs managed access instances.
 err=io.StringIO()
 with contextlib.redirect_stderr(err):code=cli.main(['--view','source','--source-root',str(root),'--compose-json',str(root/'unused'),'--instance-product',str(root),'--output',str(Path(folder)/'bad-source')])
 assert code==2 and 'EFFECTIVE_VIEW_REQUIRED' in err.getvalue() and not (Path(folder)/'bad-source').exists()
 passed('source_scope_isolation_and_effective_binding_must_match_loaded_collector_route')
receipt={'status':'PASS','groups':checks,'docker_connections':0,'tool_handlers_executed':0}
if '--no-write' not in sys.argv:(R/'.maintenance/work/validation/host-instance-checks.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'status':'PASS','groups':len(checks),'docker_connections':0},ensure_ascii=False))
