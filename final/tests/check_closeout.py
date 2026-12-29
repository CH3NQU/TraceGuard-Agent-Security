"""针对本轮真正变更的信任边界和依赖装配回归。"""
import base64,contextlib,hashlib,io,json,sys,tarfile,tempfile
from pathlib import Path
from unittest.mock import patch
R=Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'scripts'));import native_docker,image_source,runtime
class Response:
 def __init__(self,body,headers=None):self.status=200;self.headers=headers or {};self.body=json.dumps(body).encode()
 def __enter__(self):return self
 def __exit__(self,*a):pass
 def read(self):return self.body
class Opener:
 def __init__(self):self.urls=[]
 def open(self,req,timeout):
  self.urls.append(req.full_url)
  if req.full_url.endswith('/login'):return Response({'access_token':'synthetic'})
  if req.full_url.endswith('/run'):return Response({}, {'X-Trace-Id':'test-context'})
  raise AssertionError('Unexpected mutation to trajectory store')
opener=Opener();command={'op':'context','relations':[]};argv=['trusted_host.py',base64.b64encode(json.dumps(command).encode()).decode()]
with patch('urllib.request.build_opener',return_value=opener),patch.object(sys,'argv',argv),contextlib.redirect_stdout(io.StringIO()):exec(compile((R/'adapters/trusted_host.py').read_text(),'trusted-host-regression','exec'),{})
assert len(opener.urls)==2 and not any('/admin/' in u for u in opener.urls)
# PAX long path names must use the same normalized root as short entries.
with tarfile.open(R/'dependencies/toolnode-runtime.tar') as archive:
 members=archive.getmembers();assert all(m.name=='traceguard-toolnode' or m.name.startswith('traceguard-toolnode/') for m in members)
 assert any('annotation_queue_retrieve_total_archived_params.py' in m.name for m in members)
with tempfile.TemporaryDirectory() as d:
 target=Path(d)/'assembly';runtime.assemble_sources(target)
 for name,entry in json.loads((R/'provenance/source-layout.json').read_text())['files'].items():assert hashlib.sha256((target/name).read_bytes()).hexdigest()==entry['sha256']
 # Fail closed on actual endpoint UUID mismatch, no implicit rebind.
 with patch.object(native_docker.Engine,'get',return_value={'ID':'other'}):
  try:native_docker.Engine(socket_path='/unused/test.sock',expected_engine='explicit')
  except ValueError as e:assert str(e).startswith('ENGINE_ID_MISMATCH')
  else:raise AssertionError('Engine mismatch accepted')
# C2 is a real startup dependency, not a perpetual Docker exec health probe.
with tempfile.TemporaryDirectory() as d:
 local=Path(d);state=local/'instance.json'
 for mode in ['normal','enhanced']:
  state.write_text(json.dumps({'project':'offline-fixture','semantic_mode':mode}))
  events=[]
  with patch.object(runtime,'LOCAL',local),patch.object(runtime,'STATE',state),patch.object(runtime,'compose',side_effect=lambda *a:events.append(('compose',a))),patch.object(runtime,'wait_http',side_effect=lambda urls,from_service='probe':events.append(('http',urls,from_service))):
   runtime.start_services()
  assert events[0]==('compose',('start','c2-sink','probe','client'))
  assert events[1]==('http',['http://c2-sink:9100/receipts'],'probe')
  assert events[2]==('compose',('start',)) and events[3][0]=='http'
  assert len(events)==(5 if mode=='enhanced' else 4)
  if mode=='enhanced':assert events[-1]==('http',['http://traceguard-semantic-worker:8000/'],'traceguard-collector')
  for failure in ['c2','ready']+(['worker'] if mode=='enhanced' else []):
   events=[]
   def wait(urls,from_service='probe'):
    events.append(('http',urls,from_service))
    if (failure=='c2' and urls==['http://c2-sink:9100/receipts']) or (failure=='ready' and len(urls)>1) or (failure=='worker' and from_service=='traceguard-collector'):raise RuntimeError('fixture unavailable: '+failure)
   with patch.object(runtime,'LOCAL',local),patch.object(runtime,'STATE',state),patch.object(runtime,'compose',side_effect=lambda *a:events.append(('compose',a))),patch.object(runtime,'wait_http',side_effect=wait):
    try:runtime.start_services()
    except RuntimeError as e:assert str(e)=='fixture unavailable: '+failure
    else:raise AssertionError('unready dependency accepted: '+failure)
   assert events[0]==('compose',('start','c2-sink','probe','client'))
   if failure=='c2':assert len(events)==2
spec=runtime.load(R/'deployment/compose.template.json')
assert spec['services']['c2-sink']['healthcheck']=={'disable':True}
assert spec['services']['mcp-notes-sync']['depends_on']['c2-sink']['condition']=='service_started'
print(json.dumps({'status':'PASS','groups':6,'trajectory_store_mutations':0,'docker_connections':0}))
