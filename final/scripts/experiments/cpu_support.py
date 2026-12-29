"""预登记的一对短窗与四对正式全周期窗。只管理本轮唯一项目对象。"""
import calendar,copy,hashlib,json,os,resource,secrets,shutil,subprocess,sys,threading,time,traceback,uuid
from pathlib import Path
from urllib.parse import quote,urlencode
from urllib.request import build_opener,ProxyHandler,Request
R=Path(__file__).resolve().parents[2];W=Path(os.environ.get('TRACEGUARD_BENCH_INPUTS',str(Path(__file__).resolve().parent/'inputs')));OUT=Path(os.environ['TRACEGUARD_CPU_OUTPUT'])/'formal';OUT.mkdir(parents=True,exist_ok=True);sys.path[:0]=[str(R/'scripts'),str(W)];import runtime as tg
from native_docker import Engine,run_cli,cli_argv
from control_channel import MarkerChannel
import workload_contract
OP=build_opener(ProxyHandler({}));api=None

def dump(p,x):tg.dump(p,x)
def rows(raw):return [json.loads(x) for x in (raw or b'').splitlines() if x]
def stamp(s):
 text=s.rstrip('Z');base,frac=text.split('.') if '.' in text else (text,'0');return calendar.timegm(time.strptime(base,'%Y-%m-%dT%H:%M:%S'))*10**9+int((frac+'0'*9)[:9])
def matched_baseline(original, protected):
 spec=copy.deepcopy(original)
 app=spec['services']['opspilot-app'];other=protected['services']['opspilot-app']
 assert app['image']==other['image'],'business source image differs'
 app['command']=['python','-m','traceguard.app_frames','--business-only']
 for key in ['PYTHONPATH','TRACEGUARD_SKILL_METADATA_REUSE','TRACEGUARD_REDACT_LEXICAL_JSON','TRACEGUARD_APPLICATION_FRAMES']:
  app['environment'][key]=other['environment'][key]
 app['volumes']=[{'type':'volume','source':'closure-local','target':'/traceguard-src','read_only':True,'volume':{'subpath':'business/opspilot/src'}},
                 {'type':'volume','source':'closure-local','target':'/traceguard-frames','volume':{'subpath':'cpu-business'}}]
 return spec

def business_conditions(spec):
 secrets={'JWT_SECRET','OPSPILOT_SERVICE_TOKEN','POSTGRES_PASSWORD','POSTGRES_USER','LANGFLOW_SUPERUSER','LANGFLOW_SUPERUSER_PASSWORD','OPENAI_API_KEY'}
 security={'TRACEGUARD_APPLICATION_FRAMES','TRACEGUARD_MEASUREMENTS','TRACEGUARD_MEASUREMENT_FLAG','TRACEGUARD_RUN_ID','TRACEGUARD_SUPPLY_CHAIN_DIR','TRACEGUARD_STARTUP_EGRESS_MODE','TRACEGUARD_STARTUP_REQUEST_GUARD','TRACEGUARD_SERVICE','TRACEGUARD_STARTUP_EGRESS_ALLOWED_TARGETS','TRACEGUARD_COPY_ROOT'}
 conditions={}
 for name,service in spec['services'].items():
  if name=='c2-sink' or name.startswith('traceguard-') or name=='mcp-filesystem':continue
  env={k:('<deployment-credential>' if k in secrets else v) for k,v in service.get('environment',{}).items() if k not in security and not k.startswith('MCP_') and (k!='PYTHONPATH' or name=='opspilot-app')}
  conditions[name]={'image':service['image'],'environment':env,'cpuset':service.get('cpuset')}
 return conditions

def validate_business_pair(baseline,protected):
 a,b=business_conditions(baseline),business_conditions(protected)
 assert a==b, 'non-security business configuration differs: '+str([k for k in set(a)|set(b) if a.get(k)!=b.get(k)])
 for name,service in baseline['services'].items():
  if name.startswith('mcp-'):
   assert service.get('command') is None and protected['services'][name].get('command')==['python','-m','traceguard.mcp_observer'],'unexpected business entrypoint'
  elif name not in ('opspilot-app','c2-sink'):
   assert service.get('command')==protected['services'][name].get('command'),'unexpected business entrypoint'
 app=baseline['services']['opspilot-app'];other=protected['services']['opspilot-app']
 assert app['command']==other['command']+['--business-only']
 assert any(m.get('volume',{}).get('subpath')=='business/opspilot/src' for m in app['volumes'])
 return dict(business=a,source='same pinned api.app image and same assembled Skill metadata code',
  metadata_invalidation='current parser input bytes, 32 entries; no path/stat/body cache on either side',
  safety_difference=['gateway/collector/observers/worker/Filesystem','direct MCP routes versus mediated routes','application provenance hooks'],
  input='same normal-input.jsonl and workload.py',initial_data='same pinned PostgreSQL fixture image',rate_rps=30,service_affinity='0-3',client_affinity='4-5',lifecycle='pilot/warmup/measured/preserve per arm')

def baseline(folder,protected=None,comparison="matched"):
 spec=json.loads((W/'baseline-original.json').read_text());old=spec['name'];project='traceguard-cpu-b-'+uuid.uuid4().hex[:10];spec=json.loads(json.dumps(spec).replace(old,project))
 if comparison=='matched':spec=matched_baseline(spec,protected)
 spec['name']=project
 for n,v in spec['networks'].items():
  v['name']=project+'_'+n
  # Original two-network isolation, now allocated outside every existing subnet.
 used=[__import__('ipaddress').ip_network(c['Subnet']) for n in api.get('/networks') for c in (n.get('IPAM',{}).get('Config') or []) if c.get('Subnet') and ':' not in c['Subnet']];free=[]
 for k in range(256):
  candidate=__import__('ipaddress').ip_network(f'10.241.{k}.0/24')
  if not any(candidate.overlaps(n) for n in used):free.append(str(candidate))
  if len(free)==2:break
 assert len(free)==2
 for v,subnet in zip(spec['networks'].values(),free):v['ipam']['config'][0]['subnet']=subnet
 for name,s in spec['services'].items():
  s['container_name']=project+'-'+name;s['labels']={'traceguard.instance':project};s['cpuset']='4-5' if name in ['probe','client'] else '0-3'
 dump(folder/'compose.json',spec);(folder/'compose.json').chmod(0o600)
 def compose(*args):return run_cli('compose','-p',project,'-f',str(folder/'compose.json'),*args,timeout=150)
 volume=project+'_closure-local';run_cli('volume','create',volume)
 seed=run_cli('create','--pull','never','--name',project+'-seeder','--network','none','--label','traceguard.instance='+project,'--mount','type=volume,source='+volume+',target=/closure','--entrypoint','python',spec['services']['client']['image'],'-c','pass').strip()
 bench=folder/'assembly/bench';bench.mkdir(parents=True);shutil.copy2(R/'overlays/bench/stub_capture.py',bench/'stub_capture.py')
 if comparison=='matched':
  tg.assemble_sources(bench.parent/'business');(bench.parent/'cpu-business').mkdir()
  dump(folder/'business-conditions.json',validate_business_pair(spec,protected))
 run_cli('cp',str(bench.parent)+'/.',seed+':/closure')
 compose('create','--no-build','--pull','never');compose('start',*[n for n in spec['services'] if n!='mcp-notes-sync']);compose('start','mcp-notes-sync')
 ids=compose('ps','--all','--quiet').split();return project,spec,ids+[seed]
def ready(project,protected):
 code="import urllib.request;o=urllib.request.build_opener(urllib.request.ProxyHandler({}));[o.open(u,timeout=3).read() for u in "+repr(['http://'+n+':8000/health' for n in ['llm-stub','opspilot-app']]+['http://langflow:7860/api/v1/auto_login'])+']'
 end=time.monotonic()+150
 while True:
  try:run_cli('exec',project+'-probe','python','-c',code,timeout=20);return
  except RuntimeError:
   if time.monotonic()>end:raise
   time.sleep(1)
def compare(labels,name):
 B,P=[json.loads((OUT/l/'measured/summary.json').read_text()) for l in labels];assert B['mode']=='baseline' and P['mode']=='protected'
 b,p=[{x['instance_id']:x for x in rows((OUT/l/'measured/business-results.jsonl').read_bytes())} for l in labels]
 assert set(b)==set(p)
 added=[]
 for key in b:
  a,c=b[key],p[key]
  if (a['completed'],a['category'],a.get('actual_calls'),a.get('actual_results'))!=(c['completed'],c['category'],c.get('actual_calls'),c.get('actual_results')):added.append(key)
 assert not added,added
 assert abs(P['workload']['wall_seconds']/B['workload']['wall_seconds']-1)<=.02
 return {'pair':name,'baseline':labels[0],'protected':labels[1],'delta_components_pp':P['cpu_percent_components']-B['cpu_percent_components'],'delta_global_pp':P['global_single_core_percent']-B['global_single_core_percent'],'paired_business_objects':len(b),'added_business_changes':added}
