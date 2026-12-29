"""Measurement-only endpoints: global cgroup lifetimes and PID/starttime-bound CPU.
No Docker stats polling, host writes, network access or elevated helper caps.
"""
import json,os,subprocess,sys,time,uuid
from pathlib import Path
R=Path(__file__).resolve().parents[2];sys.path.insert(0,str(R/'scripts'))
from native_docker import run_cli,cli_argv
HELPER_CODE=r'''
import json,os,pathlib,time
P=pathlib.Path
for line in __import__('sys').stdin:
 q=json.loads(line);start=time.monotonic_ns();procs=[]
 for d in P('/proc').iterdir():
  if not d.name.isdigit():continue
  try:
   raw=(d/'stat').read_text();f=raw.rsplit(')',1)[1].split();cg=(d/'cgroup').read_text().strip().split('::',1)[1]
   # Own-process times only: do not double-count reaped container CPU in shims.
   procs.append({'pid':int(d.name),'ppid':int(f[1]),'comm':raw.split('(',1)[1].rsplit(')',1)[0],'start_ticks':int(f[19]),'cpu_ticks':int(f[11])+int(f[12]),'cgroup':cg})
  except (OSError,ValueError,IndexError):pass
 print(json.dumps({'start_ns':start,'end_ns':time.monotonic_ns(),'boot_id':P('/proc/sys/kernel/random/boot_id').read_text().strip(),'hz':os.sysconf('SC_CLK_TCK'),'processes':procs,'sequence':q['sequence']}),flush=True)
'''
def tree(pid):
 pending=[pid];seen=set();out=[];hz=os.sysconf('SC_CLK_TCK')
 while pending:
  n=pending.pop()
  if n in seen:raise RuntimeError('process ancestry cycle')
  seen.add(n)
  try:
   raw=Path('/proc',str(n),'stat').read_text();f=raw.rsplit(')',1)[1].split();out.append({'pid':n,'start_ticks':int(f[19]),'self_ticks':int(f[11])+int(f[12]),'waited_ticks':int(f[13])+int(f[14])});pending+=list(map(int,Path('/proc',str(n),'task',str(n),'children').read_text().split()))
  except FileNotFoundError:pass
 return {'cpu_seconds':sum(x['self_ticks']+x['waited_ticks'] for x in out)/hz,'pids':out,'hz':hz}
def ancestors(pid):
 rows=[];seen=set()
 while pid>1 and pid not in seen:
  seen.add(pid)
  try:
   raw=Path('/proc',str(pid),'stat').read_text();f=raw.rsplit(')',1)[1].split()
   rows.append({'pid':pid,'comm':raw.split('(',1)[1].rsplit(')',1)[0],'start_ticks':int(f[19]),'cpu_ticks':int(f[11])+int(f[12])});pid=int(f[1])
  except (FileNotFoundError,ProcessLookupError):break
 return {'hz':os.sysconf('SC_CLK_TCK'),'processes':rows,'scope':'caller ancestors own CPU only; observation, never subtracted from the main metric'}
class Meter:
 def __init__(self,folder):
  self.folder=folder;self.seq=0;s=json.loads((R/'deployment/compose.template.json').read_text());image=s['services']['client']['image'];name='traceguard-cpu-meter-'+uuid.uuid4().hex[:10]
  self.cid=run_cli('create','--pull','never','-i','--name',name,'--label','traceguard.measurement=cpu-attribution','--network','none','--pid','host','--cgroupns','host','--read-only','--user','1000:1000','--cap-drop','ALL','--security-opt','no-new-privileges','--entrypoint','python',image,'-u','-c',HELPER_CODE).strip();run_cli('start',self.cid)
  self.proc=subprocess.Popen(cli_argv(['attach','--sig-proxy=false',self.cid]),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=(folder/'meter.stderr').open('wb'),text=True,bufsize=1)
  (folder/'meter-identity.json').write_text(json.dumps({'id':self.cid,'image':image,'security':{'network':'none','pid':'host','cgroupns':'host','read_only':True,'uid':1000,'cap_drop':['ALL'],'no_new_privileges':True,'host_mounts':[]}},indent=2))
 def snapshot(self,containers,live=None):
  self.seq+=1;start=time.monotonic_ns();self.proc.stdin.write(json.dumps({'sequence':self.seq})+'\n');self.proc.stdin.flush();helper=json.loads(self.proc.stdout.readline());assert helper['sequence']==self.seq
  stat=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:]));global_ns=time.monotonic_ns();groups={}
  paths=['/']+['/'+p.name for p in Path('/sys/fs/cgroup').iterdir() if p.is_dir()]+['/docker/'+cid for cid in containers.values()]+['/docker/'+self.cid]
  for path in sorted(set(paths)):
   began=time.monotonic_ns();base=Path('/sys/fs/cgroup')/path.lstrip('/');v={k:int(n) for k,n in (l.split() for l in (base/'cpu.stat').read_text().splitlines())};groups[path]={'cpu':v,'start_ns':began,'end_ns':time.monotonic_ns(),'inode':base.stat().st_ino}
  host_tree=tree(os.getpid());live_tree=tree(live.pid) if live else {'cpu_seconds':0,'pids':[]};attach=tree(self.proc.pid);end=time.monotonic_ns()
  return {'start_ns':start,'end_ns':end,'global':{'columns':dict(zip(['user','nice','system','idle','iowait','irq','softirq','steal','guest','guest_nice'],stat)),'monotonic_ns':global_ns,'hz':os.sysconf('SC_CLK_TCK'),'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip()},'cgroups':groups,'engine_host':helper,'host_tree':host_tree,'live_tree':live_tree,'meter_attach_tree':attach,'host_observer_ancestry':ancestors(os.getppid())}
 def close(self):
  self.proc.stdin.close();self.proc.wait(timeout=15);run_cli('stop','--time','3',self.cid)
def calculate(a,b,containers,host_actions):
 wall=((b['start_ns']+b['end_ns'])-(a['start_ns']+a['end_ns']))/2e9
 assert wall>0 and a['global']['boot_id']==b['global']['boot_id']==a['engine_host']['boot_id']==b['engine_host']['boot_id']
 for field in ['host_tree','live_tree','meter_attach_tree']:
  before=a[field]['pids'];after=b[field]['pids']
  assert not before or after and (before[0]['pid'],before[0]['start_ticks'])==(after[0]['pid'],after[0]['start_ticks']), 'root PID lifetime changed'
 restricted_ids=lambda row:{(p['pid'],p['start_ticks']) for p in row['engine_host']['processes'] if p['cgroup']=='/restricted'}
 assert restricted_ids(a)==restricted_ids(b), 'Engine process identity changed'
 def delta(path):
  v,u=a['cgroups'][path],b['cgroups'][path];assert v['inode']==u['inode'];d=(u['cpu']['usage_usec']-v['cpu']['usage_usec'])/1e6;assert d>=0;return d
 cg={path:delta(path) for path in a['cgroups']};parts={n:cg['/docker/'+cid] for n,cid in containers.items()};client=parts.pop('client');live=b['live_tree']['cpu_seconds']-a['live_tree']['cpu_seconds'];host=sum(x['cpu_seconds'] for x in host_actions)
 measurement_host=b['host_tree']['cpu_seconds']-a['host_tree']['cpu_seconds']-live-host
 # Measurement helper is not part of any product service cgroup.
 meter_id=next(p for p in cg if p.startswith('/docker/') and p not in ['/docker/'+c for c in containers.values()]);measurement_helper=cg[meter_id]
 top=[p for p in cg if p!='/' and p.count('/')==1];root_local=cg['/']-sum(cg[p] for p in top)
 # restricted cgroup membership is checked at both endpoints, including the process start identity.
 restricted=[p for row in [a,b] for p in row['engine_host']['processes'] if p['cgroup']=='/restricted'];restricted_comms=sorted(set(p['comm'] for p in restricted))
 def proc_delta(predicate):
  before={(p['pid'],p['start_ticks']):p for p in a['engine_host']['processes'] if predicate(p)};after={(p['pid'],p['start_ticks']):p for p in b['engine_host']['processes'] if predicate(p)};survive=before.keys()&after.keys();return {'cpu_seconds':sum(after[k]['cpu_ticks']-before[k]['cpu_ticks'] for k in survive)/a['engine_host']['hz'],'before_only':len(before.keys()-after.keys()),'after_only':len(after.keys()-before.keys()),'surviving':len(survive)}
 support=proc_delta(lambda p:p['cgroup']=='/' and (p['comm'].startswith('containerd') or p['comm'].startswith('runc')))
 cols={k:(b['global']['columns'][k]-a['global']['columns'][k])/a['global']['hz'] for k in a['global']['columns']};assert all(x>=0 for x in cols.values());vm=sum(cols[k] for k in ['user','nice','system','irq','softirq','steal']);vmwall=(b['global']['monotonic_ns']-a['global']['monotonic_ns'])/1e9
 product=sum(parts.values())+live+host;engine=cg.get('/restricted',0)
 values={'product_components':product,'client':client,'host_product_live':live,'host_product_commands':host,'measurement_host':measurement_host,'measurement_helper':measurement_helper,'engine_restricted':engine,'root_local_all':root_local,'containerd_shim_survivors_in_root':support['cpu_seconds'],'cgroup_global':cg['/'],'vm_busy_including_steal':vm,'vm_busy_excluding_steal':vm-cols['steal']}
 # Never count root-local support separately in totals if root-local itself is used.
 own_pp=sum(100*parts[n]/(((b['cgroups']['/docker/'+containers[n]]['start_ns']+b['cgroups']['/docker/'+containers[n]]['end_ns'])-(a['cgroups']['/docker/'+containers[n]]['start_ns']+a['cgroups']['/docker/'+containers[n]]['end_ns']))/2e9) for n in parts)+100*(live+host)/wall
 values['observed_components_plus_engine_support']=product+engine+support['cpu_seconds'];values['vm_less_known_client_and_measurement']=vm-client-measurement_host-measurement_helper;values['unassigned_after_components_engine_support_client_measurement']=vm-product-engine-support['cpu_seconds']-client-measurement_host-measurement_helper
 return {'wall_seconds':wall,'vm_wall_seconds':vmwall,'cpu_seconds':values,'single_core_pp':{k:100*v/wall for k,v in values.items()},'services_cpu_seconds':parts,'cgroup_deltas_seconds':cg,'proc_stat_seconds':cols,'restricted_member_comms':restricted_comms,'support_process_coverage':support,'endpoint_spans_seconds':[(a['end_ns']-a['start_ns'])/1e9,(b['end_ns']-b['start_ns'])/1e9],'comparable_per_component_algorithm_pp':own_pp,'denominator':'all listed category CPU seconds / common endpoint midpoint wall; VM own-clock also retained','unresolved':['Engine API measurement share versus product calls not independently partitioned','root-local short-lived support versus background not isolated','asynchronous kernel work causal owner','endpoint CPU bursts within read spans'],'status':'INCOMPLETE_ATTRIBUTION'}
