"""正常在线 A/B：复用现有实例、负载和计量器；Host盘点只在准备阶段。"""
import hashlib,importlib.util,json,os,pathlib,shutil,subprocess,sys,time,traceback
R=pathlib.Path(__file__).resolve().parents[2]
import argparse
p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=['short','formal']);p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--protected-state',type=pathlib.Path,required=True);p.add_argument('--baseline-state',type=pathlib.Path);p.add_argument('--source-root',type=pathlib.Path);p.add_argument('--comparison',choices=['matched','original'],default='matched',help='matched keeps business code/cache identical; original retains the historical complete-deployment contrast');p.add_argument('--resume-from',type=int,default=1);args=p.parse_args()
if args.mode=='formal' and args.source_root is None:p.error('formal requires explicit --source-root for preparation scans')
W=args.output.resolve();W.mkdir(parents=True,exist_ok=True);os.environ['TRACEGUARD_CPU_OUTPUT']=str(W);sys.path[:0]=[str(pathlib.Path(__file__).resolve().parent),str(R/'scripts')]
import measurement as m
from native_docker import Engine,run_cli,cli_argv
from urllib.request import Request
import meter as meter_module
class ReusedMeter(meter_module.Meter):
 def __init__(self,folder):
  record=W/'meter-reuse.json'
  if not record.exists():
   super().__init__(folder);m.old.dump(record,{'id':self.cid});return
  self.folder=folder;self.seq=0;self.cid=json.loads(record.read_text())['id'];api=Engine()
  try:
   actual=api.get('/containers/'+self.cid+'/json');assert not actual['State']['Running'];assert actual['Config']['Cmd'][-1]==meter_module.HELPER_CODE
   h=actual['HostConfig'];assert h['ReadonlyRootfs'] and h['NetworkMode']=='none' and h['PidMode']=='host' and h['CgroupnsMode']=='host' and h['CapDrop']==['ALL'] and not actual['Mounts'] and actual['Config']['User']=='1000:1000'
  finally:api.close()
  run_cli('start',self.cid);self.proc=subprocess.Popen(cli_argv(['attach','--sig-proxy=false',self.cid]),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=(folder/'meter.stderr').open('wb'),text=True,bufsize=1);m.old.dump(folder/'meter-identity.json',{'id':self.cid,'reused':True,'security_verified':True})
m.Meter=ReusedMeter
CONFIG={'version':json.loads((R/'provenance/runtime-lock.json').read_text())['version'],'pair_count':12,'window_count':24,'order':['baseline','protected','protected','baseline']*6,'pairs':[[4*i+1,4*i+2] for i in range(6)]+[[4*i+4,4*i+3] for i in range(6)],'cpu_state':str(args.protected_state.resolve()),'host_affinity':[6,7],'service_affinity':[0,1,2,3],'client_affinity':[4,5],'comparison':args.comparison,'model_mode':'enhanced risk selection; fixed single-tenant workload expected zero eligible inference; separately measured real-provider matrix'}
m.old.dump(W/'config.json',CONFIG)
CONFIG['start_window']=args.resume_from
if args.resume_from>1:
 assert args.mode=='formal' and 1<args.resume_from<=24
 for i in range(1,args.resume_from):assert (m.old.OUT/('formal-'+str(i))/'measured/summary.json').is_file(),'cannot skip an unmeasured window'
 for i in range(args.resume_from,25):assert not (m.old.OUT/('formal-'+str(i))/'measured/summary.json').exists(),'cannot replace a completed window'
 m.old.dump(W/('resume-'+str(args.resume_from)+'.json'),dict(start_window=args.resume_from,reason='interrupted attempt preserved separately; all completed measurements retained'))
basefolder=args.baseline_state.resolve() if args.baseline_state else W/'baseline';basefolder.mkdir(exist_ok=True)
if not (basefolder/'identity.json').exists():
 m.old.api=Engine()
 try:
  assert not m.old.api.get('/containers/json');project,spec,ids=m.old.baseline(basefolder,m.old.tg.load(args.protected_state.resolve()/'compose.json'),args.comparison);m.old.dump(basefolder/'identity.json',dict(project=project,owned_ids=ids));run_cli('stop','--time','15',*ids,timeout=90)
 finally:m.old.api.close()
baseline_spec=m.old.tg.load(basefolder/'compose.json')
if args.comparison=='matched':m.old.dump(W/'business-conditions.json',m.old.validate_business_pair(baseline_spec,m.old.tg.load(args.protected_state.resolve()/'compose.json')))
baseline_identity=m.old.tg.load(basefolder/'identity.json')
api=Engine()
try:
 for cid in baseline_identity['owned_ids']:
  actual=api.get('/containers/'+cid+'/json');assert actual['Name'].startswith('/'+baseline_identity['project']+'-') and not actual['State']['Running'],'baseline ownership/state mismatch'
finally:api.close()
states=R/'.local/experiments'/W.name;previous={'baseline':'initial','protected':'initial'}
if args.resume_from>1:
 previous={k:'interrupted-before-'+str(args.resume_from) for k in previous}
 for i in range(1,args.resume_from):previous[CONFIG['order'][i-1]]='formal-'+str(i)
def preserve(project,label,protected):return m.preserve(project,label,protected)
def phase(label,mode,count=5120,state_dir=None,prepare=False):
 folder=m.old.OUT/label;folder.mkdir(exist_ok=False);live=None;m.old.tg.LOCAL=state_dir or (pathlib.Path(CONFIG['cpu_state']) if mode=='protected' else states/'baseline');m.old.tg.STATE=m.old.tg.LOCAL/'instance.json';os.environ['TRACEGUARD_STATE_DIR']=str(m.old.tg.LOCAL);api=Engine();ids=[]
 try:
  assert not api.get('/containers/json'),'other active containers'
  if mode=='baseline':
   project=baseline_identity['project'];spec=baseline_spec;ids=baseline_identity['owned_ids'];saved=preserve(project,previous[mode],False);m.old.dump(folder/'preserved-initial-state.json',saved)
   run_cli('compose','-p',project,'-f',str(basefolder/'compose.json'),'start',timeout=150)
  else:
   if m.old.tg.STATE.exists():
    project=m.old.tg.state()['project'];saved=preserve(project,previous[mode],True);m.old.dump(folder/'preserved-initial-state.json',saved)
    local_live=m.old.tg.LOCAL/'live'
    if local_live.exists():
     target=m.old.tg.LOCAL/'preserved-live'/(W.name+'-affinity-fixed')/(previous[mode]+'-attempt-'+str(time.time_ns()));target.parent.mkdir(parents=True,exist_ok=True);local_live.rename(target)
   m.old.tg.up();project=m.old.tg.state()['project'];spec=m.old.tg.load(m.old.tg.LOCAL/'compose.json');ids=m.old.tg.state()['containers']+m.old.tg.state()['owned_helpers']
  m.old.ready(project,mode=='protected');m.old.dump(folder/'runtime-identity.json',[{'Id':cid,'Config':{'Labels':api.get('/containers/'+cid+'/json')['Config']['Labels']}} for cid in ids]);run_cli('cp',str(m.old.W),project+'-client:/tmp/bench',timeout=90)
  m.old.dump(folder/'identity.json',{'project':project,'mode':mode,'owned_ids':ids})
  if mode=='protected' and prepare and not (W/'preparation/done.json').exists():
   preparation=W/'preparation';preparation.mkdir(exist_ok=True);source=args.source_root.resolve();base=[sys.executable,'-B',str(R/'scripts/traceguard.py')]
   for name,scan_args in [('source',['scan','--view','source','--source-root',str(source),'--compose-json',str(m.old.tg.LOCAL/'compose.json'),'--output',str(preparation/'source')]),('collect',['collect','--output',str(preparation/'capture')]),('source-bindings',[str(R/'scripts/experiments/source_bindings.py'),'--source-root',str(source),'--output',str(preparation/'source-bindings')]),('effective',['scan','--view','effective','--source-root',str(source),'--compose-json',str(m.old.tg.LOCAL/'compose.json'),'--instance-product',str(R),'--mcp-binding',str(preparation/'capture/mcp-binding.json'),'--mcp-metadata',str(preparation/'capture/private/mcp-metadata.json'),'--source-bindings',str(preparation/'source-bindings/bindings.json'),'--output',str(preparation/'effective')])]:
    subprocess.run(([sys.executable,'-B']+scan_args) if name=='source-bindings' else base+scan_args,check=True,stdout=(preparation/(name+'.stdout')).open('wb'),stderr=(preparation/(name+'.stderr')).open('wb'))
   m.old.dump(preparation/'done.json',dict(completed=True,scope='before timed windows'))
  if mode=='protected':
   live=subprocess.Popen(['taskset','-c','6,7',sys.executable,'-B',str(R/'scripts/traceguard.py'),'live'],stdout=(folder/'live.stdout').open('wb'),stderr=(folder/'live.stderr').open('wb'),env=os.environ.copy())
   deadline=time.monotonic()+30
   while True:
    try:
     assert live.poll() is None
     request=Request('http://127.0.0.1:15421/api/live/session',data=json.dumps({'run_id':project}).encode(),headers={'Content-Type':'application/json'})
     with m.old.OP.open(request,timeout=2) as response:json.load(response)
     break
    except OSError:
     if time.monotonic()>deadline:raise
     time.sleep(.2)
  m.window(project,mode,label+'-pilot',folder/'pilot',32,spec,live)
  m.window(project,mode,label+'-warmup',folder/'warmup',64,spec,live);time.sleep(5)
  result=m.window(project,mode,label+'-measured',folder/'measured',count,spec,live,actions=False)
  previous[mode]=label;return result
 except BaseException as error:m.old.dump(folder/'failure.json',{'error':repr(error),'traceback':traceback.format_exc()});raise
 finally:
  if live:live.terminate();live.wait(timeout=20)
  if mode=='protected' and m.old.tg.STATE.exists():
   m.old.tg.stop()
   raw=api.archive(project+'-opspilot-app','/traceguard-frames/skill-metadata-reuse.json')
   if raw is not None:(folder/'skill-metadata-reuse.json').write_bytes(raw)
   m.old.dump(folder/'semantic-qualifications.json',m.semantic_qualifications(api,project))
  raw=api.archive(project+'-client','/results/model-schema-proof.json') if ids else None
  if raw is not None:(folder/'model-schema-proof.json').write_bytes(raw)
  if mode=='baseline' and ids:run_cli('stop','--time','15',*ids,timeout=90)
  if m.meter:m.meter.close();m.meter=None
  api.close()
def main_percent(folder):
 account=json.loads((folder/'measured/accounting.json').read_text());ends=json.loads((folder/'measured/endpoints.json').read_text());values=account['cpu_seconds'];attach=ends['last']['meter_attach_tree']['cpu_seconds']-ends['first']['meter_attach_tree']['cpu_seconds']
 return 100*(values['vm_busy_excluding_steal']-values['client']-values['measurement_helper']-attach)/account['wall_seconds']
if __name__=='__main__':
 try:
  if args.mode=='short':
   phase('short-baseline','baseline',1024)
   phase('short-protected','protected',1024)
   a,b=[main_percent(m.old.OUT/name) for name in ['short-baseline','short-protected']]
   def objects(name):
    return {r['instance_id']:(r['completed'],r['category'],r.get('actual_calls'),r.get('actual_results')) for r in map(json.loads,(m.old.OUT/name/'measured/business-results.jsonl').read_text().splitlines())}
   assert objects('short-baseline')==objects('short-protected') and len(objects('short-baseline'))==1032
   result={'scope':'fixed baseline versus repaired enhanced instance; diagnostic only','baseline_pp':a,'protected_pp':b,'delta_pp':b-a,'normal_tasks':1024,'controls':8}
   m.old.dump(W/'short-comparison.json',result);print(json.dumps(result),flush=True)
  elif args.mode=='formal':
   for i,mode in enumerate(CONFIG['order'],1):
    if i < CONFIG.get('start_window',1):continue
    print(json.dumps({'starting_window':i,'mode':mode,'total':CONFIG['window_count']}),flush=True)
    phase('formal-'+str(i),mode,prepare=True)
   pairs=[m.old.compare(['formal-'+str(a),'formal-'+str(b)],str(a)+'-'+str(b)) for a,b in CONFIG['pairs']];m.old.dump(W/'formal-pairs.json',pairs);print(json.dumps(pairs),flush=True)
  else:raise ValueError('expected short or formal')
 except BaseException as error:m.old.dump(W/('failure-'+str(time.time_ns())+'.json'),{'error':repr(error),'traceback':traceback.format_exc()});raise
