"""四个最终代码身份历史窗：原5217前缀、原1032请求合同；不恢复淘汰实现。"""
import hashlib,importlib.util,json,os,pathlib,subprocess,sys,time,traceback
R=pathlib.Path(__file__).resolve().parents[2]
import argparse,tarfile,types
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--state',type=pathlib.Path,required=True);p.add_argument('--history-prefix',type=pathlib.Path,required=True);p.add_argument('--history-metadata',type=pathlib.Path,required=True);p.add_argument('--source-root',type=pathlib.Path,required=True);args=p.parse_args();os.environ['TRACEGUARD_EXPERIMENT_SOURCE_ROOT']=str(args.source_root.resolve())
W=args.output.resolve();W.mkdir(parents=True,exist_ok=True);OUT=W/'history';OUT.mkdir(exist_ok=False);os.environ['TRACEGUARD_CPU_OUTPUT']=str(W);sys.path[:0]=[str(pathlib.Path(__file__).resolve().parent),str(R/'scripts')]
import measurement as m
from native_docker import Engine,run_cli
from urllib.request import Request
d=types.SimpleNamespace(preserve=m.preserve)
state=args.state.resolve();m.old.tg.LOCAL=state;m.old.tg.STATE=state/'instance.json';os.environ['TRACEGUARD_STATE_DIR']=str(state);meta=m.old.tg.load(args.history_metadata);api=Engine()
prefix=args.history_prefix.resolve()
if prefix.is_file():
 target=W/'history-prefix';target.mkdir(exist_ok=False)
 with tarfile.open(prefix) as archive:archive.extractall(target,filter='data')
 prefix=target
verifier="""import hashlib,json,pathlib
root=pathlib.Path('/experiment-artifacts');expected=EXPECTED;out={}
for name,value in expected.items():
 p=root/name
 with p.open('rb') as f:raw=f.read(value['bytes'])
 assert len(raw)==value['bytes'] and hashlib.sha256(raw).hexdigest()==value['sha256'],name
 out[name]={'prefix_bytes':len(raw),'prefix_sha256':hashlib.sha256(raw).hexdigest(),'total_bytes':p.stat().st_size}
print(json.dumps(out))
""".replace('EXPECTED',repr(meta['files']))
try:
 assert not api.get('/containers/json')
 m.old.tg.up();m.old.tg.stop();assert m.old.tg.state()['status']=='STOPPED';project=m.old.tg.state()['project'];spec=m.old.tg.load(state/'compose.json')
 prior='interrupted-history-prepare';summaries=[]
 for i in range(1,5):
  label='history-'+str(i);folder=OUT/label;folder.mkdir();live=None
  try:
   saved=d.preserve(project,prior,True);m.old.dump(folder/'previous-domain-preserved.json',saved)
   local_live=state/'live'
   if local_live.exists():
    target=state/'preserved-live'/(prior+'-attempt-'+str(time.time_ns()));target.parent.mkdir(exist_ok=True);local_live.rename(target)
   run_cli('start',project+'-probe',project+'-client');run_cli('cp',str(prefix)+'/.',project+'-probe:/experiment-artifacts',timeout=120)
   before=json.loads(run_cli('exec',project+'-probe','python','-c',verifier,timeout=60));assert all(v['prefix_bytes']==v['total_bytes'] for v in before.values());m.old.dump(folder/'restored-prefix.json',before)
   run_cli('stop','--time','3',project+'-probe',project+'-client',timeout=30);m.old.tg.up();run_cli('cp',str(m.old.W),project+'-client:/tmp/bench',timeout=90)
   m.old.dump(folder/'identity.json',{'project':project,'mode':'protected','final_tree':json.loads((R/'provenance/runtime-lock.json').read_text())['version'],'initial_history_contexts':5217,'old_run_ids_preserved':True,'retired_INNOV05_arm':'not restored; four final-identity history contract regressions'})
   live=subprocess.Popen(['taskset','-c','6,7',sys.executable,'-B',str(R/'scripts/traceguard.py'),'live'],stdout=(folder/'live.stdout').open('wb'),stderr=(folder/'live.stderr').open('wb'),env=os.environ.copy())
   deadline=time.monotonic()+45
   while True:
    try:
     assert live.poll() is None
     request=Request('http://127.0.0.1:15421/api/live/session',data=json.dumps({'run_id':project}).encode(),headers={'Content-Type':'application/json'})
     with m.old.OP.open(request,timeout=2) as response:json.load(response)
     break
    except OSError:
     if time.monotonic()>deadline:raise
     time.sleep(.2)
   mirror=state/'live/artifacts/runtime'/project/'trusted-runtime'
   expected={name.removeprefix('trusted-runtime/'):value for name,value in meta['files'].items() if name.startswith('trusted-runtime/')}
   deadline=time.monotonic()+120
   while not all((mirror/name).exists() and (mirror/name).stat().st_size>=v['bytes'] for name,v in expected.items()):
    assert live.poll() is None
    if time.monotonic()>deadline:raise TimeoutError('initial complete LIVE mirror')
    time.sleep(.2)
   for name,value in expected.items():
    with (mirror/name).open('rb') as f:assert hashlib.sha256(f.read(value['bytes'])).hexdigest()==value['sha256']
   m.old.dump(folder/'initial-mirror.json',{'complete_before_pilot':True,'files':expected,'ready_monotonic_ns':time.monotonic_ns()})
   m.window(project,'protected',label+'-pilot',folder/'pilot',32,spec,live)
   m.window(project,'protected',label+'-warmup',folder/'warmup',64,spec,live);time.sleep(5)
   summary=m.window(project,'protected',label+'-measured',folder/'measured',1024,spec,live,actions=True)
   after=json.loads(run_cli('exec',project+'-probe','python','-c',verifier,timeout=90));m.old.dump(folder/'preserved-prefix.json',after);assert all(v['total_bytes']>=v['prefix_bytes'] for v in after.values())
   summaries.append({'window':label,'status':'PASS','requests':summary['workload']['requests'],'http_failures':summary['workload']['http_failures'],'components_pp':summary['cpu_percent_components'],'wall_seconds':summary['wall_seconds'],'prefix_files_verified':len(after),'original_contexts':5217});m.old.dump(folder/'receipt.json',summaries[-1]);prior=label;print(label,'PASS',flush=True)
  finally:
   if live:live.terminate();live.wait(timeout=20)
   m.old.tg.stop()
   if m.meter:m.meter.close();m.meter=None
 pairs=[]
 for a,b in [(1,2),(4,3)]:
  def objects(n):return {x['instance_id']:(x['completed'],x['category'],x.get('actual_calls'),x.get('actual_results')) for x in m.old.rows((OUT/('history-'+str(n))/'measured/business-results.jsonl').read_bytes())}
  assert objects(a)==objects(b) and len(objects(a))==1032;pairs.append({'windows':[a,b],'matched_objects':1032})
 m.old.dump(OUT/'summary.json',{'status':'PASS','windows':summaries,'business_pairs':pairs,'scope':'Four current-final-code history regressions of original 5217-prefix/1032-request/LIVE contract; retired comparator not recreated; absolute CPU retained, no new historical B0 increment claimed'})
except BaseException as error:m.old.dump(OUT/'failure.json',{'error':repr(error),'traceback':traceback.format_exc()});raise
finally:api.close()
