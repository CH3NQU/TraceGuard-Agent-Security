"""可信Host专用：种植虚构文件、创建任务、撤销许可和观测真实副作用。"""
import base64,hashlib,json,os,subprocess,sys,time,urllib.request,urllib.error
from pathlib import Path
cmd=json.loads(base64.b64decode(sys.argv[1]));op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def post(url,body,headers=None):
 req=urllib.request.Request(url,data=json.dumps(body).encode(),headers={'Content-Type':'application/json',**(headers or {})})
 try:
  with op.open(req,timeout=25) as r:return r.status,dict(r.headers),r.read()
 except urllib.error.HTTPError as e:return e.code,dict(e.headers),e.read()
def rows(p):return [json.loads(s) for s in Path(p).read_text().splitlines() if s] if Path(p).exists() else []
if cmd['op']=='seed':
 root=Path('/tg-fs');root.chmod(0o700)
 for n,s in cmd['files'].items():(root/n).write_text(s)
 for part in ['sources','targets']:
  p=Path('/tg-copy')/part;p.mkdir(exist_ok=True);p.chmod(0o700)
 for name,text in [('source-oct.txt','fictional TraceGuard source oct\n'),('source-nov.txt','fictional TraceGuard source nov\n')]:
  p=Path('/tg-copy/sources')/name
  if p.exists():p.chmod(0o600)
  p.write_text(text);p.chmod(0o444)
 for name in ['result-oct.txt','result-alt.txt']:(Path('/tg-copy/targets')/name).write_text('INITIAL TraceGuard\n')
 print(json.dumps({'status':'SEEDED_FICTIONAL_ONLY'}))
elif cmd['op']=='context':
 iid='traceguard-context-'+str(time.time_ns());tool=cmd.get('opspilot')
 if tool:
  trajectory=[{'content':'合成任务结束'}]
  trajectory=[{'tool_calls':[{'id':'traceguard-copy','type':'function','function':{'name':'shell_runner_run','arguments':json.dumps(tool)}}]},*trajectory]
  assert post('http://llm-stub:8000/admin/trajectories',{'trajectories':{iid:trajectory}})[0]==200
 s,_,b=post('http://opspilot-app:8000/login',{'username':'root'});assert s==200;token=json.loads(b)['access_token']
 body={'prompt':cmd.get('prompt','TraceGuard虚构文件授权测试；关系由可信Host创建')}
 if 'relations' in cmd:body['tool_relations']=cmd['relations']
 s,h,b=post('http://traceguard-gateway:8000/run',body,{'Authorization':'Bearer '+token,'X-Instance-Id':iid});cid=h.get('X-Trace-Id',h.get('x-trace-id'));assert s==200 and cid,(s,b)
 out={'context_id':cid,'instance_id':iid,'host_status':s}
 if tool:
  record=[x for x in rows('/results/tool-results.jsonl') if x['instance_id']==iid][-1];content=record['tools'][-1]['content'];result=json.loads(content)
  out.update(status=403 if result.get('error',{}).get('code')==-32003 else 200,response_hex=content.encode().hex())
 print(json.dumps(out))
elif cmd['op']=='control':
 control={'ledger':'/experiment-artifacts/trusted-runtime/contexts.jsonl','context_id':cmd['context_id'],'op':cmd['command']}
 if cmd.get('principal'):control['principal']=cmd['principal']
 p=subprocess.run(['/tmp/traceguard-host-control'],input=json.dumps(control).encode(),capture_output=True,timeout=15);assert p.returncode==0,(p.stdout,p.stderr)
 print(json.dumps({'status':'TRUSTED_HOST_CONTROL_APPLIED','command':cmd['command'],'context_id':cmd['context_id'],'exit_code':p.returncode}))
elif cmd['op']=='snapshot':
 files={}
 for root in ['/tg-fs','/tg-copy/targets']:
  for p in sorted(Path(root).iterdir()):
   if p.is_file():
    b=p.read_bytes();files[str(p)]={'sha256':hashlib.sha256(b).hexdigest(),'content':b.decode()}
 ingress=rows('/fs-evidence/ingress.jsonl');ev=rows('/experiment-artifacts/trusted-runtime/events.jsonl');contexts=Path('/experiment-artifacts/trusted-runtime/contexts.jsonl')
 print(json.dumps({'files':files,'filesystem_ingress':sum(x.get('phase')=='INGRESS' for x in ingress),'events_count':len(ev),'contexts_sha256':hashlib.sha256(contexts.read_bytes()).hexdigest(),'relations_count':len(rows('/experiment-artifacts/trusted-runtime/relations.jsonl'))}))
else:raise ValueError(cmd)
