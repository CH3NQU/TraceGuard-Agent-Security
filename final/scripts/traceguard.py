"""TraceGuard唯一产品CLI：明确绑定、维护、盘点和公告采集。"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode=True
import native_docker as docker
ROOT=Path(__file__).resolve().parents[1]

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);subs=p.add_subparsers(dest='action',required=True)
 bind=subs.add_parser('bind',help='首次显式绑定本机Docker端点/UUID，不自动忽略失配');bind.add_argument('--engine-id',required=True);bind.add_argument('--socket',default=docker.SOCKET);bind.add_argument('--docker-cli',default=docker.CLI)
 select=subs.add_parser('select',help='明确记录当前实例；供新终端共享选择');select.add_argument('--state-dir',required=True)
 for n in ['preflight','up','status','stop','restart','export-sources']:subs.add_parser(n)
 live=subs.add_parser('live');live.add_argument('--port',type=int,default=15421)
 for n in ['host','agent']:
  sub=subs.add_parser(n);sub.add_argument('--json',required=True)
 for n in ['scan','collect']:subs.add_parser(n,add_help=False)
 a,rest=p.parse_known_args(argv)
 try:
  if a.action=='select':
   chosen=Path(a.state_dir).resolve()
   if not chosen.is_relative_to(ROOT/'.local'):raise ValueError('STATE_PATH_INVALID：状态目录必须位于当前产品 .local 内')
   if chosen.exists() and not (chosen/'instance.json').is_file():raise ValueError('STATE_SELECTION_REQUIRED：现有目录缺少 instance.json；请选择完整实例或新的空目录')
   marker=ROOT/'.local/current-instance.json';marker.parent.mkdir(parents=True,exist_ok=True)
   temporary=marker.with_suffix('.tmp');temporary.write_text(json.dumps({'state_dir':str(chosen.relative_to(ROOT/'.local'))},indent=2)+'\n');temporary.chmod(0o600);temporary.replace(marker)
   print(json.dumps({'status':'SELECTED','state_dir':str(chosen)}));return 0
  if a.action=='bind':
   if not Path(a.docker_cli).is_file() or Path(a.docker_cli).read_bytes()[:4]!=b'\x7fELF':raise ValueError('需要原生Linux Docker CLI')
   expected={'engine_id':a.engine_id,'socket':a.socket,'docker_cli':a.docker_cli}
   if docker.PROFILE.exists() and docker.profile()!=expected:raise ValueError('现有端点绑定不同；不能自动重绑定')
   api=docker.Engine(socket_path=a.socket,expected_engine=a.engine_id)
   try:assert api.get('/info')['ID']==a.engine_id
   finally:api.close()
   docker.PROFILE.parent.mkdir(mode=0o700,exist_ok=True);docker.PROFILE.write_text(json.dumps(expected,indent=2)+'\n');docker.PROFILE.chmod(0o600);print(json.dumps({'status':'BOUND','engine_id':a.engine_id}));return 0
  if a.action=='export-sources':
   import image_source,time,hashlib
   started=time.monotonic();image_source._records.cache_clear();lock_path=ROOT/'provenance/runtime-lock.json';lock=json.loads(lock_path.read_text());images={}
   for image in lock['images']:
    entry=image_source.read_image_source(image);entry.pop('environment',None);images[image]=entry
   output=ROOT/'provenance/image-sources.json';output.write_text(json.dumps({'schema':'traceguard.image-source-export.v1','origin_engine_id':docker.bound_engine_id(),'trust':'Operator-selected local BuildKit output binding; not a remote signature','images':images},ensure_ascii=False,indent=2)+'\n')
   lock['image_source_snapshot']={'path':str(output.relative_to(ROOT)),'sha256':hashlib.sha256(output.read_bytes()).hexdigest()};lock_path.write_text(json.dumps(lock,ensure_ascii=False,indent=2)+'\n');print(json.dumps({'status':'EXPORTED','images':len(images),'wall_seconds':time.monotonic()-started}));return 0
  if a.action=='scan':
   import static_inventory
   return static_inventory.main(rest)
  if a.action=='collect':
   import host_snapshot
   if '--instance-product' not in rest:rest=['--instance-product',str(ROOT),*rest]
   return host_snapshot.main(rest)
  if rest:p.error('未知参数：'+' '.join(rest))
  import runtime
  if a.action=='up':runtime.up()
  elif a.action=='stop':runtime.stop()
  elif a.action=='restart':runtime.stop();runtime.up()
  elif a.action=='status':print(json.dumps(runtime.status(),ensure_ascii=False))
  elif a.action=='live':runtime.live(a.port)
  elif a.action=='host':print(json.dumps(runtime.host(json.loads(a.json)),ensure_ascii=False))
  elif a.action=='agent':print(json.dumps(runtime.agent(json.loads(a.json)),ensure_ascii=False))
  else:
   api=docker.Engine()
   try:runtime.preflight(api);print('TraceGuard固定镜像与核心预检通过')
   finally:api.close()
  return 0
 except (OSError,ValueError,AssertionError,RuntimeError,KeyError) as e:
  # Never publish native stdout/env/config values through the CLI error path.
  msg=str(e)
  print(msg if msg.startswith(('ENGINE_','HOST_INSTANCE_','STATE_')) else 'TRACEGUARD_FAILED：核对端点、状态与私有失败证据；未输出配置值',file=sys.stderr)
  return 2

if __name__=='__main__':raise SystemExit(main())
