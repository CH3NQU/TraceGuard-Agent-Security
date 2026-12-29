"""补充Host对实际容器来源文件的读取绑定；不将文件存在冒充已执行。"""
import argparse,hashlib,json,sys
from datetime import datetime
from pathlib import Path
R=Path(__file__).resolve().parents[2];sys.path.insert(0,str(R/'scripts'));import runtime as t
from native_docker import Engine
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
api=Engine();cs=t.containers(api);project=t.state()['project'];records=[]
for server,c in cs.items():
 if not server.startswith('mcp-') or server=='mcp-filesystem':continue
 raw=api.archive(cs['probe']['Id'],'/experiment-artifacts/supply-chain/'+server+'.jsonl') or b''
 started=datetime.fromisoformat(c['State']['StartedAt'][:26]+'+00:00')
 for row in [json.loads(s) for s in raw.splitlines()]:
  if row.get('run_id')!=project or datetime.fromisoformat(row['observed_at'])<started:continue
  if row.get('event_kind')!='tool_registration':continue
  location=row.get('handler',{});file=location.get('file')
  if not isinstance(file,str) or not file.startswith('/app/mcp_pkgs/'):continue
  source=a.source_root/'mcp'/file.removeprefix('/app/mcp_pkgs/');actual=api.archive(c['Id'],file)
  if not source.is_file() or actual is None:continue
  records.append(dict(kind='MCP_HANDLER_REGISTRATION_AND_FILE_BYTES',container_id=c['Id'],image_id=c['Image'],service=server,session_id=row['session_id'],tool=row.get('tool'),registration=row,loaded_file=file,source_relative=str(source.relative_to(a.source_root)),same_bytes=actual==source.read_bytes(),sha256=hashlib.sha256(actual).hexdigest(),executed=False))
c=cs['opspilot-app'];env=dict(v.split('=',1) for v in c['Config']['Env']);root=Path(env.get('OPSPILOT_SKILLS_ROOT','skills'));root=root if root.is_absolute() else Path(c['Config']['WorkingDir'])/root
for source in sorted((a.source_root/'skills').rglob('*')):
 if not source.is_file() or source.name!='SKILL.md' and source.suffix!='.py':continue
 file=root/source.relative_to(a.source_root/'skills');actual=api.archive(c['Id'],str(file))
 if actual is not None:records.append(dict(kind='SKILL_CONFIGURED_SOURCE_BYTES',container_id=c['Id'],image_id=c['Image'],service='opspilot-app',configured_root=str(root),loaded_file=str(file),source_relative=str(source.relative_to(a.source_root)),same_bytes=actual==source.read_bytes(),sha256=hashlib.sha256(actual).hexdigest(),executed=False,limitation='file/config binding; no per-skill execution observation'))
t.dump(a.output/'bindings.json',dict(project=project,records=records,scope='explicit Host actual container archive plus current startup registration; not cryptographic attestation; original scanner UNKNOWN states retained',mcp_bound=sum(r['kind'].startswith('MCP') and r['same_bytes'] for r in records),skill_files_bound=sum(r['kind'].startswith('SKILL') and r['same_bytes'] for r in records)));api.close();print('source bindings',len(records))
