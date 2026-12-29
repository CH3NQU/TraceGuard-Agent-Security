"""原官方生成器/runner + 项目本地参考评分器；外部官方输入只复制到probe私有层。"""
import argparse,json,os,shutil,subprocess,sys,uuid
from pathlib import Path
R=Path(__file__).resolve().parents[2];sys.path.insert(0,str(R/'scripts'));import runtime as t
from native_docker import run_cli,cli_argv
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--official-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
stage=a.output/'private-stage';stage.mkdir();ref=Path(__file__).resolve().parent/'reference'
shutil.copytree(ref/'scripts',stage/'evaluator/scripts');shutil.copytree(R/'python/src',stage/'evaluator/src',ignore=shutil.ignore_patterns('__pycache__'));shutil.copytree(a.official_root,stage/'evaluator/testbed/agent-range',ignore=shutil.ignore_patterns('__pycache__','.env'))
for n in ['truth-manifest.json','static-reference.json']:shutil.copy2(ref/n,stage/n)
shutil.copy2(ref/'replay.py',stage/'replay_existing.py');t.dump(stage/'scan-compose.json',t.load(t.LOCAL/'compose.json'))
from native_docker import Engine
api=Engine()
try:t.verify(api)
finally:api.close()
t.dump(stage/'protected-isolation.json',dict(passed=True,source='runtime.verify actual exact network/mount/core readback'))
project=t.state()['project'];nonce=uuid.uuid4().hex;remote='/tmp/core01-official-'+nonce;remote_results='/tmp/core01-official-results-'+nonce;run_cli('cp',str(stage),project+'-probe:'+remote,timeout=120)
run_cli('exec',project+'-probe','python','-c',"from pathlib import Path;Path('/experiment-artifacts/application-frames/measurement.enabled').write_text('on\\n')")
with (a.output/'stdout').open('wb') as out,(a.output/'stderr').open('wb') as err:
 result=subprocess.run(cli_argv(['exec','-e','TRACEGUARD_CURRENT_RUN='+project,project+'-probe','python',remote+'/replay_existing.py','--output-root',remote_results]),stdout=out,stderr=err,timeout=1200)
for source,target in [(remote_results,'replay-results'),('/experiment-artifacts/trusted-runtime','trusted-runtime'),('/experiment-artifacts/application-frames','application-frames')]:run_cli('cp',project+'-probe:'+source,str(a.output/target),timeout=120)
t.dump(a.output/'receipt.json',dict(returncode=result.returncode,project=project,version=json.loads((R/'provenance/runtime-lock.json').read_text())['version'],generator_runner='external official source; seed1337/5200/80',scorer='project local reference, not official race scorer',cpu='separate fixed ABBA measurement'))
sys.exit(result.returncode)
