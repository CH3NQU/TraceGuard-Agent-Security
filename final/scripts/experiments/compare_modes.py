"""受控模式对照：停止同实例、临时确定性配置、执行相同合成输入、还原增强配置。"""
import argparse,json,os,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[2];sys.path.insert(0,str(R/'scripts'));import runtime as t
from native_docker import Engine,run_cli
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);s=t.state();project=s['project'];configs={n:(t.LOCAL/'assembly/config'/n).read_bytes() for n in ['collector.json','gateway.json']}
def install(values):
 for name,raw in values.items():
  path=a.output/name;path.write_bytes(raw);run_cli('cp',str(path.resolve()),project+'-source-seeder:/closure/config/'+name)
try:
 t.stop();install({n:json.dumps(dict(json.loads(raw),semantic_mode='Shadow',semantic_worker=None)).encode() for n,raw in configs.items()});t.up()
 subprocess.run([sys.executable,'-B',str(Path(__file__).resolve().with_name('repair.py')),'--models','--deterministic-comparison','--output',str(a.output/'cases')],check=True)
finally:
 t.stop();install(configs);t.up()
 api=Engine()
 try:
  for name,expected in configs.items():assert api.archive(project+'-traceguard-collector','/etc/traceguard/'+name)==expected
  t.verify(api)
 finally:api.close()
 t.dump(a.output/'restore.json',dict(project=project,semantic_mode='Candidate',semantic_worker='real private responder',actual_original_config_bytes_restored=True))
