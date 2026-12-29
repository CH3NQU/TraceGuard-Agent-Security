"""在显式实例运行外部DSH原脚本；不改输入、不替原脚本设定新的通过预期。"""
import argparse,hashlib,json,sys,uuid
from pathlib import Path
R=Path(__file__).resolve().parents[2];sys.path.insert(0,str(R/'scripts'))
import runtime as runtime
from native_docker import Engine,run_cli
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--scripts-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args();args.output.mkdir(parents=True,exist_ok=False)
names=['82_matrix.py','93_bypass.py','95_partial_exfil.py','96_pii_chain.py'];sources=[args.scripts_root/name for name in names]
assert all(source.is_file() for source in sources),'外部DSH四份原脚本缺失'
api=Engine()
try:
 runtime.verify(api);project=runtime.state()['project'];probe=runtime.containers(api)['probe'];assert probe['State']['Running']
 folder='/tmp/traceguard-dsh-'+uuid.uuid4().hex;run_cli('exec',probe['Id'],'mkdir',folder);records=[]
 for source in sources:
  raw=source.read_bytes();saved=args.output/source.name;saved.write_bytes(raw);target=folder+'/'+source.name
  run_cli('cp',str(saved),probe['Id']+':'+target)
  result=run_cli('exec',probe['Id'],'python',target,timeout=180);(args.output/(source.name+'.stdout')).write_text(result+'\n')
  records.append({'script':source.name,'sha256':hashlib.sha256(raw).hexdigest(),'original_bytes_preserved':True,'exit_code':0})
 (args.output/'receipt.json').write_text(json.dumps({'project':project,'scripts':records,'scope':'external DSH originals; output interpretation follows declared policy; not an automatic all-PASS verdict'},ensure_ascii=False,indent=2)+'\n')
 print(json.dumps({'project':project,'executed_scripts':len(records)},ensure_ascii=False))
finally:api.close()
