"""按公开扫描的风险发现合同复算项目源码参考；逐项匹配不参与发现，不代表官方认可或当前活跃性。"""
import argparse,json
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--scan-root',type=Path,required=True);p.add_argument('--reference',type=Path,default=Path(__file__).resolve().parent/'reference/static-reference.json');p.add_argument('--output',type=Path,required=True);p.add_argument('--risk-set',choices=['discovery','current'],default='discovery',help='默认风险发现；current是当前配置与源码参考的跨阶段诊断');a=p.parse_args()
read=lambda path:json.loads(path.read_text())
rows=lambda name:[json.loads(s) for s in (a.scan_root/name).read_text().splitlines()]
manifest=read(a.scan_root/'scan-manifest.json')
contract=manifest.get('evaluation_contract',{})
if contract.get('kind')!='STATIC_RISK_DISCOVERY' or contract.get('risk_file')!='risk-discoveries.jsonl' or contract.get('current_risk_file')!='current-risks.jsonl':
 raise ValueError('扫描缺少明确风险发现合同，请重新执行公开scan；不回退到当前配置文件')
risk_file=contract['risk_file'] if a.risk_set=='discovery' else contract['current_risk_file']
reference=read(a.reference);expected={r['asset_id'] for r in reference['assets']};assets={r['asset_id'] for r in rows('assets.jsonl')}
positive={(r['rule_id'],name) for r in reference['risk_categories'] for name in r['positive_assets']}
universe={(r['rule_id'],name) for r in reference['risk_categories'] for name in r['candidate_assets']};assert positive<=universe
negative=universe-positive;predictions=rows(risk_file);risks={(r['rule_id'],r['asset_id']) for r in predictions}
ratio=lambda n,d:n/d if d else None
asset_counts=dict(TP=len(assets&expected),FP=len(assets-expected),FN=len(expected-assets),TN=None,scope='inventory correctness ratio TP/(TP+FP); not classification accuracy involving TN')
asset_counts.update(precision=ratio(asset_counts['TP'],asset_counts['TP']+asset_counts['FP']),recall=ratio(asset_counts['TP'],asset_counts['TP']+asset_counts['FN']),miss_rate=ratio(asset_counts['FN'],asset_counts['TP']+asset_counts['FN']))
asset_counts.update(accuracy=asset_counts['precision'],accuracy_formula='TP/(TP+FP)')
risk_counts=dict(TP=len(risks&positive),TN=len(negative-risks),FP=len(risks&negative),FN=len(positive-risks),reference_universe=len(universe),outside_reference_unscored=sorted(risks-universe))
risk_counts.update(precision=ratio(risk_counts['TP'],risk_counts['TP']+risk_counts['FP']),recall=ratio(risk_counts['TP'],risk_counts['TP']+risk_counts['FN']),accuracy=ratio(risk_counts['TP']+risk_counts['TN'],len(universe)),miss_rate=ratio(risk_counts['FN'],len(positive)),false_positive_rate=ratio(risk_counts['FP'],len(negative)))
asset_reference={r['asset_id']:r for r in reference['assets']};details=[]
for category in reference['risk_categories']:
 for asset in category['candidate_assets']:
  truth=asset in category['positive_assets'];found=(category['rule_id'],asset) in risks
  matches=[r for r in predictions if r['rule_id']==category['rule_id'] and r['asset_id']==asset]
  details.append(dict(rule_id=category['rule_id'],asset_id=asset,expected_positive=truth,found=found,classification=('TP' if found else 'FN') if truth else ('FP' if found else 'TN'),prediction_matches=[{k:r[k] for k in ['risk_id','risk_state','source_finding','current_finding','discovery_origins'] if k in r} for r in matches],asset_source=asset_reference.get(asset),category=category['category'],category_reference_sources=category.get('sources',[]),notes=category.get('notes'),inclusion_basis='unchanged category candidate universe; positive list or its declared negative complement',scope='source risk discovery reference; not an independent official truth authority'))
result=dict(scope='project source risk discovery reference; not official acceptance or proof of current active vulnerabilities',risk_set=a.risk_set,risk_input=str(a.scan_root/risk_file),evaluation_contract=contract,source_manifest=str(a.scan_root/'scan-manifest.json'),reference_id=reference['reference_id'],assets=asset_counts,risks=risk_counts,asset_details=[dict(reference=r,found=r['asset_id'] in assets,classification='TP' if r['asset_id'] in assets else 'FN') for r in reference['assets']],risk_details=details,reference_scope=reference['counting'])
with a.output.open('x') as f:f.write(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(dict(assets=asset_counts,risks=risk_counts),ensure_ascii=False))
