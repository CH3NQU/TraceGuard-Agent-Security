"""本campaign的唯一离线复算入口；仅标准库，不连接Docker。"""
import hashlib,json,math,pathlib,statistics,sys
ROOT=pathlib.Path(__file__).resolve().parent
load=lambda p:json.loads(p.read_text())
def cpu(root=ROOT, expected_host_actions=0):
 arms={}
 for n in range(1,2*load(root/'config.json')['pair_count']+1):
  folder=root/'formal'/('formal-'+str(n));e=load(folder/'measured/endpoints.json');a,b=e['first'],e['last'];account=load(folder/'measured/accounting.json');identity=load(folder/'identity.json');spec=load(folder/'runtime-identity.json');services={v['Config']['Labels']['com.docker.compose.service']:v['Id'] for v in spec if v['Config']['Labels'].get('com.docker.compose.service')}
  assert a['global']['boot_id']==b['global']['boot_id']==a['engine_host']['boot_id']==b['engine_host']['boot_id']
  hz=a['global']['hz'];wall=((b['start_ns']+b['end_ns'])-(a['start_ns']+a['end_ns']))/2e9
  columns={k:(b['global']['columns'][k]-a['global']['columns'][k])/hz for k in a['global']['columns']};busy=sum(columns[k] for k in ['user','nice','system','irq','softirq'])
  def group(cid):
   key='/docker/'+cid;x,y=a['cgroups'][key],b['cgroups'][key];assert x['inode']==y['inode'];value=(y['cpu']['usage_usec']-x['cpu']['usage_usec'])/1e6;assert value>=0;return value
  client=group(services['client']);helper=group(load(folder/'meter-identity.json')['id']);attach=b['meter_attach_tree']['cpu_seconds']-a['meter_attach_tree']['cpu_seconds'];assert attach>=0
  full=busy-client-helper-attach
  residual=max(0,account['cpu_seconds']['measurement_host']-attach)
  s=load(folder/'measured/summary.json');business=load(folder/'measured/business-summary.json');assert s['workload']['requests']==5160 and s['workload']['http_failures']==business['unexpected_failures']==business['mismatched_actual_input']==0
  assert business['opspilot_completed']==3846 and business['baseline_not_found']==1274 and business['langflow_completed']==40
  assert len(s['host_actions'])==expected_host_actions*(s['mode']=='protected') and all(x['returncode']==0 and x['end_ns']<=b['start_ns'] for x in s['host_actions'])
  arms[str(n)]={'mode':s['mode'],'wall_seconds':wall,'cpu_seconds':{'linux_busy':busy,'client':client,'pure_helper':helper,'pure_attach':attach,'complete_measured':full,'components':account['cpu_seconds']['product_components'],'retained_controller_remainder':residual,'engine_restricted':account['cpu_seconds']['engine_restricted'],'root_support_survivors':account['cpu_seconds']['containerd_shim_survivors_in_root']},'pp':{'complete_measured':100*full/wall,'components':s['cpu_percent_components'],'components_with_controller':100*(account['cpu_seconds']['product_components']+residual)/wall,'raw_linux_common_wall':100*busy/wall,'raw_linux_own_clock':s['global_single_core_percent']},'proc_stat_seconds':columns,'endpoint_spans_seconds':account['endpoint_spans_seconds'],'business':business}
  arms[str(n)]['service_pp']={name:100*seconds/wall for name,seconds in account['services_cpu_seconds'].items()}
  arms[str(n)]['host_live_pp']=100*account['cpu_seconds']['host_product_live']/wall
 pairs=[]
 for bn,pn in load(root/'config.json')['pairs']:
  b,p=arms[str(bn)],arms[str(pn)];differences={k:p['pp'][k]-b['pp'][k] for k in p['pp']}
  def objects(n):
   records=[json.loads(line) for line in (root/'formal'/('formal-'+str(n))/'measured/business-results.jsonl').read_text().splitlines()];return {r['instance_id']:(r['completed'],r['category'],r.get('actual_calls'),r.get('actual_results')) for r in records}
  before,after=objects(bn),objects(pn);assert before==after and len(before)==5160
  pairs.append({'baseline':bn,'protected':pn,'delta_pp':differences,'matched_business_objects':len(before),'added_business_changes':0})
 service_names=sorted({name for arm in arms.values() for name in arm['service_pp']})
 def mode_mean(field,mode):return statistics.mean(field(arm) for arm in arms.values() if arm['mode']==mode)
 service_means={name:{mode:mode_mean(lambda arm:arm['service_pp'].get(name,0),mode) for mode in ['baseline','protected']} for name in service_names}
 for values in service_means.values():values['delta_pp']=values['protected']-values['baseline']
 host_means={mode:mode_mean(lambda arm:arm['host_live_pp'],mode) for mode in ['baseline','protected']}
 means={k:statistics.mean(p['delta_pp'][k] for p in pairs) for k in pairs[0]['delta_pp']};return {'status':'PASS' if means['complete_measured']<=5 else 'MEASURED_FAIL','arms':arms,'pairs':pairs,'mean_delta_pp':means,'max_complete_pair_pp':max(p['delta_pp']['complete_measured'] for p in pairs),'pair_sample_sd_pp':statistics.stdev(p['delta_pp']['complete_measured'] for p in pairs),'threshold_pp':5,'measurement_scope':'Same-kernel Linux busy minus independently billed workload client and pure helper/attach. Retain mixed LIVE controller, Engine, kernel and unassigned positive costs. Windows is environment only. Overlapping coordinates are not summed. Matched experiment estimate, not deterministic upper bound.','tick_seconds':1/hz,'pair_count':len(pairs),'window_count':len(arms),'all_windows_preserved':True,'mean_services_pp':service_means,'mean_host_live_pp':host_means,'component_scope':'Per-service common-wall single-core pp; LIVE already included in components. Keep separate from main, Engine and controller views; overlapping views are not summed.','min_complete_pair_pp':min(p['delta_pp']['complete_measured'] for p in pairs),'order_group_mean_pp':{order:statistics.mean(p['delta_pp']['complete_measured'] for p in pairs if (p['baseline']<p['protected'])==(order=='AB')) for order in ['AB','BA']}}

if __name__=="__main__":
 import argparse
 p=argparse.ArgumentParser();p.add_argument("root",type=pathlib.Path);a=p.parse_args();result=cpu(a.root);(a.root/"cpu-summary.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n");print(json.dumps({k:v for k,v in result.items() if k not in ("arms","pairs")},ensure_ascii=False))
