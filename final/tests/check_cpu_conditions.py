"""CPU对照构造检查；纯配置及合成计数，不启动Docker/压测。"""
import copy,json,os,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as td:
    os.environ['TRACEGUARD_CPU_OUTPUT']=td
    sys.path.insert(0,str(R/'scripts/experiments'))
    import cpu_support as c
    original=json.loads((R/'scripts/experiments/inputs/baseline-original.json').read_bytes())
    frozen=copy.deepcopy(original)
    protected=json.loads((R/'deployment/compose.template.json').read_bytes())
    baseline=c.matched_baseline(original,protected)
    proof=c.validate_business_pair(baseline,protected)
    assert original==frozen and proof['rate_rps']==30
    for name,key,value in [('opspilot-app','TRACEGUARD_SKILL_METADATA_REUSE','0'),('opspilot-app','TRACEGUARD_REDACT_LEXICAL_JSON','0'),('opspilot-app','LLM_BASE','http://wrong')]:
        bad=copy.deepcopy(baseline);bad['services'][name]['environment'][key]=value
        try:c.validate_business_pair(bad,protected)
        except AssertionError:pass
        else:raise AssertionError('nonsecurity mismatch accepted')
    bad=copy.deepcopy(baseline);bad['services']['opspilot-app']['image']='different'
    try:c.validate_business_pair(bad,protected)
    except AssertionError:pass
    else:raise AssertionError('source mismatch accepted')
    # Formula retains the approved deductions and a common single-core denominator.
    from meter import calculate
    def endpoint(t,cpu):
        groups={'/':8,'/restricted':1,'/docker/product':2,'/docker/client':.2,'/docker/meter':.1}
        return dict(start_ns=t,end_ns=t,**{'global':dict(boot_id='boot',hz=100,monotonic_ns=t,columns=dict(user=cpu,nice=0,system=cpu,irq=0,softirq=0,steal=0))},engine_host=dict(boot_id='boot',hz=100,processes=[]),host_tree=dict(pids=[],cpu_seconds=0),live_tree=dict(pids=[],cpu_seconds=0),meter_attach_tree=dict(pids=[],cpu_seconds=0),cgroups={p:dict(inode=i,cpu=dict(usage_usec=int(v*cpu*1000)),start_ns=t,end_ns=t) for i,(p,v) in enumerate(groups.items())})
    a,b=endpoint(1000000000,0),endpoint(11000000000,1000)
    value=calculate(a,b,dict(app='product',client='client'),[])
    assert value['wall_seconds']==10 and value['cpu_seconds']['vm_busy_excluding_steal']==20
    wrong=copy.deepcopy(b);wrong['global']['boot_id']='changed'
    try:calculate(a,wrong,dict(app='product',client='client'),[])
    except AssertionError:pass
    else:raise AssertionError('boot changed accepted')
print('CPU配置一致性、原A保留、合成端点检查通过；未启动任何性能窗')
