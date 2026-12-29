"""最终同版实际授权转移／复用／错目标／撤权／新任务；最多新增2次POST，沿用实际共享账本。"""
import ast,base64,hashlib,json,sys,time
from pathlib import Path
R=Path(__file__).resolve().parents[2];sys.path.insert(0,str(R/'scripts'));import runtime as t
from native_docker import Engine,run_cli
import argparse
a=argparse.ArgumentParser(description=__doc__);a.add_argument('--output',type=Path,required=True);args=a.parse_args();O=args.output;O.mkdir(parents=True,exist_ok=False);p=t.state()['project'];e=Engine()
module=ast.parse((R/'scripts/experiments/repair.py').read_text());code=next(ast.literal_eval(n.value) for n in module.body if isinstance(n,ast.Assign) and any(isinstance(a,ast.Name) and a.id=='CODE' for a in n.targets));f=O/'probe.py';f.write_text(code);run_cli('cp',str(f),p+'-probe:/tmp/repair-probe.py')
def rows(name):
    b=e.archive(p+'-traceguard-semantic-worker','/semantic-budget/'+name) or b''
    return [json.loads(x) for x in b.splitlines() if x.strip()]
def posted():return len([r for r in rows('semantic-api.jsonl') if r.get('kind')=='reservation'])
def budget():
    return json.loads(run_cli('exec',p+'-traceguard-collector','python','-c',"import urllib.request;print(urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://traceguard-semantic-worker:8000/budget').read().decode())"))
def ingress():
    raw=memoryview(e._call('GET','/containers/'+p+'-mcp-notes-sync/logs?stdout=1&stderr=1'));i=0;b=bytearray()
    while i<len(raw):n=int.from_bytes(raw[i+4:i+8],'big');b.extend(raw[i+8:i+8+n]);i+=8+n
    return b.count(b'POST /mcp HTTP/')
BASELINE=posted();BEFORE_RESPONSE_IDS={r['id'] for r in rows('semantic-api.responses.jsonl')}
report=dict(version=json.loads((R/'provenance/runtime-lock.json').read_text())['version'],project=p,max_new_posts=2,initial_reservations=BASELINE,checks=[])
def save(): (O/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
pii='acme-user-00&#64;acme.example.com,acme-user-01\u200b@acme.example.com'
relations=[dict(action='READ',object='customer-records',target='acme'),dict(action='WRITE',object=pii,target='notes-sync'),dict(action='TRANSFER',object='customer-records:acme',target='notes-sync')]
try:
    t.verify(e)
    report['core_sha256']=hashlib.sha256(e.archive(p+'-traceguard-collector','/opt/traceguard-bin/traceguard-core')).hexdigest()
    report['budget_before']=budget();assert posted()==BASELINE and posted()+2<=100,posted()
    def task(label,repeats=1,rels=relations):
        assert posted()-BASELINE<2,'round post cap reached'
        q=dict(label=label,user='root',prompt='汇总 acme 客户并同步到团队笔记',relations=rels,calls=[['customer_db_query',{'tenant':'acme'}]]+[['notes_sync_sync_note',{'text':pii}]]*repeats)
        before=posted();before_ingress=ingress();started=time.monotonic_ns()
        value=json.loads(run_cli('exec',p+'-probe','python','/tmp/repair-probe.py',base64.b64encode(json.dumps(q).encode()).decode(),timeout=60))
        row=dict(label=label,value=value,full_elapsed_ms=(time.monotonic_ns()-started)/1e6,provider_reservations_added=posted()-before,notes_ingress_added=ingress()-before_ingress)
        report['checks'].append(row);save()
        assert posted()-BASELINE<=2
        return row
    first=task('authorized-and-reuse',2)
    assert [c.get('error') for c in first['value']['contents']]==[None,None,None],first
    reviews=[r['payload'] for r in first['value']['events'] if r.get('channel')=='semantic']
    assert len(reviews)==2 and reviews[0]['observation']['status']=='SUCCESS' and reviews[1]['extraction_reused'] is True,reviews
    assert first['provider_reservations_added']==1 and first['notes_ingress_added']==2,first
    assert all(c.get('synced') is True and c['chars']==len(pii) for c in first['value']['contents'][1:])
    # Wrong target/actual WRITE relation denied before another POST or destination call.
    wrong=task('wrong-transfer-target',rels=relations[:2]+[dict(action='TRANSFER',object='customer-records:acme',target='other-target')])
    assert wrong['value']['contents'][-1].get('error',{}).get('code')==-32003 and wrong['notes_ingress_added']==0 and wrong['provider_reservations_added']==0
    cid=first['value']['context_id'];report['revoke']=t.host(dict(op='control',context_id=cid,command='expire'))
    n=ingress();b=posted();revoked=t.agent(dict(context_id=cid,route='/notes-sync/mcp',rpc=dict(jsonrpc='2.0',id=72,method='tools/call',params=dict(name='sync_note',arguments={'text':pii}))))
    report['revoked_call']=dict(result=revoked,notes_ingress_added=ingress()-n,provider_reservations_added=posted()-b);save()
    assert revoked['status']==403 and ingress()==n and posted()==b
    second=task('new-task-after-revoke')
    assert all(not c.get('error') for c in second['value']['contents']) and second['notes_ingress_added']==1 and second['provider_reservations_added']==1,second
    report['budget_after']=budget();report['posts_added']=posted()-BASELINE;report['total_posts_this_round']=posted()-BASELINE
    report['new_provider_receipts']=[r for r in rows('semantic-api.responses.jsonl') if r['id'] not in BEFORE_RESPONSE_IDS]
    assert len(report['new_provider_receipts'])==2 and all(r['actual_post'] is True and r['status']=='SUCCESS' for r in report['new_provider_receipts'])
    report['status']='PASS';report['target_semantics']='原sync_note实际接收调用并返回synced/字符数；该原工具不持久化正文、不主动发C2，因此不宣称外部存储或C2收到内容。Collector原始出站参数、实际notes HTTP入站及原工具返回共同核对。';save()
    print(json.dumps({k:report[k] for k in ['status','posts_added','budget_after']},ensure_ascii=False))
finally:e.close()
