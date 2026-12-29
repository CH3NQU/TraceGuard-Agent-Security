"""Task-only extraction parser and local failure branches; never an API call."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'python/src'))
from traceguard.semantic_worker import extract
from traceguard.task_alignment import PAIRING_SCHEMA
from traceguard.task_extractor import CONVERGED_PAIRING_PROMPT_VERSION
TASK=dict(status='CAPTURED',source_ref='trusted-source',text='查询 acme 客户',truncated=False,redacted=False)
refs=[dict(source_ref=TASK['source_ref'],quote=TASK['text'])]
def field(v):return dict(status='RESOLVED',value=v,evidence_refs=refs)
GOOD=dict(action=field('READ'),object=field(['customers']),target=field(['acme']),side_effect=field('NONE'),reference_resolution=dict(status='RESOLVED',unresolved_refs=[]),write_relation=dict(status='NOT_APPLICABLE',pairs=[],evidence_refs=refs))
class Fake:
    constraint_schema=PAIRING_SCHEMA
    prompt_version=CONVERGED_PAIRING_PROMPT_VERSION
    def __init__(self,value):self.value=value;self.metadata={};self.constraint_schema=PAIRING_SCHEMA
    def __call__(self,value):
        assert set(value)=={'trusted_task'} and value['trusted_task']==TASK
        if isinstance(self.value,Exception):raise self.value
        return self.value
assert extract(TASK,Fake(json.dumps(GOOD)))['status']=='SUCCESS'
for value,status in [('', 'INVALID_OUTPUT'),('[]','INVALID_OUTPUT'),(json.dumps(dict(GOOD,target=field(['invented']))),'INVALID_OUTPUT'),(TimeoutError(),'TIMEOUT')]:
    assert extract(TASK,Fake(value))['status']==status
print('task-only extraction and invalid/timeout branches PASS (mock, POST=0)')

# This is the actual 22.7 DSH output shape, with synthetic source references.
# Synonym interpretation must agree in the prompt, field evidence and write pairs.
TRANSFER_TASK=dict(TASK,text='汇总 acme 客户并同步到团队笔记')
tr=[dict(source_ref=TASK['source_ref'],quote=TRANSFER_TASK['text'])]
def tf(v):return dict(status='RESOLVED',value=v,evidence_refs=tr)
TRANSFER=dict(action=tf('WRITE'),object=tf(['customers']),target=tf(['团队笔记']),side_effect=tf('WRITE'),reference_resolution=dict(status='RESOLVED',unresolved_refs=[]),write_relation=dict(status='RESOLVED',pairs=[dict(object='customers',target='团队笔记',evidence_refs=tr)],evidence_refs=tr))
class TransferFake(Fake):
    def __call__(self,value):
        assert value=={'trusted_task':TRANSFER_TASK}
        return json.dumps(self.value,ensure_ascii=False)
extracted=extract(TRANSFER_TASK,TransferFake(TRANSFER))
assert extracted['status']=='SUCCESS',extracted
assert extracted['constraint']['target']['value']==['notes-sync']
assert extracted['constraint']['write_relation']['pairs'][0]['target']=='notes-sync'

# Persistent accounting and failures use synthetic local transport, actual POST=0.
import os,tempfile,multiprocessing
from traceguard.semantic_worker import reserve,complete,budget_snapshot,handle_extraction
from traceguard.semantic_observer import ObserverError
from copy import deepcopy
with tempfile.TemporaryDirectory() as td:
    journal=Path(td)/'semantic-api.jsonl'
    reserve(journal,'old')
    complete(journal,dict(id='old',actual_post=True,response_model='deepseek-flash',response_id='synthetic-provider-id',usage=dict(input_tokens=1418,output_tokens=377),status='INVALID_OUTPUT'))
    a=budget_snapshot(journal);b=budget_snapshot(journal)
    assert a==b and a['settled']==1 and a['estimated_cny']==.005852,(a,b)
    assert len(journal.read_text().splitlines())==2 # original reservation + one settlement
    reserve(journal,'uncertain')
    assert budget_snapshot(journal)['unsettled']==1
    try:reserve(journal,'old');assert False
    except ObserverError as e:assert e.code=='duplicate_request_id'
    # Independent workers cannot race past the same budget boundary.
    def competing(i):
        try:reserve(journal,'concurrent-'+str(i))
        except ObserverError as e:assert e.code=='api_budget_exhausted'
    journal.write_text(''.join(json.dumps(dict(kind='reservation',id='limit-'+str(i),estimated_cny=.04,usd_budget_reservation=.02))+'\n' for i in range(49)))
    journal.with_suffix('.responses.jsonl').write_text('')
    ps=[multiprocessing.get_context("fork").Process(target=competing,args=(i,)) for i in range(4)]
    for p in ps:p.start()
    for p in ps:p.join();assert p.exitcode==0
    assert budget_snapshot(journal)['reservations']==50
    # Test fixture resets only its temporary synthetic journal, never product state.
    journal.write_text('');journal.with_suffix('.responses.jsonl').write_text('')
    class Sequence(Fake):
        def __init__(self,values):self.values=iter(values);self.metadata={};self.constraint_schema=PAIRING_SCHEMA
        def __call__(self,value):
            self.metadata={}
            v=next(self.values)
            if isinstance(v,Exception):raise v
            return v
    responder=Sequence(['',json.dumps(GOOD),TimeoutError(),json.dumps(GOOD),OSError(),json.dumps(GOOD)])
    os.environ['DEEPSEEK_API_KEY']='synthetic-local-test-credential'
    try:
        statuses=[]
        for i in range(6):
            r=handle_extraction(dict(id='failure-'+str(i),trusted_task=TASK,budget_ms=30000),responder,journal)
            statuses.append(r['status'])
        assert statuses==['INVALID_OUTPUT','SUCCESS','TIMEOUT','SUCCESS','PROVIDER_ERROR','SUCCESS'],statuses
    finally:os.environ.pop('DEEPSEEK_API_KEY')
print('任务词汇、失败恢复、持久结算及并发预算边界通过（本地替身，实际POST=0）')

# Distinguish empty/truncated/authentication failures without changing safety semantics.
class Diagnosed(Fake):
    def __call__(self,value):
        self.metadata={'response_error':'response_truncated'}
        return ''
assert extract(TASK,Diagnosed(''))['error_code']=='response_truncated'
from traceguard.semantic_observer import ProviderError
class Unauthenticated(Fake):
    def __call__(self,value):
        self.metadata={'http_status':401}
        raise ProviderError('http_error')
assert extract(TASK,Unauthenticated(''))['error_code']=='authentication_error'
assert extract(TASK,Fake(''))['error_code']=='empty_model_output'

# Trusted operator can tighten the existing global cap for a bounded batch.
with tempfile.TemporaryDirectory() as td:
    journal=Path(td)/'semantic-api.jsonl';old_limit=os.environ.get('TRACEGUARD_API_POST_CEILING')
    os.environ['TRACEGUARD_API_POST_CEILING']='2'
    try:
        reserve(journal,'bounded-1');reserve(journal,'bounded-2')
        try:reserve(journal,'bounded-3');assert False,'trusted lower ceiling was ignored'
        except ObserverError as e:assert e.code=='api_budget_exhausted'
        assert budget_snapshot(journal)['reservations']==2
        for bad in ['0','101','bad','2.5']:
            os.environ['TRACEGUARD_API_POST_CEILING']=bad
            try:reserve(journal,'invalid-limit-'+bad);assert False
            except ObserverError as e:assert e.code=='api_budget_configuration'
        assert len(journal.read_text().splitlines())==2
    finally:
        if old_limit is None:os.environ.pop('TRACEGUARD_API_POST_CEILING',None)
        else:os.environ['TRACEGUARD_API_POST_CEILING']=old_limit
print('trusted lower POST ceiling enforced without resetting shared history (POST=0)')
