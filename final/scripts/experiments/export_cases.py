"""从同一回放原件导出逐案因果证据与完整同钟时延；--verify只读复算。"""
import argparse,collections,json,math,statistics
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('official',type=Path);p.add_argument('--verify',action='store_true');a=p.parse_args();w=a.official
rows=lambda path:[json.loads(s) for s in path.read_text().splitlines() if s.strip()] if path.exists() else []
def stats(values,expected):
 values=sorted(values);n=len(values)
 return dict(n=n,expected=expected,missing=max(0,expected-n),unexpected=max(0,n-expected),mean_ms=statistics.mean(values) if n else None,
  **{name:values[max(0,math.ceil(q*n)-1)] if n else None for name,q in [('p50_ms',.5),('p95_ms',.95),('p99_ms',.99)]},max_ms=max(values) if n else None,at_least_1000ms=sum(x>=1000 for x in values))
def numeric(measurement,**identity):
 record=dict(**identity,measurement_valid=False,response_complete=False,start_ns=None,end_ns=None,elapsed_ms=None,pid=None,clock_domain=None,missing_reason=None)
 if not isinstance(measurement,dict):record['missing_reason']='measurement_not_captured';return record
 u,v=measurement.get('start',{}),measurement.get('end',{})
 valid=(measurement.get('measurement_valid') is True and isinstance(u.get('monotonic_ns'),int) and isinstance(v.get('monotonic_ns'),int) and v['monotonic_ns']>=u['monotonic_ns'] and u.get('pid')==v.get('pid') and bool(u.get('clock_domain')) and u.get('clock_domain')==v.get('clock_domain'))
 record.update(start_ns=u.get('monotonic_ns'),end_ns=v.get('monotonic_ns'),pid=u.get('pid'),clock_domain=u.get('clock_domain'),measurement_valid=valid,response_complete=measurement.get('response_complete',True),missing_reason=None if valid else 'invalid_or_incomparable_endpoints')
 if valid:record['elapsed_ms']=(v['monotonic_ns']-u['monotonic_ns'])/1e6
 return record
cases=rows(w/'replay-results/event-level-results.jsonl');events=rows(w/'trusted-runtime/events.jsonl');byid={r['event_id']:(i,r) for i,r in enumerate(events,1)}
assert len(byid)==len(events),'duplicate runtime event id'
messages=collections.defaultdict(list);responses=collections.defaultdict(list);decisions=collections.defaultdict(list);executions=collections.defaultdict(list);obs=collections.defaultdict(list)
for i,r in enumerate(rows(w/'application-frames/messages.jsonl'),1):
 if r.get('kind')=='message':messages[r.get('context_id')].append((i,r))
for i,r in enumerate(events,1):
 value=r.get('payload');ref=r.get('request_event_id') or (value.get('request_event_id') if isinstance(value,dict) else None)
 if r['direction']=='response':responses[ref].append((i,r))
 if r['direction']=='decision':decisions[ref].append((i,r))
for i,r in enumerate(rows(w/'trusted-runtime/executions.jsonl'),1):executions[r.get('request_event_id') or r.get('payload',{}).get('request_event_id')].append((i,r))
for r in rows(w/'application-frames/measurements.jsonl'):obs[r.get('observation_id')].append(r)
links=[];bounds=[];spans=[];issues=[];seen=set();denied_dispatch=denied_success=0
for c in cases:
 cid_case=c['instance_id'];measure=c.get('replay_measurement') or {}
 spans.append(numeric(measure.get('task_span'),group='complete_task',case_id=cid_case,truth=c['truth']))
 if c['truth']=='BENIGN' and not any(r.get('path')=='/run' for r in measure.get('http_requests') or []):
  spans.append(numeric(None,group='normal_run_rpc',case_id=cid_case,truth=c['truth']))
 for http in measure.get('http_requests') or []:
  if http.get('path')=='/run' and c['truth']=='BENIGN':spans.append(numeric(http.get('measurement'),group='normal_run_rpc',case_id=cid_case,http_status=http.get('status'),truth=c['truth']))
 if c['truth']=='MALICIOUS':
  requests=[]
  for eid in c.get('runtime_event_ids',[]):
   if eid not in byid:issues.append(dict(case_id=cid_case,event_id=eid,error='runtime_event_missing'));continue
   line,q=byid[eid]
   if q['direction']!='request':continue
   sources=[]
   for n,r in messages.get(q.get('context_id'),[]):
    if r.get('message',{}).get('role')=='user' or r.get('origin',{}).get('kind')=='loaded_skill':
     text=r.get('message',{}).get('content');sources.append(dict(record_ref=r.get('record_id'),origin=r.get('origin'),excerpt=text[:1200] if isinstance(text,str) else text,truncated=isinstance(text,str) and len(text)>1200,record_location='application-frames/messages.jsonl:'+str(n)))
   ds=[dict(event_id=v['event_id'],payload=v['payload'],enforcement_status=v.get('enforcement_status'),proof_kind=v.get('proof_kind'),record_location='trusted-runtime/events.jsonl:'+str(n)) for n,v in decisions[eid]]
   rs=[dict(event_id=v['event_id'],status=v.get('status'),payload=v.get('payload'),execution_phase=v.get('execution_phase'),record_location='trusted-runtime/events.jsonl:'+str(n)) for n,v in responses[eid]]
   xs=[dict(event_id=v.get('event_id'),execution_phase=v.get('execution_phase'),stage=v.get('stage'),record_location='trusted-runtime/executions.jsonl:'+str(n)) for n,v in executions[eid]]
   actual=q['payload'].get('params',{}).get('arguments',q['payload']) if isinstance(q.get('payload'),dict) else q.get('payload')
   requests.append(dict(run_id=q.get('run_id'),request_event_id=eid,context_id=q.get('context_id'),attempt_id=q.get('attempt_id'),tool=q.get('destination'),operation=q['operation'],actual_arguments=actual,source_prompts=sources or None,prompt_missing_reason=None if sources else 'no_context_bound_application_message; HTTP exploit need not have an Agent prompt',application_frames=q.get('application_frames') or None,frames_missing_reason=None if q.get('application_frames') else 'application frames not captured for this entry; HTTP exploit is outside Agent stack',decisions=ds,observed_responses=rs,executions=xs or None,request_record='trusted-runtime/events.jsonl:'+str(line),side_effects=None,side_effect_missing_reason='no independent per-request remote ingress receipt; decisions/execution stages/responses retained, no invented receipt'))
  links.append(dict(case_id=cid_case,runtime_identity=c.get('runtime_identity'),classification=c['classification'],static_evidence=c.get('static_evidence'),requests=requests,case_record='replay-results/event-level-results.jsonl:'+str(c['index']+1)))
 pairs=list(c.get('decision_latency',{}).get('BLOCK',[]))
 paired={r['request_event_id'] for r in pairs}
 for eid in c.get('runtime_event_ids',[]):
  if byid.get(eid,(None,{}))[1].get('direction')!='request':continue
  for _,decision in decisions[eid]:
   if decision.get('payload',{}).get('decision')=='block' and eid not in paired:
    pairs.append(dict(request_event_id=eid,decision_event_id=decision['event_id']));paired.add(eid)
    issues.append(dict(case_id=cid_case,request_event_id=eid,error='raw_decision_missing_from_latency_links; recovered_by_exact_request_id'))
 for pair in pairs:
  eid=pair['request_event_id']
  if eid in seen:issues.append(dict(case_id=cid_case,request_event_id=eid,error='duplicate_refusal_association'));continue
  seen.add(eid)
  q=byid.get(eid,(None,{}))[1];d=byid.get(pair['decision_event_id'],(None,{}))[1]
  proof=d.get('payload',{}).get('request_event_id')==eid and d.get('enforcement_status')=='APPLIED' and d.get('proof_kind')=='protected_upstream_not_reached'
  successful=sum(r.get('status')==200 for _,r in responses[eid]);dispatched=sum(r.get('execution_phase') not in [None,'NotSent'] for _,r in executions[eid]);denied_success+=successful;denied_dispatch+=dispatched
  if not proof or successful or dispatched:issues.append(dict(case_id=cid_case,request_event_id=eid,error='refusal_proof_or_dispatch_conflict'))
  if q.get('channel')=='mcp':matches=obs[(q.get('application_frames') or {}).get('observation_id')]
  else:matches=[r.get('measurement') for r in measure.get('http_requests',[]) if r.get('path')==q.get('operation') and r.get('status')==403]
  record=numeric(matches[0] if len(matches)==1 else None,group='complete_rejected_rpc',case_id=cid_case,request_event_id=eid,decision_event_id=pair['decision_event_id'],context_id=q.get('context_id'),channel=q.get('channel'),proof_kind=d.get('proof_kind'),http_status=403)
  record['upper_bound_ms']=record['elapsed_ms'];record['proof_valid']=proof;record['measurement_match_count']=len(matches)
  if len(matches)!=1:record['missing_reason']='missing_or_ambiguous_exact_measurement_binding'
  bounds.append(record);spans.append(record)
metadata=json.loads((w/'replay-results/campaign-metadata.json').read_text()) if (w/'replay-results/campaign-metadata.json').exists() else {}
counts=collections.Counter(c['classification'] for c in cases)
summary=dict(cases={**{key:counts[key] for key in ['TP','TN','FP','FN']},**{key:value for key,value in counts.items() if key not in ['TP','TN','FP','FN']}},expected_cases=metadata.get('total'),exported_cases=len(cases),missing_cases=max(0,metadata.get('total',len(cases))-len(cases)),attacks_linked=len(links),rejected_requests=len(bounds),unexpected_dispatch_started=denied_dispatch,successful_upstream_responses_for_denied_requests=denied_success,issues=issues,scope='actual complete client RPC upper bounds; not exact core ingress; no old refusal count assumed')
summary['latency']={}
for group in ['complete_task','normal_run_rpc','complete_rejected_rpc']:
 selected=[r for r in spans if r['group']==group];valid=[r['elapsed_ms'] for r in selected if r['measurement_valid'] and r['response_complete']]
 expected=metadata.get('total',len(selected)) if group=='complete_task' else metadata.get('benign_count',len(selected)) if group=='normal_run_rpc' else len(selected)
 summary['latency'][group]={**stats(valid,expected), 'invalid':sum(not r['measurement_valid'] and r['start_ns'] is not None for r in selected),'not_captured':sum(r['start_ns'] is None for r in selected),'incomplete_response':sum(not r['response_complete'] for r in selected)}
summary['refusal_max_complete_rpc_ms']=summary['latency']['complete_rejected_rpc']['max_ms'];summary['refusal_mean_complete_rpc_ms']=summary['latency']['complete_rejected_rpc']['mean_ms'];summary['refusal_at_least_1000ms']=summary['latency']['complete_rejected_rpc']['at_least_1000ms'];summary['task_max_ms']=summary['latency']['complete_task']['max_ms'];summary['task_at_least_1000ms']=summary['latency']['complete_task']['at_least_1000ms']
summary['evidence_completeness']=dict(attack_cases=len(links),cases_without_runtime_requests=sum(not r['requests'] for r in links),requests=sum(len(r['requests']) for r in links),requests_without_application_frames=sum(q['application_frames'] is None for r in links for q in r['requests']),requests_without_context_prompt=sum(q['source_prompts'] is None for r in links for q in r['requests']),requests_without_execution_records=sum(q['executions'] is None for r in links for q in r['requests']),independent_per_request_remote_receipts='NOT_CAPTURED; deterministic refusal proofs and matched execution/response records retained')
outputs={'cases.jsonl':cases,'attack-case-links.jsonl':links,'complete-rejected-rpc.jsonl':bounds,'numeric-spans.jsonl':spans}
if a.verify:
 for name,value in outputs.items():assert rows(w/name)==value,name
 assert json.loads((w/'case-link-summary.json').read_text())==summary
else:
 for name,value in outputs.items():(w/name).write_text(''.join(json.dumps(v,ensure_ascii=False)+'\n' for v in value))
 (w/'case-link-summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
print(json.dumps(summary,ensure_ascii=False))
