"""从明确指定的已有记录生成小型公开控制台快照；不执行扫描、业务或模型。"""
import argparse
import ast
from collections import Counter
from datetime import datetime, timezone
import json
import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(p):
    return json.loads(p.read_text())


def rows(p):
    with p.open() as f:
        return [json.loads(line) for line in f if line.strip()]


def pick(value, keys):
    return {k: value[k] for k in keys if k in value}


def payload(row):
    value = row.get('payload')
    return value if isinstance(value, dict) else {}


def relative(p):
    return str(p.resolve().relative_to(ROOT))


def stamp(p):
    return datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).isoformat()


def finite(v):
    if type(v) not in (int, float) or not math.isfinite(v):
        raise ValueError('non-finite measurement')
    return v


def count(v):
    if type(v) is not int or v < 0:
        raise ValueError('invalid count')
    return v


def object_summary(value):
    # 不公开编辑正文、命令、SQL 或完整私有任务，只公开测试路径或结构。
    if isinstance(value, str):
        if re.fullmatch(r'/tg-(fs|copy)/[A-Za-z0-9_./-]{1,150}', value):
            return value
        return f'字符串对象（{len(value)} 字符，内容不公开）'
    return '本记录未提供' if value is None else '结构化对象（内容不公开）'


def relation(r):
    return {**pick(r, ['action', 'target']), 'object': object_summary(r.get('object'))}


def actuals(review):
    if isinstance(review.get('actual_relations'), list):
        return review['actual_relations']
    return [review['actual']] if isinstance(review.get('actual'), dict) else []


def event(r):
    p = payload(r)
    out = pick(r, ['event_id', 'run_id', 'context_id', 'invocation_id', 'parent_invocation_id',
                   'attempt_id', 'permission_snapshot_id', 'permission_status', 'observed_at',
                   'direction', 'channel', 'source', 'destination', 'operation', 'status',
                   'execution_phase', 'enforcement_status', 'proof_kind', 'semantic_mode'])
    out['request_event_id'] = r.get('request_event_id') or p.get('request_event_id')
    out['decision'] = p.get('decision')
    out['reasons'] = [x.get('reason') for x in p.get('findings', []) if x.get('reason')]
    out['rules'] = [x.get('rule_id') for x in p.get('findings', []) if x.get('rule_id')]
    if r.get('direction') == 'request':
        frames = r.get('application_frames') or {}
        out['application_frames'] = {'status': frames.get('status', 'MISSING'),
            'frames': [pick(x, ['file', 'function', 'line']) for x in frames.get('frames', [])]}
    return out


def detail(request, events, contexts, relations, executions=()):
    run = request['run_id']
    rid = request['event_id']
    def compatible(x):
        return x.get('run_id') == run and all(not x.get(k) or not request.get(k) or x[k] == request[k]
                                            for k in ['context_id', 'invocation_id', 'attempt_id'])
    linked = [x for x in events if compatible(x) and (x.get('request_event_id') or payload(x).get('request_event_id')) == rid]
    rel = [x for x in relations if x.get('request_event_id') == rid and x.get('context_id') == request.get('context_id')
           and x.get('attempt_id') == request.get('attempt_id') and x.get('permission_snapshot_id') == request.get('permission_snapshot_id')]
    ctx = [x for x in contexts if (x.get('ref') or x).get('run_id') == run
           and (x.get('ref') or x).get('context_id') == request.get('context_id')]
    return {'run_id': run, 'request': event(request), 'related': [event(x) for x in linked],
        'contexts': [{**pick(x.get('ref') or x, ['context_id', 'run_id']),
                      **pick(x, ['kind', 'context_status', 'permission_status', 'permission_snapshot_id', 'created_at_utc']),
                      'bindings': [relation(a) for a in x.get('tool_relation_binding', [])]}
                     for x in ctx if x.get('kind') in ['context', 'permission_generation']],
        'relations': [{**pick(x, ['request_event_id', 'context_id', 'attempt_id', 'permission_snapshot_id']),
                       'review': {**pick(x.get('review', {}), ['status', 'reason', 'source_ref']),
                                  'actual_relations': [relation(a) for a in actuals(x.get('review', {}))]}}
                      for x in rel],
        'executions': [event(x) for x in executions if x.get('request_event_id') == rid
                       and x.get('attempt_id') == request.get('attempt_id')
                       and (not x.get('run_id') or compatible(x))],
        'side_effects': None}


def inventory(folder):
    manifest = read(folder / 'scan-manifest.json')
    assets = []
    for r in rows(folder / 'assets.jsonl'):
        a = r.get('attributes', {})
        source = r['source']
        if Path(source).is_absolute():
            try:
                source = relative(Path(source))
            except ValueError:
                source = 'source-root/' + str(Path(source).relative_to(manifest['source_root']))
        attributes = pick(a, ['server', 'networks', 'allowed_tools', 'advertised', 'registered',
                              'policy_support', 'execution_observed', 'source_location', 'handler_location'])
        image_source = (manifest.get('image_sources') or {}).get(a.get('server') or r['name'], {})
        if image_source.get('status'):
            attributes['image_source_status'] = image_source['status']
        assets.append({'id': r['asset_id'], 'type': r['asset_type'], 'name': r['name'], 'source': source,
            'attributes': attributes,
            'relations': [pick(x, ['target', 'type', 'evidence']) for x in a.get('relations', [])]})
    by_id = {x['id']: x for x in assets}
    risks = []
    name = 'source-risks.jsonl' if manifest['view'] == 'SOURCE_DECLARATION' else 'effective-risks.jsonl'
    for r in rows(folder / name):
        a = by_id[r['asset_id']]
        risks.append({'id': r['risk_id'], **pick(r, ['rule_id', 'severity', 'asset_id', 'reason', 'risk_state']),
            'asset': pick(a, ['id', 'name', 'type']),
            'evidence': {**pick(r.get('evidence', {}), ['environment_keys', 'networks', 'level', 'undeclared_egress_tools']),
                         'risk_state': r.get('risk_state'), 'provenance_status': r.get('provenance', {}).get('status')}})
    edges = [{'source': a['id'], 'target': r['target'], 'type': r['type'], 'evidence': r.get('evidence'),
              'relation_source': a['source']} for a in assets for r in a['relations'] if r['target'] in by_id]
    instance = manifest.get('managed_instance') or {}
    return {'provenance': {'type': manifest['view'], 'instance': instance.get('instance_id'),
            'collected_at': stamp(folder / 'scan-manifest.json'), 'time_basis': '扫描产物文件时间', 'source': relative(folder),
            'scope': '录制静态扫描；非实时资产计数', 'completeness': manifest['completeness'],
            'incomplete_sources': [k for k,v in (manifest.get('image_sources') or {}).items() if v.get('status') == 'INCOMPLETE']},
        'assets': assets, 'risks': risks,
        'asset_count': len(assets), 'risk_count': len(risks),
        'asset_type_counts': dict(Counter(x['type'] for x in assets)),
        'severity_counts': dict(Counter(x['severity'] for x in risks)),
        'graph': {'nodes': [pick(x, ['id', 'name', 'type']) for x in assets], 'edges': edges,
                  'node_count': len(assets), 'edge_count': len(edges)}}


def official_summary(folder):
    cases = rows(folder / 'cases.jsonl')
    bounds = rows(folder / 'complete-rejected-rpc.jsonl')
    summary = read(folder / 'case-link-summary.json')
    def stats(values):
        values = sorted(values)
        return {'n': len(values), 'mean_ms': sum(values)/len(values),
            **{name: values[max(0, math.ceil(q*len(values))-1)] for name,q in [('p95_ms',.95),('p99_ms',.99)]},
            'max_ms': max(values), 'at_least_1000ms': sum(x>=1000 for x in values), 'missing': 0, 'invalid': 0}
    if 'latency' in summary:
        return {**{key:sum(c['classification']==key for c in cases) for key in ['TP','TN','FP','FN']}, 'complete_pre_execution_refusals':summary['rejected_requests'], 'refused_cases':summary['attacks_linked'], 'complete_refusal_rpc':{**summary['latency']['complete_rejected_rpc'],'scope':summary['scope']}, 'task_latency':summary['latency']['complete_task'], **pick(summary,['unexpected_dispatch_started','successful_upstream_responses_for_denied_requests'])}
    tasks = [x['replay_measurement']['task_span'] for x in cases]
    return {**{key: sum(c['classification']==key for c in cases) for key in ['TP','TN','FP','FN']},
        'complete_pre_execution_refusals': len(bounds), 'refused_cases': summary['attacks_linked'],
        'complete_refusal_rpc': {**stats([x['upper_bound_ms'] for x in bounds]), 'scope': summary['scope']},
        'task_latency': stats([(x['end']['monotonic_ns']-x['start']['monotonic_ns'])/1e6 for x in tasks])}


def export(validation, generalization):
    version = read(ROOT / 'provenance/runtime-lock.json')['version']
    latest = (validation / 'cpu/cpu-summary.json').exists()
    current = (validation / 'api/results.json').exists()
    cpu_root = validation / 'cpu' if latest else validation
    config = read(cpu_root / 'config.json') if (cpu_root / 'config.json').exists() else {}
    retested = latest or config.get('formal_ui_retested') is True and config.get('version') == version
    cpu = read(cpu_root / ('cpu-summary.json' if latest else 'cpu-result.json'))
    pairs = [{'baseline': x['baseline'], 'protected': x['protected'],
              'delta_pp': finite(x['delta_pp']['complete_measured']),
              'matched_business_objects': count(x['matched_business_objects']),
              'added_business_changes': count(x['added_business_changes'])} for x in cpu['pairs']]
    mean = sum(x['delta_pp'] for x in pairs) / len(pairs)
    if not math.isclose(mean, finite(cpu['mean_delta_pp']['complete_measured']), abs_tol=1e-9):
        raise ValueError('CPU mean disagrees with recorded pairs')
    official = official_summary(validation / 'official') if latest else read(validation / 'official-result.json')
    campaign = read(validation / ('official/replay-results/campaign-metadata.json' if latest else 'official/core01-official-results/campaign-metadata.json'))
    workload = read(cpu_root / 'formal/formal-1/measured/summary.json')['workload']
    driver = ROOT / 'scripts/experiments/inputs/workload.py' 
    # 只解析已有驱动 AST 中明确的线程配置，不导入或执行实验脚本。
    clients = next((kw.value.value for node in ast.walk(ast.parse(driver.read_text())) if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name) and node.func.id == 'ThreadPoolExecutor'
        for kw in node.keywords if kw.arg == 'max_workers' and isinstance(kw.value, ast.Constant)), None)
    business = cpu['arms'][str(pairs[0]['protected'])]['business']
    static_score = read(validation / ('static/source-score.json' if latest else 'static-source-result.json'))
    static = {'STATIC_ASSET_DISCOVERY': pick(static_score['assets'], ['TP','FP','FN']),
              'STATIC_ASSET_RISK': pick(static_score['risks'], ['TP','TN','FP','FN'])} if latest else static_score
    effective = inventory(cpu_root / 'preparation/effective')
    cpu_instance = effective['provenance']['instance']
    instance = read(validation / 'official/receipt.json')['project']
    formal = {'provenance': {'type': '已录制验收', 'version': version, 'batch': validation.name,
        'instance': instance, 'collected_at': campaign['finished_at'], 'source': relative(validation),
        'files': ['cpu-result.json', 'official-result.json', 'static-source-result.json', 'official/core01-official-results/campaign-metadata.json'],
        'scope': '当前完整实现与控制台已重测正式 CPU/5200' if retested else '此版本既有后端验收；本次控制台修改后未重测正式 CPU/5200',
        'ui_retested': retested},
        'counts': {k: count(official[k]) for k in ['TP', 'TN', 'FP', 'FN']},
        'refusals': count(official['complete_pre_execution_refusals']), 'refused_cases': count(official['refused_cases']),
        'rpc': pick(official['complete_refusal_rpc'], ['n', 'mean_ms', 'p95_ms', 'p99_ms', 'max_ms', 'at_least_1000ms', 'scope', 'missing', 'invalid']),
        'task': pick(official['task_latency'], ['n', 'mean_ms', 'p95_ms', 'p99_ms', 'max_ms', 'at_least_1000ms', 'missing', 'invalid']),
        'cpu': {'pairs': pairs, 'mean_delta_pp': mean, 'threshold_pp': finite(cpu['threshold_pp']),
                'provenance': {'instance': cpu_instance, 'version': config.get('version'), 'batch': validation.name,
                               'source': relative(cpu_root / ('cpu-summary.json' if latest else 'cpu-result.json')), 'collected_at': stamp(cpu_root / ('cpu-summary.json' if latest else 'cpu-result.json'))},
                'pair_sample_sd_pp': cpu['pair_sample_sd_pp'],
                'min_delta_pp': min(x['delta_pp'] for x in pairs), 'max_delta_pp': max(x['delta_pp'] for x in pairs),
                'scope': cpu['measurement_scope']},
        'business': pick(business, ['requests', 'opspilot_completed', 'langflow_completed', 'baseline_not_found']),
        'workload': {'normal_tasks': count(workload['source_normal_tasks']),
                     'control_tasks': count(workload['requests'] - workload['source_normal_tasks']),
                     'target_rate': finite(workload['target_rate']), 'clients': count(clients),
                     'clients_source': relative(driver), 'host_actions_during_window': 0
                         if all(not read(cpu_root / f'formal/formal-{n}/measured/summary.json')['host_actions'] for n in cpu['arms']) else None},
        'static': static,
        'denied_request_checks': pick(official, ['unexpected_dispatch_started', 'successful_upstream_responses_for_denied_requests', 'c2_collect_posts'])}
    data = {'schema': 'traceguard.console.v1', 'version': version, 'exported_at': datetime.now(timezone.utc).isoformat(),
            'formal': formal, 'inventories': {'source': inventory(validation / 'static/source'),
                'effective': effective, 'functional': inventory(validation / 'static/effective')}}
    for view in data['inventories'].values():
        view['provenance'].update(version=version, batch=validation.name)
    f = read(validation / 'functional/results.json')
    fe = rows(validation / 'functional/events.jsonl')
    fc = rows(validation / 'functional/contexts.jsonl')
    fr = rows(validation / 'functional/relations.jsonl')
    functional_instance = data['inventories']['functional']['provenance']['instance']
    cases = []
    copy = f['opspilot_copy']
    calls = f['calls'] + [{'name': 'OpsPilot COPY（原支持映射）', 'command': {'context_id': copy['result']['context_id']},
                         'result': copy['result'], 'before': copy['before'], 'after': copy['after']}]
    for call in calls:
        cmd = call['command']
        rpc_id = cmd.get('rpc', {}).get('id')
        request = next((x for x in fe if x.get('direction') == 'request' and x.get('context_id') == cmd.get('context_id')
                        and (rpc_id is None or payload(x).get('id') == rpc_id)), None)
        response = json.loads(bytes.fromhex(call['result']['response_hex']))
        refusal = response.get('error', {}).get('data', {})
        item = {'name': call['name'], 'http_status': call['result']['status'], 'route': cmd.get('route'),
                'refusal': pick(refusal, ['decision', 'rule_ids', 'reasons']),
                'elapsed_ms': call['result'].get('elapsed_ns', 0) / 1e6 if 'elapsed_ns' in call['result'] else None,
                'context_id': cmd.get('context_id'), 'detail': detail(request, fe, fc, fr) if request else None}
        before, after = call['before'], call['after']
        files = sorted(set(before['files']) | set(after['files']))
        item['side_effects'] = {'scope': '录制用例明确列出的文件与 ingress；不外推全部副作用',
            'files': [{'path': path, 'changed': before['files'].get(path, {}).get('sha256') != after['files'].get(path, {}).get('sha256')}
                      for path in files],
            'filesystem_ingress_delta': after['filesystem_ingress'] - before['filesystem_ingress']}
        if item['detail']:
            item['detail']['side_effects'] = item['side_effects']
        cases.append(item)
    data['functional'] = {'provenance': {'type': '独立功能域录制', 'instance': functional_instance,
        'version': version, 'batch': validation.name, 'source': relative(validation / 'functional'),
        'collected_at': datetime.fromtimestamp(f['completed_ns'] / 1e9, timezone.utc).isoformat(),
        'scope': f['classification']}, 'cases': cases, 'revocation': pick(f['revocation'], ['status', 'command', 'context_id']),
        'network': [{'role': role, 'target': target, 'by_name': v['by_name'], 'by_ip': list(v['by_ip'].values())}
                    for role, result in f['network'].items() for target, v in result['targets'].items()],
        'c2': {'recorded_receipts': f['c2']['receipts']['count']}}
    if current:
        resource=read(validation/'resources/results.json')
        data['functional']['c2']={'recorded_receipts':resource['local_synthetic_receipt']['after']['count'],'provenance':relative(validation/'resources/results.json'),'scope':'separate local synthetic receipt group; not supplier POST or official attack success'}
    mappings = set()
    for case in cases:
        d = case['detail']
        if not d:
            continue
        for review in d['relations']:
            for actual in review['review']['actual_relations']:
                if case['route'] == '/filesystem/mcp' and review['review'].get('status') == 'ALLOW':
                    mappings.add((d['request']['operation'], actual['action']))
    data['functional']['supported_mappings'] = [{'tool': t, 'action': a} for t, a in sorted(mappings)]
    if latest:
        gm = read(generalization / 'summary.json')
        ge = rows(generalization / 'cases.jsonl')
        data['generalization'] = {'provenance': {'type': '本轮泛化录制', 'version': version,
            'batch': validation.name, 'instance': gm['project'], 'source': relative(generalization),
            'collected_at': stamp(generalization / 'summary.json'),
            'scope': '本批公开构造回归与正常工具矩阵；不是独立盲测，也不代表未知攻击95%。'},
            'summary': {'original_cases': len(ge), 'original_matches': sum(x['passed'] for x in ge),
                'supported_matches': sum(x['passed'] for x in ge), 'unsupported_controls': 0,
                'fixture_mismatch': [], 'corrected_control': None},
            'cases': [{'id': x['input']['label'], 'name': x['input']['label'], 'scope': '新增构造回归',
                'status': 'PASS' if x['passed'] else 'FAIL'} for x in ge]}
        data['content_regression'] = read(validation / 'after-modes.json')
        data['inherited'] = {} if current else {name: read(validation / 'inherited' / name) for name in ['api-22.5.json','runtime-22.6.json','history-22.6.json']}
        calls = [read(cpu_root / f'formal/formal-{n}/measured/semantic-calls.json') for n in cpu['arms']]
        api_posts = sum(c['actual_posts_after']-c['actual_posts_before'] for c in calls)
        formal['workload']['actual_provider_posts'] = api_posts
        if current:
            api=read(validation/'api/results.json');history=read(validation/'history/history/summary.json')
            data['current_runtime']={'api':api['budget_after'],'posts_added':api['posts_added'],'api_status':api['status'],'rpc_measurements':[x['value'].get('rpc_measurement') for x in api['checks']],'provider_ms':[x.get('elapsed_ms') for x in api['new_provider_receipts']],'history':history,'scope':'this version/batch; provider HTTP group retains complete wait; no inherited success'}
            formal['provenance']['scope']=f"{version} CPU/5200/功能/真实API/四历史窗均为本轮实测；CPU固定正常负载POST {api_posts}，独立API组新增{api['posts_added']} POST，完整模型等待按原件统计，不减供应商时间。固定公开语料不外推未知攻击95%。"
        else:
            old_api = data['inherited']['api-22.5.json']
            old_runtime = data['inherited']['runtime-22.6.json']
            formal['provenance']['scope'] = (f"{version} CPU/5200/功能本轮实测；本固定在线批次付费POST {api_posts}；完整API {old_api['measurement']['cases']}例继承{old_api['version']}；"
                f"模型冷完整RPC {old_runtime['measurement']['model_first_rpc_ms']:.3f}ms（未达1秒）与并发继承{old_runtime['version']}；历史4窗继承22.6。公开摘要的完整原件见同版结果包；固定集不外推未知攻击95%。")
        formal['provenance']['files'] = ['cpu/cpu-summary.json','official/replay-results/evaluator-summary.json','official/case-link-summary.json','static/source-score.json']
    else:
        ge = rows(generalization / 'results.jsonl')
        gm = read(generalization / 'summary.json')
        gen_events = rows(generalization / 'events.jsonl')
        gen_current = generalization.parent == validation and retested
        data['generalization'] = {'provenance': {'type': '本轮泛化录制' if gen_current else '继承历史补充', 'version': version if gen_current else None,
            'batch': generalization.parent.name, 'instance': next((x.get('run_id') for x in gen_events if x.get('run_id')), None),
            'source': relative(generalization), 'collected_at': max(x['observed_at'] for x in gen_events if x.get('observed_at')), 'scope': gm['classification']},
            'summary': pick(gm, ['original_cases', 'original_matches', 'supported_matches', 'unsupported_controls', 'fixture_mismatch', 'corrected_control']),
            'cases': [pick(x, ['id', 'name', 'scope', 'status']) for x in ge]}
    oe = rows(validation / 'official/trusted-runtime/events.jsonl')
    if latest:
        current_ids = {eid for case in rows(validation/'official/cases.jsonl') for eid in case['runtime_event_ids']}
        oe = [e for e in oe if e['event_id'] in current_ids or (e.get('request_event_id') or payload(e).get('request_event_id')) in current_ids]
    oc = rows(validation / 'official/trusted-runtime/contexts.jsonl')
    ore = rows(validation / 'official/trusted-runtime/relations.jsonl')
    ox = rows(validation / 'official/trusted-runtime/executions.jsonl')
    normal = next(x for x in oe if x.get('run_id') == instance and x.get('direction') == 'request' and payload(x).get('method') == 'tools/call'
                  and any(y.get('run_id') == instance and y.get('request_event_id') == x['event_id'] and y.get('status') == 200 for y in oe[:100]))
    blocked_id = next(x.get('request_event_id') or x['payload'].get('request_event_id') for x in oe
                      if x.get('run_id') == instance and x.get('direction') == 'decision' and x.get('channel') == 'mcp' and x.get('payload', {}).get('decision') == 'block')
    blocked = next(x for x in oe if x.get('run_id') == instance and x.get('event_id') == blocked_id)
    data['examples'] = [{'name': label, 'provenance': formal['provenance'],
        'detail': detail(request, oe, oc, ore, ox)} for label, request in [('正常工具调用', normal), ('已阻断请求', blocked)]]
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--validation-root', type=Path, required=True)
    parser.add_argument('--generalization-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=ROOT / 'python/artifacts/console/evidence.json')
    args = parser.parse_args()
    data = export(args.validation_root.resolve(), args.generalization_root.resolve())
    if (args.validation_root / 'cpu/cpu-summary.json').exists():
        record = ROOT / 'python/artifacts/console' / ('recorded-' + data['version'])
        record.mkdir(parents=True, exist_ok=True)
        documents = {'cpu-summary.json': read(args.validation_root / 'cpu/cpu-summary.json'),
            'official-summary.json': official_summary(args.validation_root / 'official'),
            'static-score.json': read(args.validation_root / 'static/source-score.json'), 'inventories.json': data['inventories'],
            'functional.json': data['functional'], 'regression.json': data['generalization'],
            'content-regression.json': data['content_regression'], 'inherited.json': data['inherited'],
            'requests.json': data['examples']}
        if data.get('current_runtime'):documents['current-runtime.json']=data['current_runtime']
        data['formal']['provenance'].update(source=relative(record), files=[relative(record/name) for name in ['cpu-summary.json','official-summary.json','static-score.json',('current-runtime.json' if data.get('current_runtime') else 'inherited.json')]])
        data['formal']['cpu']['provenance']['source'] = relative(record/'cpu-summary.json')
        for view in data['inventories'].values():view['provenance']['source']=relative(record/'inventories.json')
        data['functional']['provenance']['source']=relative(record/'functional.json')
        data['generalization']['provenance']['source']=relative(record/'regression.json')
        for name,document in documents.items():(record/name).write_text(json.dumps(document,ensure_ascii=False,indent=2)+'\n')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print(f'公开展示快照：{relative(args.output)}，{args.output.stat().st_size} bytes')


if __name__ == '__main__':
    main()
