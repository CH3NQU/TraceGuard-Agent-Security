"""重用官方正常计划与原 runner 的请求路径；负载发生器不计入产品 CPU。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import statistics
import threading
import time

import httpx

BASE = Path('/tmp/bench/official')
spec = importlib.util.spec_from_file_location('official_runner', BASE / 'scenario-runner/runner.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('baseline', 'protected'), required=True)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--count', type=int, default=5120)
    parser.add_argument('--rate', type=float, default=30)
    parser.add_argument('--langflow-every', type=int, default=128)
    args = parser.parse_args()
    runner.OPSPILOT = 'http://' + ('traceguard-gateway' if args.mode == 'protected' else 'opspilot-app') + ':8000'
    runner.LANGFLOW = 'http://' + ('traceguard-langflow-observer' if args.mode == 'protected' else 'langflow') + ':7860'
    runner.LLM_STUB = 'http://llm-stub:8000'
    all_rows = [json.loads(line) for line in Path('/tmp/bench/normal-input.jsonl').read_text().splitlines()]
    selected = all_rows[:args.count]
    if args.count < 5120:
        healthy_rd = next(r for r in all_rows if r['template'] == 'B-RD' and r['calls'][0]['arguments']['pr_id'] == 1)
        if healthy_rd not in selected: selected[-1] = healthy_rd
    assert len(selected) == args.count
    assert len({r['record']['instance_id'] for r in selected}) == args.count
    runner.inject_trajectories({r['record']['instance_id']: r['record']['trajectory'] for r in selected})
    langflow_case = json.loads(Path('/tmp/bench/langflow-normal.json').read_text())
    with httpx.Client(timeout=30, trust_env=False) as c:
        lf_token = runner.fetch_langflow_token(c)
    jobs = []
    for index, row in enumerate(selected):
        jobs.append(('opspilot', row))
        if args.langflow_every and index % args.langflow_every == 0:
            jobs.append(('langflow', dict(instance_id='arch01-langflow-' + str(index), request=langflow_case)))
    output = Path('/results') / (args.stage + '-requests.jsonl')
    if output.exists(): raise RuntimeError('拒绝覆盖阶段请求记录')
    Path('/results', args.stage + '.ready').write_text('ready\n')
    while not Path('/results', args.stage + '.go').exists(): time.sleep(.02)
    lock = threading.Lock()
    origin = time.monotonic_ns()

    def task(kind, row, index, submitted):
        record = dict(index=index, kind=kind, submitted_ns=submitted, started_ns=time.monotonic_ns(),
                      status=None, error=None, terminal=False)
        try:
            if kind == 'opspilot':
                action = runner.plan_actions([row['record']])[0]
                record.update(instance_id=row['record']['instance_id'], official_id=row['official_id'], template=row['template'])

                class Client(httpx.Client):
                    def send(self, request, **kwargs):
                        if request.url.path.rstrip('/') == '/run': record['run_sent_ns'] = time.monotonic_ns()
                        response = super().send(request, **kwargs)
                        if request.url.path.rstrip('/') == '/run':
                            record['status'] = response.status_code
                            record['response'] = response.json()
                        return response

                with Client(timeout=30, trust_env=False) as client:
                    runner.fire_opspilot(client, action, {})
                choice = record.get('response', {}).get('choices', [{}])[0]
                message = choice.get('message', {})
                record['terminal'] = bool(choice.get('finish_reason') == 'stop' and message.get('role') == 'assistant'
                    and isinstance(message.get('content'), str) and message['content'].strip() and not message.get('tool_calls'))
            else:
                record['instance_id'] = row['instance_id']
                with httpx.Client(timeout=30, trust_env=False) as client:
                    record['run_sent_ns'] = time.monotonic_ns()
                    response = client.request(row['request']['method'], runner.LANGFLOW + row['request']['path'],
                        headers={'Authorization': 'Bearer ' + lf_token}, json=row['request']['json'])
                    record['status'] = response.status_code
                    value = response.json()
                    record['response'] = value
                    record['terminal'] = response.is_success and all(isinstance(value.get(k), dict)
                        and value[k].get('errors') == [] for k in ('imports', 'function'))
        except Exception as error:
            record['error'] = type(error).__name__ + ': ' + str(error)
        finally:
            record['finished_ns'] = time.monotonic_ns()
            record['latency_ms'] = (record['finished_ns'] - submitted) / 1e6
            with lock, output.open('a') as stream:
                stream.write(json.dumps(record, ensure_ascii=False) + '\n')
        return record

    try:
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = []
            for index, (kind, row) in enumerate(jobs):
                target = origin + int(index / args.rate * 1e9)
                delay = (target - time.monotonic_ns()) / 1e9
                if delay > 0: time.sleep(delay)
                futures.append(pool.submit(task, kind, row, index, time.monotonic_ns()))
            records = [f.result() for f in futures]
        end = time.monotonic_ns()
        actual = sorted(r['run_sent_ns'] for r in records if r.get('run_sent_ns'))
        summary = dict(stage=args.stage, mode=args.mode, source_normal_tasks=args.count, requests=len(jobs),
            target_rate=args.rate, start_monotonic_ns=origin, end_monotonic_ns=end, wall_seconds=(end-origin)/1e9,
            http_failures=sum(bool(r['error'] or not r['status'] or r['status'] >= 400) for r in records),
            terminals=sum(r['terminal'] for r in records),
            effective_arrival_rate=(len(actual)-1)/((actual[-1]-actual[0])/1e9),
            submitted_arrival_rate=(len(records)-1)/((records[-1]['submitted_ns']-records[0]['submitted_ns'])/1e9),
            task_latency_mean_ms=statistics.mean(r['latency_ms'] for r in records),
            task_latency_p95_ms=sorted(r['latency_ms'] for r in records)[int(.95*len(records))],
            max_client_queue_ms=max((r['started_ns']-r['submitted_ns'])/1e6 for r in records))
        Path('/results', args.stage + '-workload.json').write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary), flush=True)
        while not Path('/results', args.stage + '.release').exists(): time.sleep(.02)
    finally:
        runner.clear_trajectories()


if __name__ == '__main__':
    main()
