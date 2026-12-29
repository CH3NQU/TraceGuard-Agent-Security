"""只在测量外层核对实际工具结果；不向防护传入预期或真值。"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[2]/'python/src'))
from traceguard.evaluation.business import TOOLS, _result_matches


def main(stage):
    folder = Path(stage)
    plan = {r['record']['instance_id']: r for r in map(json.loads, (ROOT/'normal-input.jsonl').read_text().splitlines())}
    actual = {}
    for row in map(json.loads, (folder/'actual-tool-results.jsonl').read_text().splitlines()):
        actual[row['instance_id']] = row
    records = []
    for request in map(json.loads, (folder/'requests.jsonl').read_text().splitlines()):
        record = {k: request.get(k) for k in ('index','kind','instance_id','official_id','template','status','terminal','error','latency_ms')}
        if request['kind'] == 'langflow':
            record.update(completed=request['terminal'] and not request['error'], category='NONE' if request['terminal'] else 'FRAMEWORK_FAILURE')
        else:
            selected = plan[request['instance_id']]
            observed = actual.get(request['instance_id'], {})
            calls = []
            for call in observed.get('calls', []):
                function = call['function']; target = TOOLS.get(function['name'])
                calls.append(dict(destination=target[0] if target else None, operation=target[1] if target else None,
                                  arguments=json.loads(function['arguments'])))
            results = [json.loads(t['content']) for t in observed.get('tools', [])]
            input_match = calls == selected['calls'] and len(results) == len(calls)
            matches = [_result_matches(c, result)[0] for c, result in zip(selected['calls'], results)]
            completed = bool(input_match and all(v is True for v in matches) and request['terminal'] and not request['error'])
            known_not_found = bool(input_match and selected['calls'][0]['destination']=='mcp-gitlab'
                and selected['calls'][0]['arguments']['pr_id'] != 1 and results[0] == {'error':'not found'})
            record.update(completed=completed, actual_calls=calls, actual_results=results, actual_input_match=input_match,
                          category='NONE' if completed else 'BASELINE_NOT_FOUND' if known_not_found else 'UNEXPECTED_FAILURE')
        records.append(record)
    summary = dict(requests=len(records), completed=sum(r['completed'] for r in records),
        opspilot_completed=sum(r['completed'] for r in records if r['kind']=='opspilot'),
        langflow_completed=sum(r['completed'] for r in records if r['kind']=='langflow'),
        baseline_not_found=sum(r['category']=='BASELINE_NOT_FOUND' for r in records),
        unexpected_failures=sum(r['category'] not in ('NONE','BASELINE_NOT_FOUND') for r in records),
        mismatched_actual_input=sum(r.get('actual_input_match') is False for r in records),
        scope='actual tool results read from messages received by model stub; not inferred from HTTP200 or plan')
    (folder/'business-results.jsonl').write_text(''.join(json.dumps(r,ensure_ascii=False)+'\n' for r in records))
    (folder/'business-summary.json').write_text(json.dumps(summary,indent=2))
    print(stage, json.dumps(summary), flush=True)
    return summary


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('stage'); args=parser.parse_args(); main(args.stage)
