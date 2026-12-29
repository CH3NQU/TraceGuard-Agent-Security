"""TraceGuard受管运行器的显式Host快照/公告采集；不启停服务、不执行工具。"""
import argparse
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import resource
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid

sys.dont_write_bytecode = True
import native_docker as docker
from mcp_metadata import read_mcp_metadata


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError('HOST_INSTANCE_INVALID：'+reason)


def read_local(root, relative):
    if relative.startswith('.local/'):
        base = docker.selected_state(root)
        require(base.is_relative_to(root/'.local'), 'STATE_PATH_ESCAPED')
        path = (base/relative.removeprefix('.local/')).resolve()
    else:
        path = (root/relative).resolve()
    require(path.is_relative_to(root) and path.is_file(), 'INSTANCE_FILE_MISSING_OR_ESCAPED')
    return path.read_bytes()


@contextmanager
def private_backend():
    # Keep original backend source unchanged; transient native stderr stays private.
    old = docker.ROOT
    with tempfile.TemporaryDirectory(prefix='traceguard-host-private-') as folder:
        docker.ROOT = Path(folder)
        try:
            yield
        finally:
            docker.ROOT = old


def inspect_instance(product, api):
    """只查询结构化状态明确拥有的对象；名称不参与角色判定。"""
    root = Path(product).resolve()
    state_raw = read_local(root, '.local/instance.json')
    compose_raw = read_local(root, '.local/compose.json')
    state, compose = json.loads(state_raw), json.loads(compose_raw)
    require(isinstance(state, dict) and state.get('mode') == 'LOCAL_REPRODUCTION', 'UNSUPPORTED_RUNNER')
    project = state.get('project')
    require(isinstance(project, str) and bool(project), 'PROJECT')
    engine = api.get('/info')['ID']
    require(engine == docker.bound_engine_id(), 'ENGINE_MISMATCH')
    require(isinstance(compose.get('services'), dict) and isinstance(state.get('containers'), list)
            and isinstance(state.get('owned_helpers'), list), 'STATE_SHAPE')

    def container(cid):
        require(isinstance(cid, str) and len(cid) == 64 and all(c in '0123456789abcdef' for c in cid), 'CONTAINER_ID')
        raw = api._call('GET', '/containers/'+cid+'/json', allow_missing=True)
        if raw is None:
            return None
        value = json.loads(raw)
        require(value.get('Id') == cid, 'CONTAINER_IDENTITY')
        return value

    actual, services = {}, {}
    for cid in dict.fromkeys(state['containers']):
        c = container(cid)
        require(c is not None, 'COMPOSE_CONTAINER_MISSING')
        labels = c['Config'].get('Labels') or {}
        name = labels.get('com.docker.compose.service')
        require(labels.get('com.docker.compose.project') == project and name in compose['services']
                and name not in services and c['Image'] == compose['services'][name].get('image'), 'COMPOSE_OWNERSHIP_OR_IMAGE')
        require(type(c['State'].get('Running')) is bool, 'CONTAINER_STATE')
        actual[name] = c
        services[name] = {'container_id': cid, 'image_id': c['Image'],
                          'runtime_state': 'RUNNING' if c['State']['Running'] else 'STOPPED',
                          'role': 'COMPOSE_SERVICE'}
    require(set(services) == set(compose['services']), 'COMPOSE_SET_INCOMPLETE')
    require(all(n in services for n in ['traceguard-collector', 'probe', 'client']), 'RUNNER_SERVICE_ROLES')
    services['probe']['role'] = 'TRUSTED_HOST_PROBE'
    services['client']['role'] = 'DEPLOYMENT_CLIENT_HELPER'
    config_raw = read_local(root, '.local/assembly/config/collector.json')
    loaded = api.archive(services['traceguard-collector']['container_id'], '/etc/traceguard/collector.json')
    require(loaded == config_raw, 'LOADED_COLLECTOR_CONFIG_CONFLICT')
    config = json.loads(config_raw)
    require(config.get('run_id') == project and isinstance(config.get('routes'), dict)
            and bool(config['routes']), 'COLLECTOR_RUN_OR_ROUTES')
    routes = []
    for route, mapping in sorted(config['routes'].items()):
        require(isinstance(route, str) and route.startswith('/') and isinstance(mapping, dict), 'ROUTE')
        upstream = urlsplit(mapping.get('upstream', ''))
        server = upstream.hostname
        require(upstream.scheme == 'http' and not upstream.username and not upstream.password
                and server in services and isinstance(mapping.get('destination'), str), 'ROUTE_BINDING')
        routes.append({'server': server, 'route': route, 'destination': mapping['destination'],
                       'upstream': mapping['upstream'], **{k: services[server][k] for k in ['container_id', 'image_id']}})
    access, helper_rows = [], []
    cid = state.get('toolnode')
    if cid is not None:
        item = {'role_field': 'toolnode', 'container_id': cid, 'verification': 'UNKNOWN',
                'execution_mode': 'PREDETERMINED_TOOLCALL', 'executed_this_scan': False}
        if not isinstance(cid, str) or cid not in state['owned_helpers'] or cid in state['containers']:
            item['issue'] = 'ROLE_NOT_OWNED_HELPER'
        else:
            c = container(cid)
            if c is None:
                item['issue'] = 'MANAGED_CONTAINER_MISSING'
            else:
                item.update(image_id=c['Image'], runtime_state='RUNNING' if c['State']['Running'] else 'STOPPED')
                expected_net = compose.get('networks', {}).get('opspilot-net', {}).get('name')
                owner_ok = ((c['Config'].get('Labels') or {}).get('traceguard.instance') == project
                            and c['Image'] == compose['services']['client']['image']
                            and not c.get('Mounts') and not c.get('HostConfig', {}).get('Privileged')
                            and expected_net and set(c['NetworkSettings']['Networks']) == {expected_net})
                if not owner_ok:
                    item['issue'] = 'MANAGED_OWNERSHIP_OR_CONTRACT_CONFLICT'
                else:
                    sources = []
                    for remote, expected in [('/tmp/traceguard-tool-client.py', 'adapters/toolnode_agent.py'),
                                             ('/tmp/traceguard-toolnode/langgraph_adapter.py', 'adapters/langgraph_adapter.py')]:
                        wanted = read_local(root, expected)
                        observed = api.archive(cid, remote)
                        sources.append({'product_path': expected, 'container_path': remote,
                                        'expected_sha256': sha(wanted),
                                        'observed_sha256': sha(observed) if observed is not None else None,
                                        'equal': observed == wanted})
                    item['sources'] = sources
                    item['verification'] = 'VERIFIED' if all(s['equal'] for s in sources) else 'SOURCE_CONFLICT'
                    if item['verification'] != 'VERIFIED':
                        item['issue'] = 'ENTRY_OR_ADAPTER_CONFLICT'
        access.append(item)
    for helper in dict.fromkeys(state['owned_helpers']):
        helper_rows.append({'container_id': helper,
                            'role': 'MANAGED_ACCESS_CANDIDATE' if helper == cid else 'RUNNER_OWNED_HELPER_NOT_AGENT'})
    snapshot = {'schema': 'traceguard.host-instance.v1', 'runner_contract': 'TRACEGUARD_LOCAL',
                'product': str(root), 'engine_id': engine, 'instance_id': project, 'run_id': config['run_id'],
                'state_sha256': sha(state_raw), 'compose_sha256': sha(compose_raw),
                'collector_config_sha256': sha(config_raw), 'services': services,
                'routes': routes, 'owned_helpers': helper_rows, 'managed_access_instances': access,
                'historical_execution': 'NOT_INFERRED_FROM_EXISTENCE', 'executed_this_scan': False}
    return snapshot


def managed_assets(snapshot):
    assets = {}
    for row in snapshot['managed_access_instances']:
        if row['verification'] != 'VERIFIED':
            continue
        aid = f"access-instance:{snapshot['instance_id']}:{row['container_id']}"
        assets[aid] = {'asset_id': aid, 'asset_type': 'managed_agent_access_instance',
                       'name': row['container_id'], 'source': 'runner:instance.json#'+row['role_field'],
                       'attributes': {**row, 'instance_id': snapshot['instance_id'], 'run_id': snapshot['run_id'],
                                      'engine_id': snapshot['engine_id'], 'runner_contract': snapshot['runner_contract'],
                                      'framework': 'LangGraph ToolNode', 'role': 'TOOL_CLIENT',
                                      'autonomous_model_agent': False,
                                      'policy_support': 'NOT_GRANTED_BY_DISCOVERY', 'relations': []}}
    return [assets[k] for k in sorted(assets)]


# Runs in the existing trusted probe, only to the existing Collector endpoint.
PROTOCOL_READER = r'''
import json,sys,time,urllib.request,urllib.error
c=json.loads(sys.argv[1]);o=urllib.request.build_opener(urllib.request.ProxyHandler({}));rows=[]
def collect():
 for r in c['routes']:
  for method in ['initialize','tools/list']:
   cursor=None;seen=set()
   for page in range(100):
    params={'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'traceguard-host-inventory','version':'1'}} if method=='initialize' else ({} if cursor is None else {'cursor':cursor})
    rpc={'jsonrpc':'2.0','id':c['collection_id']+':'+r['server']+':'+method+':'+str(page),'method':method,'params':params}
    row={'server':r['server'],'route':r['route'],'method':method,'request':rpc,'request_cursor':cursor,'started_ns':time.time_ns()};rows.append(row)
    request=urllib.request.Request(c['collector']+r['route'],data=json.dumps(rpc).encode(),headers={'Content-Type':'application/json','X-Trace-Id':c['context_id']})
    try:
     with o.open(request,timeout=20) as response:status=response.status;body=response.read()
    except urllib.error.HTTPError as e:status=e.code;body=e.read()
    except (OSError,TimeoutError) as e:row['transport_error']=type(e).__name__;return 'TRANSPORT_FAILED'
    row.update(status=status,raw_response_hex=body.hex(),finished_ns=time.time_ns())
    if not 200<=status<300:return 'HTTP_FAILED'
    try:value=json.loads(body)
    except ValueError:return 'INVALID_JSON'
    if not isinstance(value,dict) or 'error' in value or not isinstance(value.get('result'),dict):return 'RPC_FAILED'
    if method=='initialize':break
    cursor=value['result'].get('nextCursor')
    if cursor is None:break
    if not isinstance(cursor,str) or not cursor or cursor in seen:return 'PAGINATION_CONFLICT'
    seen.add(cursor)
   else:return 'PAGINATION_INCOMPLETE'
 return 'COLLECTED'
status=collect();print(json.dumps({'status':status,'rows':rows}))
'''


def write_json(path, value, private=False):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    if private:
        path.chmod(0o600)


def collect(product, output, api):
    output = Path(output)
    require(not output.exists(), 'OUTPUT_EXISTS')
    snapshot = inspect_instance(product, api)
    required = {'traceguard-collector', 'probe', 'client', 'opspilot-app', 'traceguard-gateway', 'llm-stub'}
    required.update(r['server'] for r in snapshot['routes'])
    require(all(snapshot['services'][n]['runtime_state'] == 'RUNNING' for n in required),
            'INSTANCE_STOPPED：请先在所选产品运行 python3 scripts/traceguard.py up；采集完成后由操作者运行 stop')
    root = Path(product).resolve()
    probe = snapshot['services']['probe']['container_id']
    host_source = api.archive(probe, '/tmp/traceguard-host.py')
    require(host_source == read_local(root, 'adapters/trusted_host.py'), 'TRUSTED_HOST_ENTRY_CONFLICT')
    config = json.loads(read_local(root, '.local/assembly/config/collector.json'))
    port = config['listen'].rsplit(':', 1)[1]
    require(port.isdecimal(), 'COLLECTOR_PORT')
    output.mkdir(parents=True, exist_ok=False)
    private = output/'private'
    private.mkdir(mode=0o700)
    write_json(output/'instance-snapshot.json', snapshot)
    for name in ['instance.json', 'compose.json']:
        p = private/(name+'.before');p.write_bytes(read_local(root, '.local/'+name));p.chmod(0o600)
    before = {}
    for name in ['events', 'contexts', 'relations', 'executions']:
        location = '/experiment-artifacts/trusted-runtime/'+name+'.jsonl'
        raw = api.archive(probe, location)
        if raw is not None:
            before[location] = raw
            p = private/(name+'-before.jsonl');p.write_bytes(raw);p.chmod(0o600)
    collection = 'host-inventory-'+uuid.uuid4().hex
    binding = {'schema': 'traceguard.mcp-binding.v1',
               **{k: snapshot[k] for k in ['engine_id', 'instance_id', 'run_id', 'collector_config_sha256']},
               'collection_id': collection, 'services': snapshot['routes'],
               'collection_source': 'TRUSTED_HOST_VIA_PROTECTED_COLLECTOR'}
    write_json(output/'mcp-binding.json', binding)
    manifest = {'status': 'STARTED', 'collection_id': collection, 'tools_call_requests': 0,
                'automatic_lifecycle_actions': 0, 'transport_retries': 0, 'docker_cli_count': 0,
                'snapshot': 'instance-snapshot.json', 'metadata': 'private/mcp-metadata.json'}
    try:
        command = base64.b64encode(json.dumps({'op': 'context', 'relations': []}).encode()).decode()
        manifest['docker_cli_count'] += 1
        context = json.loads(docker.run_cli('exec', probe, 'python', '/tmp/traceguard-host.py', command, timeout=40))
        require(context.get('host_status') == 200 and isinstance(context.get('context_id'), str), 'HOST_CONTEXT')
        write_json(private/'context.json', context, True)
        request = {'routes': snapshot['routes'], 'context_id': context['context_id'],
                   'collection_id': collection, 'collector': 'http://traceguard-collector:'+port}
        manifest['docker_cli_count'] += 1
        result = json.loads(docker.run_cli('exec', probe, 'python', '-c', PROTOCOL_READER,
                                         json.dumps(request), timeout=240))
        write_json(private/'http-observations.json', result, True)
        require(result.get('status') == 'COLLECTED', 'ANNOUNCEMENT_'+str(result.get('status')))
        raw = api.archive(probe, '/experiment-artifacts/trusted-runtime/events.jsonl')
        p = private/'events-after.jsonl';p.write_bytes(raw);p.chmod(0o600)
        for location, old in before.items():
            current = raw if location.endswith('/events.jsonl') else api.archive(probe, location)
            require(current is not None and current.startswith(old), 'OLD_EVIDENCE_PREFIX_CHANGED')
        selected = []
        for line in raw.splitlines():
            if line:
                event = json.loads(line)
                if event.get('context_id') == context['context_id']:
                    selected.append(event)
        require(not any(e.get('payload', {}).get('method') == 'tools/call' for e in selected), 'UNEXPECTED_TOOL_CALL')
        sessions = []
        for route in snapshot['routes']:
            session = {**{k: route[k] for k in ['server', 'route', 'destination', 'container_id', 'image_id']},
                       **{k: binding[k] for k in ['collection_id', 'instance_id', 'run_id']},
                       'source': binding['collection_source'], 'pages': []}
            for row in result['rows']:
                if row['server'] != route['server']:
                    continue
                body = bytes.fromhex(row['raw_response_hex'])
                payload = json.loads(body)
                matches = [e for e in selected if e.get('direction') == 'response'
                           and e.get('source') == route['destination']
                           and e.get('payload', {}).get('id') == row['request']['id']]
                require(len(matches) == 1 and matches[0]['payload'] == payload, 'COLLECTOR_RESPONSE_BINDING')
                event = {k: v for k, v in matches[0].items() if k in
                         ['direction', 'source', 'operation', 'status', 'run_id', 'context_id', 'event_id', 'request_event_id', 'payload']}
                page = {'request_cursor': row['request_cursor'], 'request_id': row['request']['id'],
                        'http_status': row['status'], 'response': payload, 'event': event, 'raw_sha256': sha(body)}
                if row['method'] == 'initialize':
                    session['initialize'] = page
                else:
                    session['pages'].append(page)
            sessions.append(session)
        metadata = {'schema': 'traceguard.mcp-metadata.v1', 'binding_sha256': sha((output/'mcp-binding.json').read_bytes()),
                    **{k: binding[k] for k in ['engine_id', 'instance_id', 'run_id', 'collection_id']}, 'sessions': sessions}
        write_json(private/'mcp-metadata.pending.json', metadata, True)
        compose = json.loads(read_local(root, '.local/compose.json'))
        _, _, _, summary = read_mcp_metadata(private/'mcp-metadata.pending.json', output/'mcp-binding.json', compose, snapshot['engine_id'])
        (private/'mcp-metadata.pending.json').rename(private/'mcp-metadata.json')
        manifest.update(status='COLLECTED', sessions=summary['sessions'], old_evidence_prefix_preserved=True,
                        metadata_sha256=sha((private/'mcp-metadata.json').read_bytes()),
                        binding_sha256=metadata['binding_sha256'])
    except BaseException as error:
        manifest.update(status='FAILED', error_type=type(error).__name__)
        raise
    finally:
        write_json(output/'collection-manifest.json', manifest)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instance-product', required=True, help='已有可信TraceGuard产品目录，含显式本机.local维护状态')
    parser.add_argument('--output', required=True, help='新的采集目录；私有元数据位于private/；不覆盖')
    args = parser.parse_args(argv)
    started = time.monotonic()
    api = None
    try:
        with private_backend():
            api = docker.Engine()
            manifest = collect(args.instance_product, args.output, api)
            manifest['wall_seconds'] = time.monotonic()-started
            usage = resource.getrusage(resource.RUSAGE_SELF)
            manifest['host_cpu_seconds'] = usage.ru_utime+usage.ru_stime
            manifest['host_max_rss_kib'] = usage.ru_maxrss
            write_json(Path(args.output)/'collection-manifest.json', manifest)
        print(json.dumps({'status': manifest['status'], 'sessions': len(manifest['sessions']),
                          'output': str(Path(args.output).resolve()), 'automatic_lifecycle_actions': 0}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        message = str(error)
        print(message if message.startswith('HOST_INSTANCE_INVALID：') else
              'HOST_COLLECTION_FAILED：核对可信实例、Engine与采集目录；未导出原生错误或私有配置值', file=sys.stderr)
        return 2
    finally:
        if api is not None:
            api.close()


if __name__ == '__main__':
    raise SystemExit(main())
