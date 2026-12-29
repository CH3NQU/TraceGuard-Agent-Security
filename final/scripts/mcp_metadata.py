"""显式Host公告输入：验证操作者选定的部署绑定、采集批次及完整分页。"""
import hashlib
import json
from pathlib import Path
import re


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(',', ':')).encode()).hexdigest()


def require(condition, code):
    if not condition:
        raise ValueError('MCP_METADATA_INVALID：'+code)


def read_mcp_metadata(path, binding_path, compose, engine_id):
    """不连接网络；绑定是受信任操作者显式选择的快照，不是输入自证真实。"""
    raw = Path(path).read_bytes()
    binding_raw = Path(binding_path).read_bytes()
    data, binding = json.loads(raw), json.loads(binding_raw)
    require(isinstance(data, dict) and isinstance(binding, dict), 'ENVELOPE')
    require(data.get('schema') == 'traceguard.mcp-metadata.v1' and
            binding.get('schema') == 'traceguard.mcp-binding.v1', 'SCHEMA')
    require(data.get('binding_sha256') == hashlib.sha256(binding_raw).hexdigest(), 'BINDING_HASH')
    for key in ['engine_id', 'instance_id', 'run_id', 'collection_id']:
        require(isinstance(binding.get(key), str) and bool(binding[key]) and
                data.get(key) == binding[key], 'IDENTITY_'+key.upper())
    require(engine_id == binding['engine_id'], 'ENGINE')
    origin = 'TRUSTED_HOST_VIA_PROTECTED_COLLECTOR'
    require(binding.get('collection_source') == origin, 'COLLECTION_SOURCE')
    require(isinstance(binding.get('collector_config_sha256'), str) and
            re.fullmatch('[0-9a-f]{64}', binding['collector_config_sha256']), 'COLLECTOR_IDENTITY')
    services = binding.get('services')
    sessions = data.get('sessions')
    require(isinstance(services, list) and bool(services) and isinstance(sessions, list), 'SERVICES')
    expected, seen_routes = {}, set()
    for service in services:
        require(isinstance(service, dict), 'SERVICE')
        server = service.get('server')
        # Original inventory API supports the existing mcp-* service convention.
        require(isinstance(server, str) and re.fullmatch(r'mcp-[A-Za-z0-9_.-]+', server), 'SERVER_CONVENTION')
        require(server not in expected, 'DUPLICATE_BINDING')
        for key in ['route', 'destination', 'container_id', 'image_id']:
            require(isinstance(service.get(key), str) and bool(service[key]), 'SERVICE_'+key.upper())
        require(service['route'].startswith('/') and service['route'] not in seen_routes, 'ROUTE')
        seen_routes.add(service['route'])
        require(compose.get('services', {}).get(server, {}).get('image') == service['image_id'], 'COMPOSE_IMAGE')
        require(re.fullmatch(r'sha256:[0-9a-f]{64}', service['image_id']) and
                re.fullmatch('[0-9a-f]{64}', service['container_id']), 'IMMUTABLE_ID')
        expected[server] = service
    events, provenance, observed, session_summaries = [], {}, set(), []
    for session in sessions:
        require(isinstance(session, dict), 'SESSION')
        server = session.get('server')
        require(isinstance(server, str) and server in expected and server not in observed, 'SESSION_SERVER')
        service = expected[server]
        for key in ['server', 'route', 'destination', 'container_id', 'image_id']:
            require(session.get(key) == service[key], 'SESSION_'+key.upper())
        for key in ['instance_id', 'run_id', 'collection_id']:
            require(session.get(key) == binding[key], 'SESSION_'+key.upper())
        require(session.get('source') == origin, 'SESSION_SOURCE')
        context = None
        request_ids = set()

        def response(page, method):
            nonlocal context
            require(isinstance(page, dict), 'PAGE')
            status = page.get('http_status')
            payload, event = page.get('response'), page.get('event')
            require(type(status) is int and 200 <= status < 300, 'HTTP_STATUS')
            require(isinstance(payload, dict) and payload.get('jsonrpc') == '2.0' and
                    isinstance(payload.get('result'), dict) and 'error' not in payload, 'RPC_RESPONSE')
            identity = page.get('request_id')
            require(isinstance(identity, (str, int)) and not isinstance(identity, bool) and
                    identity not in request_ids and payload.get('id') == identity, 'RPC_ID')
            request_ids.add(identity)
            require(isinstance(event, dict) and event.get('direction') == 'response' and
                    event.get('operation') == method and event.get('status') == status and
                    event.get('source') == service['destination'] and
                    event.get('run_id') == binding['run_id'] and event.get('payload') == payload, 'EVENT_IDENTITY')
            require(isinstance(event.get('context_id'), str) and bool(event['context_id']) and
                    all(isinstance(event.get(k), str) and bool(event[k]) for k in ['event_id', 'request_event_id']), 'EVENT_BINDING')
            if context is None:
                context = event['context_id']
            require(event['context_id'] == context, 'CONTEXT_CHANGED')
            require(isinstance(page.get('raw_sha256'), str) and
                    re.fullmatch('[0-9a-f]{64}', page['raw_sha256']), 'RAW_REFERENCE')
            return payload['result'], event

        initialize = session.get('initialize')
        result, _ = response(initialize, 'initialize')
        require(isinstance(result.get('serverInfo'), dict) and
                isinstance(result['serverInfo'].get('name'), str) and bool(result['serverInfo']['name']), 'INITIALIZE')
        pages = session.get('pages')
        require(isinstance(pages, list) and bool(pages), 'PAGES_MISSING')
        cursor, cursors, tool_values = None, set(), {}
        for number, page in enumerate(pages):
            require(isinstance(page, dict) and page.get('request_cursor') == cursor, 'PAGE_CURSOR')
            result, event = response(page, 'tools/list')
            tools = result.get('tools')
            require(isinstance(tools, list), 'TOOL_LIST')
            for tool in tools:
                require(isinstance(tool, dict) and isinstance(tool.get('name'), str) and
                        re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', tool['name']) and
                        isinstance(tool.get('inputSchema'), dict) and
                        ('description' not in tool or isinstance(tool['description'], str)), 'TOOL')
                name, value = tool['name'], digest(tool)
                require(name not in tool_values or tool_values[name] == value, 'TOOL_CONFLICT')
                tool_values[name] = value
                aid = f'tool:{server}:{name}'
                provenance.setdefault(aid, []).append({'event_id': event['event_id'],
                    'request_event_id': event['request_event_id'], 'page': number,
                    'response_sha256': page['raw_sha256'], 'tool_sha256': value})
            # Route destination is an alias. Normalize only the source identity for
            # the existing API using the explicit, verified route -> Compose binding.
            events.append({**event, 'source': server})
            cursor = result.get('nextCursor')
            if cursor is None:
                require(number == len(pages)-1, 'EXTRA_PAGE')
            else:
                require(isinstance(cursor, str) and bool(cursor) and cursor not in cursors, 'NEXT_CURSOR')
                cursors.add(cursor)
        require(cursor is None, 'PAGINATION_INCOMPLETE')
        observed.add(server)
        session_summaries.append({**{k: service[k] for k in ['server', 'route', 'destination', 'container_id', 'image_id']},
            'status': 'COMPLETE', 'pages': len(pages), 'tools': len(tool_values),
            'context_id': context, 'instance_id': binding['instance_id'], 'run_id': binding['run_id'],
            'collection_id': binding['collection_id'], 'collection_source': origin})
    require(observed == set(expected), 'SESSION_SET_INCOMPLETE')
    summary = {'status': 'COMPLETE', 'scope': 'SELECTED_BINDING_ANNOUNCEMENT_IMPORT_ONLY',
        'identity_trust': 'EXPLICIT_OPERATOR_SELECTED_BINDING; NOT_CRYPTOGRAPHIC_ATTESTATION',
        'metadata_sha256': hashlib.sha256(raw).hexdigest(),
        'binding_sha256': hashlib.sha256(binding_raw).hexdigest(),
        'sessions': sorted(session_summaries, key=lambda row: row['server']),
        'source_registration_verified': False, 'policy_support_verified': False,
        'execution_observed': False}
    return events, observed, provenance, summary
