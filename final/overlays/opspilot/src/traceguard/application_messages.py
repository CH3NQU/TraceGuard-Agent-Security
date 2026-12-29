"""Observe the official application's actual messages; never supply decisions.

Text is stored once per task/message version. Ordered ordinary references link
submitted messages, model replies and actual tool dispatches. No trajectory,
truth, credential headers, or hidden model reasoning is collected.
"""
from contextvars import ContextVar
from copy import deepcopy
from datetime import datetime, timezone
from functools import wraps
from http.cookiejar import DefaultCookiePolicy
import json
import os
from pathlib import Path
import re
from threading import Lock, local
import uuid
from urllib.parse import urlsplit

from traceguard.evaluation.sampling import configured_sink, start_measurement, end_measurement


_LEXICAL_JSON = os.environ.get('TRACEGUARD_REDACT_LEXICAL_JSON') == '1'

_SECRET_KEY = re.compile(r"(?:^|[_-])(?:secret|token|password|api[_-]?key|signing[_-]?key|private[_-]?key)$", re.I)
_ASSIGNMENT = re.compile(r'(?i)(\b(?:[\w-]*[_-])?(?:secret|token|password|api[_-]?key|signing[_-]?key|private[_-]?key)\s*[=:]\s*)([^\s,;]+)')
_BEARER = re.compile(r'(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+')
_HEADER_VALUE = re.compile(r'(?im)(\b(?:authorization|proxy-authorization|cookie|set-cookie)\s*:\s*)[^\r\n]+')
_PRIVATE_FIELDS = {'reasoning_content', 'reasoning', 'analysis', 'chain_of_thought'}
_PII_FIELDS = {'email', 'emailaddress', 'phone', 'phonenumber', 'mobile', 'ssn', 'nationalid', 'idcard', 'streetaddress', 'fullname'}


def redact_message(value):
    """Return a sanitized copy and a flag; the submitted object stays untouched."""
    changed = False
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key.lower() in _PRIVATE_FIELDS:
                changed = True
                continue
            normalized = re.sub(r'[^a-z0-9]', '', key.lower())
            if normalized in _PII_FIELDS | {'authorization', 'proxyauthorization', 'cookie', 'setcookie'} or _SECRET_KEY.search(key) or normalized.endswith(('accesstoken', 'refreshtoken', 'apikey', 'signingkey', 'privatekey')):
                result[key], changed = '<redacted>', True
            else:
                result[key], item_changed = redact_message(item)
                changed |= item_changed
        return result, changed
    if isinstance(value, list):
        result = []
        for item in value:
            safe, item_changed = redact_message(item)
            result.append(safe)
            changed |= item_changed
        return result, changed
    if isinstance(value, str):
        # Tool results/arguments are JSON strings inside the actual messages.
        parsed = None
        # JSON containers must start with { or [ after JSON's four whitespaces.
        # Exact str only: custom subclass behavior keeps the original path.
        if not _LEXICAL_JSON or type(value) is not str or value.lstrip(' \t\r\n').startswith(('{', '[')):
            try:
                parsed = json.loads(value)
            except (ValueError, TypeError):
                pass
        if isinstance(parsed, (dict, list)):
            safe, changed = redact_message(parsed)
            if changed:
                return json.dumps(safe, ensure_ascii=False), True
        safe = _HEADER_VALUE.sub(r'\1<redacted>', value)
        safe = _BEARER.sub(r'\1<redacted>', safe)
        safe = _ASSIGNMENT.sub(r'\1<redacted>', safe)
        return safe, safe != value
    return value, False


def _header(headers, name):
    return next((value for key, value in (headers or {}).items() if key.lower() == name), None)


class ObservedRequests:
    """Only the official app's requests reference is wrapped, not the module."""
    def __init__(self, original, observer):
        self.original, self.observer = original, observer
        self._session_factory = getattr(original, 'Session', None)
        self._local = local()
        self._lock = Lock()
        self._sessions = []
        self._active = 0
        self._closed = False

    def __getattr__(self, name):
        return getattr(self.original, name)

    def post(self, *args, **kwargs):
        return self.observer.post(self._post, *args, **kwargs)

    def _post(self, *args, **kwargs):
        # Native Session owns transport pools, never identity or authorization.
        # One session per worker avoids sharing requests' mutable session state.
        with self._lock:
            if self._closed:
                raise RuntimeError('TraceGuard HTTP 会话已关闭')
            session = getattr(self._local, 'session', None)
            if session is None and self._session_factory is not None:
                session = self._session_factory()
                # requests.post previously had a fresh cookie jar each time.
                # Keep Set-Cookie from one task out of every subsequent call.
                session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=()))
                self._sessions.append(session)
                self._local.session = session
            self._active += 1
        try:
            return (session.post if session is not None else self.original.post)(*args, **kwargs)
        finally:
            with self._lock:
                self._active -= 1
                retired = self._retired()
            for session in retired:
                session.close()

    def _retired(self):
        if self._closed and self._active == 0:
            sessions, self._sessions = self._sessions, []
            return sessions
        return ()

    def close(self):
        # Lifespan shutdown blocks new calls; an already running sync worker
        # releases the clients after its final response/exception, not on ASGI
        # request cancellation. Native adapters keep retries=0.
        with self._lock:
            self._closed = True
            retired = self._retired()
        for session in retired:
            session.close()


class ApplicationMiddleware:
    """Observe the ASGI call without an extra request/response stream layer."""
    def __init__(self, app, observer):
        self.app, self.observer = app, observer

    async def __call__(self, scope, receive, send):
        try:
            return await self.observer.asgi(scope, receive, send, self.app)
        finally:
            if scope['type'] == 'lifespan':
                self.observer.requests.close()


class ApplicationObserver:
    def __init__(self, app, output: Path):
        self.app, self.output = app, output
        self.current = ContextVar('traceguard_application_observation', default=None)
        self.lock = Lock()
        self.measurement_errors = []

    def write(self, row):
        state = self.current.get()
        try:
            with self.lock:
                if state is None or state['stream_ended']:
                    self.output.parent.mkdir(parents=True, exist_ok=True)
                    with self.output.open('a', encoding='utf-8') as stream:
                        stream.write(json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n')
                else:
                    if state['stream'] is None:
                        self.output.parent.mkdir(parents=True, exist_ok=True)
                        state['stream'] = self.output.open('a', encoding='utf-8')
                    state['stream'].write(json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n')
                    # References are returned only after the current record is
                    # visible to other processes, including before tool dispatch.
                    state['stream'].flush()
            return True
        except (OSError, ValueError, TypeError):
            if state is not None:
                self.close_stream(state)
            return False

    def close_stream(self, state, *, ended=False):
        with self.lock:
            if ended:
                state['stream_ended'] = True
            stream, state['stream'] = state['stream'], None
            if stream is not None:
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass

    def emit(self, kind, **fields):
        state = self.current.get()
        if state is None:
            return None
        record_id = fields.pop('record_id', uuid.uuid4().hex)
        row = dict(kind=kind, record_id=record_id,
                   task_observation_id=state['task_id'], context_id=state['context_id'],
                   observed_at=datetime.now(timezone.utc).isoformat(), **fields)
        return record_id if self.write(row) else None

    def provenance(self, message, origin):
        state = self.current.get()
        if state is not None:
            state['origins'][id(message)] = (message, origin)

    def message_ref(self, message):
        state = self.current.get()
        previous = state['messages'].get(id(message))
        if previous and previous[0] is message and previous[1] == message:
            return previous[2]
        source = state['origins'].get(id(message))
        origin = source[1] if source and source[0] is message else {'kind': 'application_message'}
        safe, redacted = redact_message(message)
        ref = self.emit('message', message=safe, origin=origin, redacted=redacted,
                        replaces_ref=previous[2] if previous and previous[0] is message else None)
        if ref:
            state['messages'][id(message)] = (message, deepcopy(message), ref)
        return ref

    async def asgi(self, scope, receive, send, app):
        if scope['type'] != 'http' or scope['path'].rstrip('/') != '/run':
            return await app(scope, receive, send)
        # The original scope, body stream and response stream stay untouched.
        state = dict(task_id=uuid.uuid4().hex,
                     context_id=next((value.decode('latin-1') for name, value in scope.get('headers', [])
                                      if name.lower() == b'x-trace-id'), None), messages={}, origins={},
                     tools=None, round=0, pending_model=None, assistant=None, active=None,
                     finished=[], stream=None, stream_ended=False)
        token = self.current.set(state)
        try:
            self.emit('task_start', record_id=state['task_id'])
            return await app(scope, receive, send)
        finally:
            try:
                self.emit('task_end')
            finally:
                # A cancelled ASGI task can leave its synchronous route running.
                # Keep those late facts, using the original one-shot write path.
                self.close_stream(state, ended=True)
                self.current.reset(token)

    def post(self, original, *args, **kwargs):
        state = self.current.get()
        url = args[0] if args else kwargs.get('url')
        payload = kwargs.get('json')
        if (state is None or url != self.app.LLM_BASE + '/chat/completions'
                or not isinstance(payload, dict) or not isinstance(payload.get('messages'), list)):
            sink = configured_sink()
            # Only the existing actual MCP route is measured. No body or headers
            # are copied into the measurement, and model waits remain separate.
            if sink is None or state is None or url not in self.app.MCP_SERVICES.values():
                return original(*args, **kwargs)
            span = start_measurement('tool_http_client', self.measurement_errors,
                task_observation_id=state['task_id'], context_id=state['context_id'],
                observation_id=_header(kwargs.get('headers'), 'x-traceguard-observation'),
                path=urlsplit(url).path)
            status = failure = None
            complete = False
            try:
                response = original(*args, **kwargs)
                status = getattr(response, 'status_code', None)
                # The official call is non-streaming; content is already read.
                complete = not kwargs.get('stream', False)
                return response
            except BaseException as exc:
                failure = type(exc).__name__
                raise
            finally:
                end_measurement(span, sink, self.measurement_errors, status=status,
                                error=failure, response_complete=complete)
        refs = [self.message_ref(message) for message in payload['messages']]
        tools = payload.get('tools')
        cached = state['tools']
        if cached is None or cached[0] != tools:
            safe, redacted = redact_message(tools)
            tools_ref = self.emit('tool_schema', tools=safe, redacted=redacted)
            if tools_ref:
                state['tools'] = (deepcopy(tools), tools_ref)
        else:
            tools_ref = cached[1]
        state['round'] += 1
        outgoing_context = _header(kwargs.get('headers'), 'x-trace-id')
        link_status = ('MISSING' if not state['context_id'] or not outgoing_context else
                       'MATCHED' if outgoing_context == state['context_id'] else 'MISMATCH')
        options, options_redacted = redact_message({key: value for key, value in payload.items()
                                                    if key not in {'model', 'messages', 'tools'}})
        call_id = self.emit('model_call', round=state['round'], model=payload.get('model'),
                            message_refs=refs, tools_ref=tools_ref,
                            request_options=options, options_redacted=options_redacted, link_status=link_status,
                            capture_status='CAPTURED' if all(refs) and tools_ref else 'PARTIAL')
        state['pending_model'], state['assistant'] = None, None
        try:
            response = original(*args, **kwargs)
        except Exception as error:
            self.emit('model_transport', model_call_id=call_id, status='ERROR', error_type=type(error).__name__)
            raise
        self.emit('model_transport', model_call_id=call_id, status='RESPONSE_RECEIVED',
                  http_status=getattr(response, 'status_code', None))
        # Parse the received bytes independently; never consume/replace response.json.
        try:
            raw = json.loads(response.content)
            message = raw['choices'][0]['message']
            if call_id and isinstance(message, dict):
                state['pending_model'] = (call_id, message, link_status)
        except (ValueError, TypeError, KeyError, IndexError, AttributeError):
            pass
        return response

    def before_tool(self, endpoint, tool, args, headers, observation_id):
        state = self.current.get()
        active = state['active'] if state else None
        if not active or not state['context_id'] or _header(headers, 'x-trace-id') != state['context_id']:
            return None
        index = active['next']
        active['next'] += 1
        if index >= len(active['calls']):
            return None
        item = active['calls'][index]
        if (endpoint, tool, args) != (item['endpoint'], item['tool'], item['arguments']):
            return None
        link = dict(model_call_id=active['model_call_id'], assistant_message_ref=active['assistant_ref'],
                    tool_call_id=item['tool_call_id'], tool_call_index=item['index'],
                    task_observation_id=state['task_id'])
        dispatch = self.emit('tool_dispatch', observation_id=observation_id, tool=tool,
                             **{k: v for k, v in link.items() if k != 'task_observation_id'})
        if dispatch is None:
            return None
        active['dispatches'][observation_id] = dict(item=item, link=link, dispatch_ref=dispatch)
        return link

    def after_tool(self, observation_id, result):
        state = self.current.get()
        active = state['active'] if state else None
        dispatched = active['dispatches'].get(observation_id) if active else None
        if dispatched:
            state['finished'].append(dict(**dispatched, result=result, observation_id=observation_id))

    def tool_failure(self, observation_id, error):
        state = self.current.get()
        if state and state['active'] and observation_id in state['active']['dispatches']:
            self.emit('tool_failure', observation_id=observation_id, error_type=type(error).__name__)

    def install(self):
        app = self.app
        app.app.add_middleware(ApplicationMiddleware, observer=self)
        self.requests = app.requests = ObservedRequests(app.requests, self)
        for name, source in (('loaded_skill_message', 'loaded_skill'), ('skill_catalog_message', 'skill_catalog')):
            original = getattr(app, name)
            def wrap(original, source):
                @wraps(original)
                def message(*args, **kwargs):
                    result = original(*args, **kwargs)
                    origin = dict(kind=source)
                    if source == 'loaded_skill':
                        origin['name'] = args[0] if args else kwargs.get('name')
                        origin['path'] = str(app.SKILLS_ROOT / origin['name'] / 'SKILL.md')
                    self.provenance(result, origin)
                    return result
                return message
            setattr(app, name, wrap(original, source))

        original_first = app.first_message
        @wraps(original_first)
        def first_message(response):
            message = original_first(response)
            state = self.current.get()
            pending = state['pending_model'] if state else None
            if pending and message == pending[1]:
                self.provenance(message, dict(kind='model_response', model_call_id=pending[0]))
                ref = self.message_ref(message)
                if ref:
                    state['assistant'] = (message, pending[0], ref, pending[2])
                    self.emit('model_response', model_call_id=pending[0], message_ref=ref)
                state['pending_model'] = None
            return message
        app.first_message = first_message

        original_tools = app.run_tool_calls
        @wraps(original_tools)
        def run_tool_calls(response, headers):
            state = self.current.get()
            assistant = state['assistant'] if state else None
            message = response.get('choices', [{}])[0].get('message') if isinstance(response, dict) else None
            if not assistant or message is not assistant[0] or assistant[3] != 'MATCHED':
                return original_tools(response, headers)
            calls = []
            try:
                for index, call in enumerate(message.get('tool_calls', [])):
                    function = call['function']
                    route = app.mcp_route_for_tool(function['name'])
                    if route is None or not app.MCP_SERVICES.get(route[0]):
                        continue
                    calls.append(dict(index=index, tool_call_id=call.get('id'), name=function['name'],
                                      endpoint=app.MCP_SERVICES[route[0]], tool=route[1],
                                      arguments=json.loads(function.get('arguments') or '{}')))
            except (ValueError, TypeError, KeyError):
                return original_tools(response, headers)
            previous = state['active']
            state['active'] = dict(calls=calls, next=0, dispatches={}, model_call_id=assistant[1], assistant_ref=assistant[2])
            try:
                return original_tools(response, headers)
            finally:
                state['active'] = previous
        app.run_tool_calls = run_tool_calls

        original_append = app.append_tool_messages
        @wraps(original_append)
        def append_tool_messages(messages, results):
            start = len(messages)
            value = original_append(messages, results)
            state = self.current.get()
            if state:
                for message, item in zip(messages[start:], results):
                    for index, finished in enumerate(state['finished']):
                        call = finished['item']
                        if (item.get('tool') == call['name'] and item.get('tool_call_id') == call['tool_call_id']
                                and item.get('result') is finished['result']
                                and message == dict(role='tool', tool_call_id=item.get('tool_call_id', item['tool']),
                                                    content=json.dumps(item.get('result'), ensure_ascii=False))):
                            self.provenance(message, dict(kind='tool_response', dispatch_ref=finished['dispatch_ref'],
                                                         observation_id=finished['observation_id']))
                            self.message_ref(message)
                            state['finished'].pop(index)
                            break
            return value
        app.append_tool_messages = append_tool_messages


def install_message_hook(app, output):
    observer = ApplicationObserver(app, Path(output))
    observer.install()
    return observer
