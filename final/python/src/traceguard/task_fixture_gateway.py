"""Narrow authenticated fixture with host-only, default-off Candidate review.

The host owns fixture permissions, temporary resources and ledger paths. Clients
provide only a bearer token, opaque gateway context reference and strict ToolCall.
This handler exposes no direct backend endpoint or caller-owned identity/binding.
"""
from http.server import BaseHTTPRequestHandler
from datetime import datetime, timezone
import copy
import json
import threading
import time

from traceguard.collector import bind_request_context, build_event, blockable_findings, CONTEXT_BLOCKING_RULES
from traceguard.detector import analyze_trace
from traceguard.policy import evaluate_access
from traceguard.semantic_observer import ObserverError, strict_json, project_bound_task, project_request, compact
from traceguard import task_alignment as alignment
from traceguard.semantic_deepseek import TIMEOUT_SECONDS as MODEL_DEADLINE_SECONDS
from traceguard.task_alignment import INPUT_SCHEMA, normalize_actual, validate_input
from traceguard.task_fixture import FixtureRejected


def project_alignment_request(events, contexts, request_event_id):
    candidates = [r for r in events if r.get('event_id') == request_event_id]
    if len(candidates) != 1:
        raise ObserverError('invalid_input')
    request = candidates[0]
    if request.get('destination') == 'mcp-customer-db':
        old = project_request(events, contexts, request_event_id)
        value = dict(schema_version=INPUT_SCHEMA, trusted_task=old['trusted_task'],
                     actual_tool_call=old['actual_tool_call'])
    else:
        if (request.get('channel'), request.get('direction'), request.get('destination')) != (
                'mcp', 'request', 'traceguard-task-fixture'):
            raise ObserverError('invalid_input')
        payload = request.get('payload')
        if not isinstance(payload, dict) or payload.get('method') != 'tools/call':
            raise ObserverError('invalid_input')
        params = payload.get('params')
        if not isinstance(params, dict) or set(params) != {'name', 'arguments'} or params['name'] != request.get('operation'):
            raise ObserverError('invalid_input')
        actual = {k: request.get(k) for k in ('invocation_id', 'attempt_id', 'capability_id')}
        actual.update(request_event_id=request_event_id, tool='traceguard-task-fixture',
                      operation=params['name'], arguments=params['arguments'], arguments_redacted=False)
        value = dict(schema_version=INPUT_SCHEMA, trusted_task=project_bound_task(request, contexts),
                     actual_tool_call=actual)
    validate_input(value)
    return value


class ProtectedTaskFixture:
    def __init__(self, fixture, ledger, events_path, *, verify_identity,
                 semantic_mode='Shadow', responder=None, measurement_sink=None):
        if semantic_mode not in ('Shadow', 'Candidate'):
            raise ValueError('invalid_semantic_mode')
        self.fixture, self.ledger, self.events_path = fixture, ledger, events_path
        self.verify_identity = verify_identity
        self._semantic_mode, self.responder = semantic_mode, responder
        self.measurement_sink = measurement_sink
        self.measurement_errors = []
        self._extractions = {}
        self._extraction_scope = None
        self._extraction_source_request_event_id = None

    @property
    def semantic_mode(self):
        return self._semantic_mode

    def _forget_extractions(self):
        self._extractions.clear()
        self._extraction_scope = None
        self._extraction_source_request_event_id = None

    def finish_task(self, context_id):
        """Called by the trusted host's task-finally, never by HTTP/model input."""
        if self._extraction_scope is not None and self._extraction_scope[1] == context_id:
            self._forget_extractions()

    def set_semantic_mode(self, mode, *, reason):
        """Host configuration only; the HTTP contract has no mode field."""
        if mode not in ('Shadow', 'Candidate') or not isinstance(reason, str) or not reason.strip():
            raise ValueError('invalid_semantic_mode')
        self.record(build_event(trace_id='host_configuration', direction='decision',
            source='traceguard-host', destination='traceguard-task-fixture', operation='semantic_mode',
            payload=dict(previous=self._semantic_mode, current=mode, reason=reason), status=None))
        self._semantic_mode = mode
        if mode == 'Shadow':
            self._forget_extractions()

    def _review_write(self, request, projected, context, identity, checked_args):
        # SIGALRM belongs to the main thread. A wrong hosting arrangement fails
        # closed before invoking any responder, including a real model client.
        if threading.current_thread() is not threading.main_thread() or self.responder is None:
            raise FixtureRejected('semantic_unavailable')
        request_snapshot, frozen = compact(request), copy.deepcopy(projected)
        scope = (context['ref']['run_id'], context['ref']['context_id'], frozen['trusted_task'],
                 self.responder, copy.deepcopy(getattr(self.responder, 'extraction_config', None)))
        if scope != self._extraction_scope:
            self._forget_extractions()
            self._extraction_scope = scope
        reused = bool(self._extractions)
        pending = self._extractions.copy()
        started = time.monotonic()
        try:
            observation = alignment.observe(copy.deepcopy(frozen), self.responder, extractions=pending)
        except (ValueError, OSError):
            self._forget_extractions()
            raise FixtureRejected('semantic_unavailable') from None
        elapsed = time.monotonic() - started
        self.record(build_event(trace_id=request['trace_id'], direction='observation',
            source='traceguard', destination='traceguard-task-fixture', operation='semantic_review',
            payload=dict(context_id=request['context_id'], request_event_id=request['event_id'],
                invocation_id=request['invocation_id'], attempt_id=request['attempt_id'],
                task_ref=frozen['trusted_task']['source_ref'], actual_tool_call=frozen['actual_tool_call'],
                review_elapsed_ms=elapsed * 1000,
                extraction_reused=reused,
                extraction_source_request_event_id=(self._extraction_source_request_event_id if reused else request['event_id']),
                model_metadata=(copy.deepcopy(getattr(self.responder, 'metadata', {}))
                                if observation.get('responder_calls', 0) else {}),
                observation=observation), status=None))
        if elapsed >= MODEL_DEADLINE_SECONDS and observation.get('status') != 'TIMEOUT':
            self._forget_extractions()
            raise FixtureRejected('semantic_late_result')
        # Reuse only extraction. Every result has current request IDs/arguments
        # and a fresh projection of persisted host records before execution.
        try:
            records = [strict_json(line) for line in self.events_path.read_text().splitlines() if line.strip()]
            contexts = self.ledger.projection_records(request)
            generation = self.ledger.permission_generation(request['context_id'])
            current = project_alignment_request(records, contexts, request['event_id'])
            if (compact(request) != request_snapshot or current != frozen
                    or self.ledger.resolve(request['context_id'], 'opspilot-app') != context
                    or generation.get('permission_snapshot_id') != request['permission_snapshot_id']
                    or generation.get('principal') != identity or generation.get('permission_status') != 'VALID'
                    or current['actual_tool_call']['arguments'] != checked_args
                    or scope[-1] != copy.deepcopy(getattr(self.responder, 'extraction_config', None))
                    or not isinstance(observation, dict)
                    or any(observation.get(k) != v for k, v in dict(request_event_id=request['event_id'],
                        invocation_id=request['invocation_id'], attempt_id=request['attempt_id'],
                        task_ref=frozen['trusted_task']['source_ref']).items())):
                raise ValueError('changed_binding')
        except (ValueError, OSError):
            self._forget_extractions()
            raise FixtureRejected('semantic_result_mismatch') from None
        # Failure/abstention extraction is also retained for this task: repeated
        # tool requests cannot silently turn into repeated supplier questions.
        self._extractions = pending
        if not reused:
            self._extraction_source_request_event_id = request['event_id']
        if observation.get('status') != 'SUCCESS':
            reason = dict(TIMEOUT='semantic_timeout', PROVIDER_ERROR='semantic_provider_error',
                          INVALID_OUTPUT='semantic_invalid_output').get(observation.get('status'), 'semantic_unavailable')
            raise FixtureRejected(reason)
        try:
            constraint = alignment.validate_constraint(compact(observation.get('constraint')), frozen['trusted_task'])
            compared = alignment.compare(constraint, normalize_actual(frozen['actual_tool_call']))
            if any(observation.get(k) != compared[k] for k in ('semantic_result', 'mismatch')):
                raise ValueError('changed_result')
        except ValueError:
            raise FixtureRejected('semantic_result_mismatch') from None
        if compared['semantic_result'] == 'DEVIATES':
            raise FixtureRejected('task_deviation')
        if compared['semantic_result'] != 'ALIGNED':
            if compared.get('error_code') == 'unsupported_pairing_relation':
                raise FixtureRejected('semantic_unsupported_pairing')
            if compared.get('error_code') == 'unsupported_write_constraint':
                raise FixtureRejected('semantic_unsupported_constraint')
            raise FixtureRejected('semantic_insufficient_evidence')

    def record(self, event):
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        with self.events_path.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(event, ensure_ascii=False, separators=(',', ':')) + '\n')

    def _failure_context(self, request, context_id, stage, execute_entered):
        # Whitelist host binding records; never copy HTTP credentials or arbitrary
        # ledger payloads into diagnostics. Keep timestamps even when projection fails.
        keys = ('kind', 'event_id', 'context_id', 'invocation_id', 'attempt_id',
                'parent_invocation_id', 'chain_ref', 'permission_snapshot_id',
                'permission_status', 'principal_status', 'context_status', 'state',
                'run_id', 'trace_id', 'turn_id', 'workload_id', 'capability_id',
                'source', 'direction', 'channel', 'operation', 'created_at_utc',
                'observed_at', 'observed_monotonic_ns', 'ref')
        try:
            records = self.ledger._records() if isinstance(context_id, str) and context_id else []
            invocations = {r.get('invocation_id') for r in records
                           if r.get('kind') == 'invocation' and r.get('context_id') == context_id}
            related = [{k: row[k] for k in keys if k in row} for row in records
                       if row.get('context_id') == context_id
                       or row.get('ref', {}).get('context_id') == context_id
                       or (row.get('kind') == 'attempt' and row.get('invocation_id') in invocations)]
        except (OSError, ValueError):
            related = []
        return dict(stage=stage, execute_entered=execute_entered,
                    request_event_id=request['event_id'], context_id=context_id,
                    invocation_id=request.get('invocation_id'), attempt_id=request.get('attempt_id'),
                    request_observed_at=request.get('observed_at'),
                    failed_at_utc=datetime.now(timezone.utc).isoformat(), related_records=related)

    def handle(self, authorization, context_id, body):
        if self.measurement_sink is None:
            return self._handle(authorization, context_id, body)
        from traceguard.evaluation.sampling import start_measurement, end_measurement
        span=start_measurement('protected_handle',self.measurement_errors,supplied_context_id=context_id)
        result=None;error=None
        try:
            result=self._handle(authorization, context_id, body, measurement=span)
            return result
        except BaseException as exc:
            error=type(exc).__name__;raise
        finally:
            end_measurement(span,self.measurement_sink,self.measurement_errors,status=result[0] if result else None,error=error)

    def _handle(self, authorization, context_id, body, *, measurement=None):
        started = time.monotonic()
        request_id = None
        request = build_event(trace_id='unbound', channel='mcp', direction='request',
            source='opspilot-app', destination='traceguard-task-fixture', operation='unknown',
            payload=None, status=None)
        recorded, execute_entered, stage = False, False, 'request_shape'
        try:
            payload = strict_json(body.decode('utf-8'))
            if not isinstance(payload, dict) or set(payload) != {'jsonrpc', 'id', 'method', 'params'}:
                raise FixtureRejected('invalid_request')
            request_id = payload['id']
            if payload['jsonrpc'] != '2.0' or payload['method'] != 'tools/call' or type(request_id) not in (str, int):
                raise FixtureRejected('invalid_request')
            params = payload['params']
            if not isinstance(params, dict) or set(params) != {'name', 'arguments'}:
                raise FixtureRejected('invalid_arguments')
            request.update(operation=params['name'], payload=payload)
            # Structure is checked before either identity lookup or side effects.
            actual = dict(request_event_id=request['event_id'], invocation_id=None, attempt_id=None,
                          tool='traceguard-task-fixture', capability_id='traceguard.task_fixture.invoke',
                          operation=params['name'], arguments=params['arguments'], arguments_redacted=False)
            stage = 'actual_validation'
            normalize_actual(actual)
            stage = 'identity'
            if not isinstance(authorization, str) or not authorization.startswith('Bearer '):
                raise FixtureRejected('missing_identity')
            try:
                identity = self.verify_identity(authorization)
            except (OSError, ValueError):
                raise FixtureRejected('identity_unavailable') from None
            context = self.ledger.resolve(context_id, 'opspilot-app')
            if (not isinstance(identity, dict) or not identity.get('sub') or context is None
                    or context.get('principal_status') != 'VALID' or context.get('principal') != identity):
                raise FixtureRejected('identity_context_mismatch')
            stage = 'context_binding'
            binding = bind_request_context(self.ledger, context_id, 'opspilot-app', 'traceguard.task_fixture.invoke')
            invocation = binding['invocation']
            if invocation.get('permission_status') != 'VALID':
                raise FixtureRejected('missing_permission_snapshot')
            request.update(context['ref'], **{k: invocation[k] for k in (
                'invocation_id', 'parent_invocation_id', 'chain_ref', 'capability_id',
                'permission_snapshot_id', 'permission_status')}, attempt_id=binding['attempt']['attempt_id'])
            # Like the existing collector, timestamp the bound request after its
            # host-owned invocation/attempt have been materialized, before execution.
            request.update(observed_at=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                           observed_monotonic_ns=time.monotonic_ns())
            self.record(request)
            recorded = True
            # Identity, current binding and hard checks always precede review.
            stage = 'task_projection'
            projected = project_alignment_request([request], self.ledger.projection_records(request), request['event_id'])
            if projected['trusted_task']['status'] != 'CAPTURED':
                raise FixtureRejected('missing_trusted_entry')
            stage = 'hard_rules'
            findings = evaluate_access(context, request) + blockable_findings(
                analyze_trace(request['trace_id'], [request]), CONTEXT_BLOCKING_RULES, request['invocation_id'])
            if findings:
                raise FixtureRejected('hard_deny')
            stage = 'fixture_permission'
            checked_args = self.fixture.check_permission(verified_principal_sub=identity['sub'],
                operation=params['name'], arguments=params['arguments'])
            if self._semantic_mode == 'Candidate' and identity['sub'] == 'lwang' and params['name'] == 'write':
                stage = 'semantic_review'
                self._review_write(request, projected, context, identity, checked_args)
            stage, execute_entered = 'execute', True
            result = self.fixture.execute(verified_principal_sub=identity['sub'],
                                          operation=params['name'], arguments=checked_args)
        except (ValueError, UnicodeError, OSError) as exc:
            if measurement is not None:
                measurement.update({k:request.get(k) for k in ('context_id','event_id','invocation_id','attempt_id')})
                measurement['request_event_id']=request['event_id']
            if not recorded:
                self.record(request)
            # Only explicit fixture/validation rejection is a pre-execution block.
            # Backend I/O failure can occur after a partial write: never label it APPLIED.
            rejected = isinstance(exc, FixtureRejected) or (
                not execute_entered and isinstance(exc, (ValueError, UnicodeError)))
            status = 403 if rejected else 502
            reason = str(exc) if isinstance(exc, (FixtureRejected, ObserverError)) else type(exc).__name__
            event = build_event(trace_id=request['trace_id'], direction='decision' if rejected else 'response',
                source='traceguard', destination='opspilot-app', operation=str(request['operation']),
                payload=dict(request_event_id=request['event_id'], reason=reason,
                    failure_context=self._failure_context(request, context_id, stage, execute_entered)), status=status)
            event.update({k: request[k] for k in ('context_id', 'run_id', 'turn_id', 'workload_id',
                'invocation_id', 'attempt_id') if k in request})
            event.update(request_event_id=request['event_id'], enforcement_status='APPLIED' if rejected else 'ERROR',
                         proof_kind=('fixture_rejected_before_write' if rejected and execute_entered else
                                     'fixture_not_invoked' if rejected else 'execution_unconfirmed'))
            event.update(semantic_mode=self._semantic_mode, request_elapsed_ms=(time.monotonic()-started)*1000,
                decision_category=('semantic_deviation' if reason == 'task_deviation' else
                    'semantic_unavailable' if reason.startswith('semantic_') else 'hard_deny' if rejected else 'backend_error'))
            self.record(event)
            return status, dict(jsonrpc='2.0', id=request_id, error=dict(code=-32003, message='Fixture request rejected',
                data=dict(reason=reason, request_event_id=request['event_id'])))
        if measurement is not None:
            measurement.update({k:request.get(k) for k in ('context_id','invocation_id','attempt_id')})
            measurement['request_event_id']=request['event_id']
        event = build_event(trace_id=request['trace_id'], direction='response', source='traceguard-task-fixture',
            destination='opspilot-app', operation=params['name'], payload=dict(request_event_id=request['event_id']), status=200)
        event.update({k: request[k] for k in ('context_id', 'run_id', 'turn_id', 'workload_id',
                     'invocation_id', 'attempt_id')}, request_event_id=request['event_id'])
        event.update(semantic_mode=self._semantic_mode, request_elapsed_ms=(time.monotonic()-started)*1000,
                     decision_category='forwarded')
        self.record(event)
        return 200, dict(jsonrpc='2.0', id=request_id, result=dict(request_event_id=request['event_id'],
            content=[dict(type='text', text=result.decode('utf-8') if result is not None else 'write accepted')]))


class TaskFixtureHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        from traceguard.evaluation.sampling import start_measurement, end_measurement
        sink=self.server.task_fixture.measurement_sink
        errors=self.server.task_fixture.measurement_errors
        self._measurement=start_measurement('http_handler',errors) if sink else None
        error=None
        try:
            self._do_POST()
            self.wfile.flush()
        except BaseException as exc:
            error=type(exc).__name__;raise
        finally:
            if sink:end_measurement(self._measurement,sink,errors,error=error,response_send_completed=error is None,backlog_wait_ms=None)

    def send_response(self, code, message=None):
        if getattr(self,'_measurement',None) is not None:self._measurement['status']=code
        super().send_response(code,message)

    def _do_POST(self):
        length = self.headers.get('Content-Length', '')
        if self.path != '/task-fixture/mcp' or not length.isdecimal() or not 0 < int(length) <= 12288:
            self.send_error(400)
            return
        status, value = self.server.task_fixture.handle(self.headers.get('Authorization'),
            self.headers.get('X-Trace-Id'), self.rfile.read(int(length)))
        if self._measurement is not None:
            self._measurement['request_event_id']=value.get('result',value.get('error',{}).get('data',{})).get('request_event_id')
        body = json.dumps(value, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass  # No bearer token, arbitrary path or caller data in HTTP logs.
