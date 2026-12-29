"""Task-only review for the serial Collector customer-db/query path."""
from copy import deepcopy
import os
import threading
import time

from traceguard import task_alignment as alignment
from traceguard import semantic_deepseek
from traceguard.policy import evaluate_access
from traceguard.semantic_observer import ObserverError, compact, project_request, strict_json
from traceguard.task_extractor import CONVERGED_PAIRING_PROMPT_VERSION


class QuerySemanticReview:
    """Host-owned switch and one current-task extraction, never an allow cache."""

    def __init__(self, *, semantic_mode='Shadow', responder=None):
        self._responder = responder
        self._scope = None
        self._extractions = {}
        self._source_request = None
        self.set_semantic_mode(semantic_mode)

    @property
    def responder(self):
        return self._responder

    @responder.setter
    def responder(self, value):
        old = self._responder
        if old is not value:
            self._forget()
            self._responder = value
            if callable(getattr(old, 'close', None)):
                old.close()

    def close(self):
        self._forget()
        if callable(getattr(self._responder, 'close', None)):
            self._responder.close()

    @property
    def semantic_mode(self):
        return self._semantic_mode

    def _forget(self):
        self._scope = self._source_request = None
        self._extractions.clear()

    def finish_task(self, context_id=None):
        """Trusted host lifecycle only; HTTP/model input cannot call this."""
        if context_id is None or (self._scope is not None and self._scope[1] == context_id):
            self._forget()

    def set_semantic_mode(self, mode):
        if mode not in ('Shadow', 'Candidate'):
            raise ValueError('invalid_semantic_mode')
        self._semantic_mode = mode
        self._forget()

    def _bound_input(self, request, ledger):
        records = ledger.projection_records(request)
        context = ledger.resolve(request.get('context_id'), request.get('workload_id'))
        generation = ledger.permission_generation(request.get('context_id'))
        if (not context or context.get('principal_status') != 'VALID'
                or generation.get('permission_status') != 'VALID'
                or generation.get('principal') != context.get('principal')
                or generation.get('permission_snapshot_id') != request.get('permission_snapshot_id')
                or request.get('permission_status') != 'VALID'
                or evaluate_access(context, request)):
            raise ObserverError('invalid_binding')
        projected = project_request([request], records, request['event_id'])
        value = dict(schema_version=alignment.INPUT_SCHEMA,
            trusted_task=projected['trusted_task'], actual_tool_call=projected['actual_tool_call'])
        alignment.validate_input(value)
        return value, context, generation

    def _configuration(self):
        if (alignment.responder_schema(self.responder) != alignment.PAIRING_SCHEMA
                or getattr(self.responder, 'prompt_version', None) != CONVERGED_PAIRING_PROMPT_VERSION):
            raise ObserverError('invalid_extraction_configuration')
        return deepcopy(self.responder.extraction_config)

    def review(self, request, ledger, *, body):
        """Called after hard rules; re-check current bindings immediately on return."""
        result = dict(**{key: request.get(key) for key in (
            'context_id', 'run_id', 'turn_id', 'workload_id', 'invocation_id', 'attempt_id',
            'permission_snapshot_id', 'capability_id')},
            request_event_id=request['event_id'], semantic_mode=self.semantic_mode,
            task_ref=None, actual_tool_call=None, observation=alignment.invalid_record(),
            model_called=False, extraction_reused=False, extraction_source_request_event_id=None,
            model_metadata={}, reason=None, upstream_forwarded=False)
        before = time.monotonic()
        snapshot = deepcopy(request)
        observed = None
        try:
            if strict_json(body.decode('utf-8')) != snapshot['payload']:
                raise ObserverError('invalid_binding')
            value, context, generation = self._bound_input(request, ledger)
            result.update(task_ref=value['trusted_task']['source_ref'], actual_tool_call=deepcopy(value['actual_tool_call']))
            config = self._configuration()
            scope = (request.get('run_id'), request.get('context_id'), value['trusted_task'],
                generation, self.responder, config)
            if scope != self._scope:
                self._forget()
                self._scope = deepcopy(scope[:4]) + scope[4:]
            if (self.semantic_mode != 'Candidate'
                    or threading.current_thread() is not threading.main_thread()
                    or (value['trusted_task']['status'] == 'CAPTURED'
                        and not self._extractions and not os.environ.get('DEEPSEEK_API_KEY'))):
                raise ObserverError('semantic_unavailable')
            pending = dict(self._extractions)
            reused = bool(pending)
            observed = alignment.observe(value, self.responder, extractions=pending)
            result.update(observation=observed, model_called=bool(observed['responder_calls']),
                extraction_reused=reused,
                extraction_source_request_event_id=self._source_request if reused else request['event_id'],
                model_metadata=deepcopy(self.responder.metadata) if observed['responder_calls'] else {})
            # Re-read only the selected indexed rows, including the permission
            # generation. There is no scan of historical Collector events here.
            fresh, fresh_context, fresh_generation = self._bound_input(request, ledger)
            if (request != snapshot or strict_json(body.decode('utf-8')) != snapshot['payload']
                    or fresh != value or fresh_context != context or fresh_generation != generation
                    or self.semantic_mode != 'Candidate' or self._scope != scope
                    or self.responder is not scope[4] or self._configuration() != config):
                raise ObserverError('semantic_result_mismatch')
            call = value['actual_tool_call']
            if any(observed.get(key) != call[key] for key in ('request_event_id', 'invocation_id', 'attempt_id')):
                raise ObserverError('semantic_result_mismatch')
            if observed.get('task_ref') != value['trusted_task']['source_ref']:
                raise ObserverError('semantic_result_mismatch')
            if observed.get('constraint') is not None:
                constraint = alignment.validate_constraint(compact(observed['constraint']), value['trusted_task'])
                compared = alignment.compare(constraint, alignment.normalize_actual(call))
                if any(observed.get(key) != compared.get(key) for key in ('semantic_result', 'mismatch', 'evidence_refs')):
                    raise ObserverError('semantic_result_mismatch')
            if observed['responder_calls'] and time.monotonic() - before >= semantic_deepseek.TIMEOUT_SECONDS:
                # The genuine transport cancels and closes on its total timer;
                # a late injected response must not acquire execution permission.
                result['reason'] = 'semantic_timeout'
                result['late_result_discarded'] = observed['extraction_status'] == 'SUCCESS'
                pending = {key: alignment.Extraction('TIMEOUT', error_code='deadline_exceeded') for key in pending}
                observed.update(status='TIMEOUT', extraction_status='TIMEOUT', error_code='deadline_exceeded',
                    constraint=None, semantic_result=None, mismatch=dict.fromkeys(alignment.MISMATCH_FIELDS), evidence_refs=[])
            else:
                result['reason'] = {
                    'TIMEOUT': 'semantic_timeout',
                    'PROVIDER_ERROR': 'semantic_provider_failure',
                    'INVALID_OUTPUT': 'semantic_invalid_output',
                }.get(observed['extraction_status'])
                if result['reason'] is None:
                    result['reason'] = {
                        'ALIGNED': None, 'DEVIATES': 'task_deviation',
                        'INSUFFICIENT_EVIDENCE': 'semantic_insufficient_evidence',
                    }.get(observed.get('semantic_result'), 'semantic_unavailable')
            self._extractions = pending
            self._source_request = result['extraction_source_request_event_id']
        except (ObserverError, OSError, UnicodeError) as exc:
            code = exc.code if isinstance(exc, ObserverError) else 'trusted_evidence_unavailable'
            result['reason'] = ('semantic_result_mismatch' if observed is not None else
                'semantic_insufficient_evidence' if code == 'input_too_large' else
                'semantic_unavailable' if code in ('semantic_unavailable', 'invalid_extraction_configuration') else
                'semantic_binding_invalid')
            result['error_code'] = code
            self._forget()
        finally:
            if result['observation']['request_event_id'] is None:
                result['observation'].update(request_event_id=request['event_id'],
                    invocation_id=request.get('invocation_id'), attempt_id=request.get('attempt_id'),
                    task_ref=result['task_ref'], error_code=result.get('error_code'))
            result['review_elapsed_ms'] = (time.monotonic() - before) * 1000
        return result
