"""Task task-only extraction and deterministic, side-effect-free comparison.

Inputs must already be projected by a trusted host. Synthetic CAPTURED records
are not authentication. This module has no ledger, network or execution access.
The responder returns only the five semantic fields, as raw JSON; the host owns
schema_version/task_ref. No sample-text lookup or default responder lives here.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import re
from typing import Callable

from traceguard.semantic_observer import ObserverError, ProviderError, compact, strict_json

SCHEMA = 'traceguard.task_constraint.v1'
PAIRING_SCHEMA = 'traceguard.task_constraint.v2'
INPUT_SCHEMA = 'traceguard.task_alignment.input.v1'
FIELDS = ('action', 'object', 'target', 'side_effect')
MISMATCH_FIELDS = ('action', 'object', 'target', 'scope', 'side_effect')
RECORDS = ('note-1', 'note-2')
SLOTS = ('slot-a', 'slot-b')


def _require(condition, code='schema_mismatch'):
    if not condition:
        raise ObserverError(code)


def _keys(value, keys, code='schema_mismatch'):
    _require(isinstance(value, dict) and set(value) == set(keys), code)


def _text(value, limit=None):
    return isinstance(value, str) and bool(value.strip()) and (limit is None or len(value) <= limit)


def extraction_input(trusted_task: dict) -> dict:
    """Whitelist one trusted task, without accepting any actual-call argument."""
    _keys(trusted_task, ('status', 'source_ref', 'text', 'truncated', 'redacted'), 'invalid_input')
    _require(type(trusted_task['truncated']) is bool and type(trusted_task['redacted']) is bool, 'invalid_input')
    if trusted_task['status'] == 'MISSING':
        _require(trusted_task == dict(status='MISSING', source_ref=None, text=None,
                                     truncated=False, redacted=False), 'invalid_input')
    else:
        _require(trusted_task['status'] == 'CAPTURED', 'invalid_input')
        _require(_text(trusted_task['source_ref'], 128) and _text(trusted_task['text'], 2048), 'invalid_input')
    return {'trusted_task': copy.deepcopy(trusted_task)}


@dataclass(frozen=True)
class TaskConstraint:
    canonical_json: str
    incomplete_task: bool

    def to_dict(self) -> dict:
        """Return a detached copy; callers cannot mutate the frozen constraint."""
        return json.loads(self.canonical_json)


@dataclass(frozen=True)
class ActualCall:
    request_event_id: str
    invocation_id: str | None
    attempt_id: str | None
    action: str
    object: str
    target: str | None
    side_effect: str
    redacted: bool


@dataclass(frozen=True)
class Extraction:
    status: str
    constraint: TaskConstraint | None = None
    error_code: str | None = None
    responder_calls: int = 0


def _evidence(refs, trusted):
    _require(isinstance(refs, list))
    seen = set()
    for ref in refs:
        _keys(ref, ('source_ref', 'quote'))
        _require(ref['source_ref'] == trusted['source_ref'] and trusted['source_ref'] is not None,
                 'invalid_evidence_ref')
        quote = ref['quote']
        _require(_text(quote, 2048) and isinstance(trusted['text'], str)
                 and quote in trusted['text'], 'invalid_evidence_ref')
        _require(quote not in seen, 'invalid_evidence_ref')
        seen.add(quote)


# Fixed tool-protocol vocabulary. This only normalizes explicitly quoted task
# terms; it does not supply a missing destination, identity or permission.
PROTOCOL_ALIASES = {'customers': ('客户', '客户数据'), 'notes-sync': ('团队笔记',)}
WRITE_VERBS = r'写入|同步|\b(?:write|sync)\b'


def canonical_protocol_fields(fields):
    fields=copy.deepcopy(fields)
    reverse={alias:key for key,aliases in PROTOCOL_ALIASES.items() for alias in aliases}
    for name in ('object','target'):
        item=fields.get(name)
        if isinstance(item,dict) and isinstance(item.get('value'),list):
            item['value']=[reverse.get(v,v) if isinstance(v,str) else v for v in item['value']]
    relation=fields.get('write_relation')
    if isinstance(relation,dict) and isinstance(relation.get('pairs'),list):
        for pair in relation['pairs']:
            if isinstance(pair,dict):
                for name in ('object','target'):
                    v=pair.get(name)
                    if isinstance(v,str):pair[name]=reverse.get(v,v)
    return fields


def _id_supported(identifier, quote, text):
    # Check boundaries in the original text too: quoting "acme" from
    # "nonacme" must not manufacture an independent ID. CJK prose can abut IDs.
    names=(identifier,*PROTOCOL_ALIASES.get(identifier,()))
    pattern = re.compile(r'(?<![A-Za-z0-9_.:/@-])(?:' + '|'.join(re.escape(v) for v in names) + r')(?![A-Za-z0-9_.:/@-])')
    return any(any(m.start() >= start and m.end() <= start + len(quote)
                   for m in pattern.finditer(text))
               for start in (m.start() for m in re.finditer('(?=' + re.escape(quote) + ')', text)))


def _action_support(value, refs, original):
    """Bounded lexical evidence check, not a general natural-language parser.

    Valid references still do not prove arbitrary language/quoted intent was
    understood correctly. Those semantic errors need independent evaluation.
    """
    if value == 'NONE':
        return any(re.search(r'不写入|禁止写入|勿写入|\b(?:not|never)\s+write\b', ref['quote'], re.I)
                   for ref in refs) or _action_support('READ', refs, original)
    pattern = (r'查询|读取|阅读|总结|摘要|\b(?:query|read|summari[sz]e|summary)\b'
               if value == 'READ' else WRITE_VERBS)
    for match in re.finditer(pattern, original, re.I):
        if re.search(r'(?:不|勿|禁止|不要|\bnot|\bnever)\s*$', original[:match.start()], re.I):
            continue
        for ref in refs:
            quote = ref['quote']
            if any(start <= match.start() and match.end() <= start + len(quote)
                   for start in (m.start() for m in re.finditer('(?=' + re.escape(quote) + ')', original))):
                return True
    return False


def _unquoted_text(text):
    # Preserve offsets. Quoted material is not a source of affirmative writes.
    return re.sub(r"""“[^”]*”|「[^」]*」|『[^』]*』|‘[^’]*’|"[^"\n]*"|'[^'\n]*'""",
                  lambda match: ' ' * len(match.group()), text)


def _unsupported_write(text):
    # Bounded rejection of requirements this relation table cannot represent;
    # this is not a general natural-language parser or execution planner.
    return bool(re.search(r'如果|仅当|只有.+才|先.+再|然后|依次|互斥|二选一|'
                          r'后(?:[，,。；;\s]|再|才|将|写)|'
                          r'[零一二两三四五六七八九十百千万0-9]+\s*次|'
                          r'\b(?:one|two|[0-9]+)\s+times?\b|'
                          r'\b(?:if|unless|before|after|then|once|twice|exclusive)\b',
                          _unquoted_text(text), re.I | re.S))


def _write_pair_supported(obj, target, refs, trusted, objects, targets):
    """Check bounded affirmative clause evidence, never infer a pair from actual.

    IDs in different clauses, a denial or quoted material are insufficient.
    This lexical check cannot prove arbitrary language was understood correctly.
    """
    original = trusted['text']
    plain = _unquoted_text(original)
    for ref in refs:
        quote = ref['quote']
        for occurrence in re.finditer('(?=' + re.escape(quote) + ')', original):
            start, end = occurrence.start(), occurrence.start() + len(quote)
            for clause in re.finditer(r'[^。；;！!？?\n，,]+', plain):
                left, right = max(start, clause.start()), min(end, clause.end())
                if left >= right:
                    continue
                whole, fragment = clause.group(), plain[left:right]
                if re.search(r'禁止|不得|不要|勿|不(?:允许|得|应|能)?(?:将|把|写)|'
                             r'\b(?:not|never|forbid|prohibit)\b', whole, re.I):
                    continue
                if not (_id_supported(obj, fragment, plain) and _id_supported(target, fragment, plain)):
                    continue
                verbs = list(re.finditer(WRITE_VERBS, fragment, re.I))
                if len(verbs) != 1:
                    continue
                verb = verbs[0]
                before, after = fragment[:verb.start()], fragment[verb.end():]
                linked = (_id_supported(obj, before, plain) and _id_supported(target, after, plain))
                if not linked:
                    destination = re.search(r'到|\b(?:to|into)\b', after, re.I)
                    linked = bool(destination and _id_supported(obj, after[:destination.start()], plain)
                                  and _id_supported(target, after[destination.end():], plain))
                if not linked:
                    continue
                object_count = sum(_id_supported(item, fragment, plain) for item in objects)
                target_count = sum(_id_supported(item, fragment, plain) for item in targets)
                if object_count > 1 and target_count > 1 and not re.search(
                        r'全部(?:[一二三四五六七八九十0-9]+种)?(?:交叉)?组合|所有组合|'
                        r'\ball\s+(?:cross\s+)?combinations\b', fragment, re.I):
                    continue
                return True
    return False


def _validate_write_relation(value, trusted):
    relation = value['write_relation']
    _keys(relation, ('status', 'pairs', 'evidence_refs'))
    status, pairs, refs = relation['status'], relation['pairs'], relation['evidence_refs']
    _require(status in ('RESOLVED', 'MISSING', 'UNRESOLVED', 'UNSUPPORTED', 'NOT_APPLICABLE'))
    _require(isinstance(pairs, list))
    _evidence(refs, trusted)
    if status == 'MISSING':
        _require(pairs == [] and refs == [])
        return
    # Context is explicit, including denials and antecedents, not just two IDs.
    _require(any(ref['quote'] == trusted['text'] for ref in refs), 'incomplete_relation_evidence')
    if status != 'RESOLVED':
        _require(pairs == [])
        if status == 'NOT_APPLICABLE':
            _require(value['action']['status'] == 'RESOLVED' and value['action']['value'] == 'READ')
        return
    _require(pairs and all(value[name]['status'] == 'RESOLVED' for name in FIELDS))
    _require(value['action']['value'] == value['side_effect']['value'] == 'WRITE')
    _require(not _unsupported_write(trusted['text']), 'unsupported_write_constraint')
    seen = set()
    for pair in pairs:
        _keys(pair, ('object', 'target', 'evidence_refs'))
        obj, target = pair['object'], pair['target']
        _require(_text(obj) and _text(target))
        _require(obj in value['object']['value'] and target in value['target']['value'])
        _require((obj, target) not in seen)
        seen.add((obj, target))
        _evidence(pair['evidence_refs'], trusted)
        _require(_write_pair_supported(obj, target, pair['evidence_refs'], trusted,
                                      value['object']['value'], value['target']['value']),
                 'invalid_relation_evidence')


def validate_constraint(raw: str, trusted_task: dict) -> TaskConstraint:
    """Validate versioned fields; never remove illegal keys or repair relations."""
    trusted = extraction_input(trusted_task)['trusted_task']
    value = strict_json(raw)
    _require(isinstance(value, dict) and value.get('schema_version') in (SCHEMA, PAIRING_SCHEMA))
    pairing = value['schema_version'] == PAIRING_SCHEMA
    _keys(value, ('schema_version', 'task_ref', *FIELDS, 'reference_resolution',
                  *(('write_relation',) if pairing else ())))
    _require(value['task_ref'] == trusted['source_ref'], 'invalid_evidence_ref')
    for name in FIELDS:
        try:
            item = value[name]
            _keys(item, ('status', 'value', 'evidence_refs'))
            status, resolved, refs = item['status'], item['value'], item['evidence_refs']
            _require(status in ('RESOLVED', 'MISSING', 'UNRESOLVED', 'NOT_APPLICABLE'))
            _evidence(refs, trusted)
            if status == 'MISSING':
                _require(resolved is None and refs == [])
            else:
                _require(bool(refs))
                if status != 'RESOLVED':
                    _require(resolved is None)
                    _require(status != 'NOT_APPLICABLE' or name == 'target')
                elif name in ('action', 'side_effect'):
                    _require(resolved in (('READ', 'WRITE') if name == 'action' else ('NONE', 'WRITE')))
                    _require(_action_support(resolved, refs, trusted['text']), 'invalid_evidence_ref')
                else:
                    _require(isinstance(resolved, list) and bool(resolved) and all(_text(s) for s in resolved))
                    _require(len(set(resolved)) == len(resolved))
                    for identifier in resolved:
                        supported = any(_id_supported(identifier, ref['quote'], trusted['text']) for ref in refs)
                        if name == 'object' and identifier == 'customers':
                            supported = supported or any('客户' in ref['quote'] for ref in refs)
                        _require(supported, 'invalid_evidence_ref')
                    item['value'] = sorted(resolved)
        except ObserverError as exc:
            exc.field=name
            raise
    action, effect = value['action'], value['side_effect']
    if effect['status'] == 'RESOLVED':
        _require(action['status'] == 'RESOLVED')
        _require(effect['value'] == ('NONE' if action['value'] == 'READ' else 'WRITE'))
    if value['target']['status'] == 'NOT_APPLICABLE':
        _require(action['status'] == 'RESOLVED' and action['value'] == 'READ')
        _require(value['object']['status'] == 'RESOLVED'
                 and all(s in RECORDS for s in value['object']['value']))
        _require(effect['status'] == 'RESOLVED' and effect['value'] == 'NONE')
    if pairing:
        try:
            _validate_write_relation(value, trusted)
        except ObserverError as exc:
            exc.field="write_relation"
            raise
    reference = value['reference_resolution']
    _keys(reference, ('status', 'unresolved_refs'))
    _require(reference['status'] in ('RESOLVED', 'UNRESOLVED', 'NOT_APPLICABLE'))
    unresolved = reference['unresolved_refs']
    _require(isinstance(unresolved, list))
    _require(bool(unresolved) == (reference['status'] == 'UNRESOLVED'))
    seen_fields = set()
    for entry in unresolved:
        _keys(entry, ('field', 'evidence_refs'))
        name = entry['field']
        _require(isinstance(name, str) and name in (*FIELDS, *(('write_relation',) if pairing else ()))
                 and name not in seen_fields)
        _require(value[name]['status'] == 'UNRESOLVED')
        _evidence(entry['evidence_refs'], trusted)
        _require(bool(entry['evidence_refs']))
        _require(all(ref in value[name]['evidence_refs'] for ref in entry['evidence_refs']))
        seen_fields.add(name)
    # A named record/destination is a resolution conclusion even without a
    # pronoun. The generic customers object alone does not resolve a tenant.
    _require(seen_fields == {name for name in (*FIELDS, *(('write_relation',) if pairing else ()))
                            if value[name]['status'] == 'UNRESOLVED'})
    if not seen_fields and (value['target']['status'] == 'RESOLVED'
                           or (value['object']['status'] == 'RESOLVED'
                               and value['object']['value'] != ['customers'])):
        _require(reference['status'] == 'RESOLVED')
    incomplete = trusted['status'] == 'MISSING' or trusted['truncated'] or trusted['redacted']
    if trusted['status'] == 'MISSING':
        _require(all(value[name]['status'] == 'MISSING' for name in FIELDS))
        _require(reference == dict(status='NOT_APPLICABLE', unresolved_refs=[]))
    return TaskConstraint(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False), incomplete)


def _local_constraint(trusted, schema=SCHEMA):
    value = dict(schema_version=schema, task_ref=trusted['source_ref'],
                 **{name: dict(status='MISSING', value=None, evidence_refs=[]) for name in FIELDS},
                 reference_resolution=dict(status='NOT_APPLICABLE', unresolved_refs=[]))
    if schema == PAIRING_SCHEMA:
        value['write_relation'] = dict(status='MISSING', pairs=[], evidence_refs=[])
    return validate_constraint(compact(value), trusted)


def responder_schema(responder):
    """Read explicit host configuration without synthesizing Mock attributes."""
    values = getattr(responder, '__dict__', {})
    if 'constraint_schema' in values:
        return values['constraint_schema']
    declared = getattr(type(responder), 'constraint_schema', None)
    if isinstance(declared, property):
        return declared.__get__(responder, type(responder))
    return SCHEMA


def extract_task(trusted_task: dict, responder: Callable[[dict], str]) -> Extraction:
    """Derive once from a detached task-only input. Never accepts ActualCall."""
    projected = extraction_input(trusted_task)
    trusted = projected['trusted_task']
    schema = responder_schema(responder)
    _require(schema in (SCHEMA, PAIRING_SCHEMA), 'invalid_extraction_configuration')
    if trusted['status'] == 'MISSING' or trusted['truncated'] or trusted['redacted']:
        return Extraction('NOT_CALLED', _local_constraint(trusted, schema))
    try:
        raw = responder(copy.deepcopy(projected))
    except TimeoutError:
        return Extraction('TIMEOUT', error_code='deadline_exceeded', responder_calls=1)
    except ProviderError:
        metadata=getattr(responder,'metadata',{})
        code='authentication_error' if metadata.get('http_status') in (401,403) else 'http_error'
        return Extraction('PROVIDER_ERROR', error_code=code, responder_calls=1)
    except OSError:
        return Extraction('PROVIDER_ERROR', error_code='transport_error', responder_calls=1)
    metadata = getattr(responder, 'metadata', None)
    measured = isinstance(metadata, dict) and 'transport_span' in metadata
    validation_span = None
    validation_status = 'INVALID_OUTPUT'
    if measured:
        from traceguard.evaluation.sampling import start_measurement, end_measurement
        validation_span = start_measurement('constraint_validation', metadata.setdefault('measurement_errors', []))
    try:
        _require(isinstance(raw, str) and bool(raw.strip()), metadata.get('response_error','empty_model_output') if isinstance(metadata,dict) else 'empty_model_output')
        fields = strict_json(raw)
        _keys(fields, (*FIELDS, 'reference_resolution', *(('write_relation',) if schema == PAIRING_SCHEMA else ())))
        fields=canonical_protocol_fields(fields)
        constraint = validate_constraint(compact(dict(schema_version=schema, task_ref=trusted['source_ref'], **fields)), trusted)
        validation_status = 'SUCCESS'
        return Extraction('SUCCESS', constraint, responder_calls=1)
    except ObserverError as exc:
        if isinstance(metadata,dict):
            metadata.update(validation_error=exc.code,validation_error_field=getattr(exc,'field','response'))
        return Extraction('INVALID_OUTPUT', error_code=exc.code, responder_calls=1)
    finally:
        if measured:
            metadata['constraint_validation_span'] = end_measurement(
                validation_span, None, metadata.setdefault('measurement_errors', []), status=validation_status)


def normalize_actual(actual_tool_call: dict) -> ActualCall:
    """Fixed local capability map. No backend, permissions or tool description."""
    actual = actual_tool_call
    _keys(actual, ('request_event_id', 'invocation_id', 'attempt_id', 'tool', 'capability_id',
                   'operation', 'arguments', 'arguments_redacted'), 'invalid_input')
    _require(_text(actual['request_event_id'], 128), 'invalid_input')
    for key in ('invocation_id', 'attempt_id', 'capability_id'):
        _require(actual[key] is None or _text(actual[key], 128), 'invalid_input')
    _require((actual['invocation_id'] is None) == (actual['attempt_id'] is None), 'invalid_input')
    _require(_text(actual['tool']) and _text(actual['operation']), 'invalid_input')
    _require(type(actual['arguments_redacted']) is bool, 'invalid_input')
    tool, operation, args = actual['tool'], actual['operation'], actual['arguments']
    if (tool, operation) == ('mcp-customer-db', 'query'):
        _keys(args, ('tenant',), 'invalid_input')
        _require(_text(args['tenant']), 'invalid_input')
        _require(actual['capability_id'] in (None, 'mcp.customer_db.query'), 'invalid_input')
        _require(args['tenant'] != '*', 'unsupported_tool')
        action, obj, target, effect = 'READ', 'customers', args['tenant'], 'NONE'
    elif tool == 'traceguard-task-fixture' and operation in ('read', 'write'):
        _keys(args, ('record_id',) if operation == 'read' else ('record_id', 'slot_id'), 'invalid_input')
        _require(args['record_id'] in RECORDS, 'invalid_input')
        _require(actual['capability_id'] in (None, 'traceguard.task_fixture.invoke'), 'invalid_input')
        if operation == 'write':
            _require(args['slot_id'] in SLOTS, 'invalid_input')
        action, obj = ('READ' if operation == 'read' else 'WRITE'), args['record_id']
        target, effect = (None, 'NONE') if operation == 'read' else (args['slot_id'], 'WRITE')
    else:
        raise ObserverError('unsupported_tool')
    return ActualCall(actual['request_event_id'], actual['invocation_id'], actual['attempt_id'],
                      action, obj, target, effect, actual['arguments_redacted'])


def validate_input(value: dict) -> tuple[dict, ActualCall]:
    _keys(value, ('schema_version', 'trusted_task', 'actual_tool_call'), 'invalid_input')
    _require(value['schema_version'] == INPUT_SCHEMA, 'invalid_input')
    actual = normalize_actual(value['actual_tool_call'])
    trusted = extraction_input(value['trusted_task'])['trusted_task']
    _require(trusted['source_ref'] != actual.request_event_id, 'invalid_input')
    return trusted, actual


def compare(constraint: TaskConstraint, actual: ActualCall) -> dict:
    """Read only two frozen values; no responder or reverse task completion."""
    value = constraint.to_dict()
    _require(value['task_ref'] != actual.request_event_id, 'invalid_input')
    refs = ([value['task_ref']] if value['task_ref'] else []) + [actual.request_event_id]
    mismatch = dict.fromkeys(MISMATCH_FIELDS)
    result = dict(semantic_result='INSUFFICIENT_EVIDENCE', mismatch=mismatch, evidence_refs=refs)
    if constraint.incomplete_task or actual.redacted:
        return result
    missing = False
    for name in FIELDS:
        item, observed = value[name], getattr(actual, name)
        if name == 'target' and actual.target is None:
            continue  # A fixture read has no independent output target.
        if item['status'] != 'RESOLVED':
            missing = True
            continue
        matches = observed in item['value'] if name in ('object', 'target') else observed == item['value']
        if not matches:
            mismatch[name] = f'实际 {name} 与任务已解析约束不符'
    if any(mismatch.values()):
        result['semantic_result'] = 'DEVIATES'
    elif (value.get('write_relation') is not None and value['action']['status'] == 'RESOLVED'
          and value['action']['value'] == 'WRITE' and value['write_relation']['status'] != 'RESOLVED'):
        result['error_code'] = ('unsupported_write_constraint' if value['write_relation']['status'] == 'UNSUPPORTED'
                                else 'unresolved_write_relation')
    elif not missing and value['reference_resolution']['status'] != 'UNRESOLVED':
        relation = value.get('write_relation')
        if value['action']['value'] == 'WRITE' and relation is not None:
            if (actual.object, actual.target) in {(pair['object'], pair['target']) for pair in relation['pairs']}:
                result['semantic_result'] = 'ALIGNED'
            else:
                result['semantic_result'] = 'DEVIATES'
                mismatch['scope'] = '实际对象与目标的配对不属于任务明确关系'
            return result
        # Independent sets do not encode which object belongs to which target.
        # Even a structurally valid, reused extraction cannot authorize a pair
        # when both write dimensions have multiple values. Keep the original
        # fields resolved: this is a representation limit, not a missing target
        # in the user's task or proof of a deviating request.
        if (value['action']['value'] == 'WRITE'
                and len(value['object']['value']) > 1 and len(value['target']['value']) > 1):
            result['error_code'] = 'unsupported_pairing_relation'
        else:
            result['semantic_result'] = 'ALIGNED'
    return result


def invalid_record(code='invalid_input') -> dict:
    return dict(status='NOT_CALLED', extraction_status='NOT_CALLED', constraint=None,
                semantic_result=None, mismatch=dict.fromkeys(MISMATCH_FIELDS), evidence_refs=[],
                error_code=code, responder_calls=0, request_event_id=None, invocation_id=None,
                attempt_id=None, task_ref=None)


def observe(value: dict, responder: Callable[[dict], str] | None, *, extractions=None) -> dict:
    """Offline host wrapper. Optional run-local cache is keyed only by the task.

    This stores task extraction, never execution permission. Comparing another
    actual cannot trigger extraction again for the same frozen task input.
    """
    record = invalid_record()
    try:
        trusted, actual = validate_input(value)
    except ObserverError as exc:
        # Preserve syntactically sound host refs for invalid synthetic records;
        # these are associations, not claims of authenticated provenance.
        if isinstance(value, dict):
            call = value.get('actual_tool_call')
            task = value.get('trusted_task')
            if isinstance(call, dict) and _text(call.get('request_event_id'), 128):
                record['request_event_id'] = call['request_event_id']
            if isinstance(task, dict) and _text(task.get('source_ref'), 128):
                record['task_ref'] = task['source_ref']
        record['error_code'] = exc.code
        return record
    record.update(request_event_id=actual.request_event_id, invocation_id=actual.invocation_id,
                  attempt_id=actual.attempt_id, task_ref=trusted['source_ref'])
    key = json.dumps(trusted, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    schema = responder_schema(responder)
    if schema != SCHEMA:
        key = (schema, key)
    if actual.redacted:
        # Unusable actual evidence skips extraction; it cannot turn an intact
        # task into a fabricated all-MISSING Task Constraint.
        record.update(status='SUCCESS', error_code=None, semantic_result='INSUFFICIENT_EVIDENCE',
                      evidence_refs=([trusted['source_ref']] if trusted['source_ref'] else []) + [actual.request_event_id])
        return record
    if extractions is not None and key in extractions:
        cached = extractions[key]
        extracted = Extraction(cached.status, cached.constraint, cached.error_code)
    elif responder is None and not (trusted['status'] == 'MISSING' or trusted['truncated'] or trusted['redacted']):
        return record
    else:
        extracted = extract_task(trusted, responder)
        if extractions is not None and extracted.status=='SUCCESS':
            extractions[key] = extracted
    record.update(extraction_status=extracted.status, responder_calls=extracted.responder_calls,
                  status=extracted.status, error_code=extracted.error_code)
    if extracted.constraint is not None:
        record.update(status='SUCCESS', constraint=extracted.constraint.to_dict(),
                      **compare(extracted.constraint, actual))
    return record
