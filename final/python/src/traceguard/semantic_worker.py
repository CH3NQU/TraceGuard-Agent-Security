"""Task-only persistent extraction worker; optional isolated network responder.

The stdio relay receives no credential. Only the responder reads the private key
file and makes verified HTTPS calls through the existing CompletionClient.
"""
import argparse
from contextlib import contextmanager
from decimal import Decimal
import fcntl
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler,HTTPServer
from traceguard.semantic_observer import ObserverError,strict_json
from traceguard.task_alignment import extract_task,PAIRING_SCHEMA,extraction_input
from traceguard.task_extractor import TaskExtractorResponder,CONVERGED_PAIRING_PROMPT_VERSION


def extract(task,responder):
    value=extract_task(task,responder)
    return dict(status=value.status,constraint=value.constraint.to_dict() if value.constraint else None,
                error_code=value.error_code,responder_calls=value.responder_calls,
                model_metadata=dict(getattr(responder,'metadata',{})))


def sensitive_input(task):
    text=task.get('text') or ''
    key=os.environ.get('DEEPSEEK_API_KEY','')
    return bool((key and key in text) or re.search(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|\b\d{7,}\b|-----BEGIN .*PRIVATE KEY-----|(?i:password|passwd|pwd|passphrase|api[_-]?key|secret|token)["\s]*[:=]["\s]*\S+',text) or re.search(r'(?i)\b(?:Bearer|Basic)\s+\S+',text))


def unavailable(code):
    return dict(status='UNAVAILABLE',constraint=None,error_code=code,responder_calls=0,model_metadata={})


# Actual workers share this append-only journal/lock on the daemon filesystem.
# Host-side delivery copies are snapshots and are never imported by this worker.
PRICE_RECORD = dict(model='deepseek-flash', checked='2026-10-22',
    cny_source='https://api-docs.deepseek.com/zh-cn/quick_start/pricing/',
    usd_source='https://api-docs.deepseek.com/quick_start/pricing/',
    policy='peak input cache miss for all input; conservative estimate, not invoice',
    input_cny_per_million=2, output_cny_per_million=8,
    input_usd_per_million='0.3', output_usd_per_million='1.2')


def _rows(path):
    if not path.exists():return []
    if path.stat().st_size>4194304:raise ObserverError('budget_journal_size')
    raw=path.read_bytes()
    if raw and not raw.endswith(b'\n'):raise ObserverError('budget_journal_incomplete')
    try:return [strict_json(s) for s in raw.decode().splitlines() if s.strip()]
    except (ObserverError,UnicodeError):raise ObserverError('budget_journal_invalid') from None


def _append(path,value):
    with path.open('a') as stream:
        os.chmod(path,0o600)
        stream.write(json.dumps(value,separators=(',',':'))+'\n');stream.flush();os.fsync(stream.fileno())


@contextmanager
def _budget_lock(journal):
    journal.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with journal.with_suffix('.lock').open('a') as lock:
        os.chmod(lock.name,0o600);fcntl.flock(lock,fcntl.LOCK_EX)
        try:yield
        finally:fcntl.flock(lock,fcntl.LOCK_UN)


def _settlement(receipt):
    usage=receipt.get('usage',{})
    ti,to=usage.get('input_tokens'),usage.get('output_tokens')
    if (receipt.get('actual_post') is not True or receipt.get('response_model')!='deepseek-flash'
        or not isinstance(receipt.get('response_id'),str) or not receipt['response_id']
        or type(ti)is not int or type(to)is not int or min(ti,to)<0):return None
    return dict(kind='settlement',id=receipt['id'],response_id=receipt['response_id'],usage=usage,
        estimated_cny=float((Decimal(ti)*2+Decimal(to)*8)/1000000),
        estimated_usd=float((Decimal(ti)*Decimal('0.3')+Decimal(to)*Decimal('1.2'))/1000000),
        actual_post=True,price_record=PRICE_RECORD,settled_ns=time.time_ns())


def _account(journal,settle=True):
    records=_rows(journal);reservations={};settlements={}
    for row in records:
        rid=row.get('id')
        if not isinstance(rid,str) or not rid:raise ObserverError('budget_journal_binding')
        dest=settlements if row.get('kind')=='settlement' else reservations
        if row.get('kind') not in ('reservation','settlement') or rid in dest:raise ObserverError('budget_journal_duplicate')
        dest[rid]=row
    if not set(settlements)<=set(reservations):raise ObserverError('budget_journal_binding')
    if settle:
        responses={}
        for receipt in _rows(journal.with_suffix('.responses.jsonl')):
            rid=receipt.get('id')
            if rid in responses:raise ObserverError('budget_response_duplicate')
            responses[rid]=receipt
        provider_ids={v.get('response_id') for v in settlements.values()}
        for rid,receipt in responses.items():
            if rid not in reservations or rid in settlements:continue
            value=_settlement(receipt)
            if value is not None and value['response_id'] not in provider_ids:
                _append(journal,value);settlements[rid]=value;provider_ids.add(value['response_id'])
    cny=Decimal(0);usd=Decimal(0)
    for rid,reservation in reservations.items():
        item=settlements.get(rid,reservation)
        cn=item.get('estimated_cny',.04);us=item.get('estimated_usd') if rid in settlements else item.get('usd_budget_reservation',.02)
        if type(cn) not in (int,float) or type(us) not in (int,float) or not (0<=cn<=2 and 0<=us<=2):raise ObserverError('budget_cost_invalid')
        cny+=Decimal(str(cn));usd+=Decimal(str(us))
    return dict(reservations=len(reservations),settled=len(settlements),unsettled=len(reservations)-len(settlements),
        confirmed_worker_posts=sum(v.get('actual_post') is True for v in settlements.values()),
        estimated_cny=float(cny),estimated_usd=float(usd),ids=set(reservations))


def _post_ceiling():
    raw=os.environ.get('TRACEGUARD_API_POST_CEILING','100')
    if not raw.isascii() or not raw.isdecimal() or not 1<=int(raw)<=100:
        raise ObserverError('api_budget_configuration')
    return int(raw)


def budget_snapshot(journal):
    with _budget_lock(journal):
        value=_account(journal);value.pop('ids');value['post_ceiling']=_post_ceiling();return value


def reserve(journal,identity):
    with _budget_lock(journal):
        value=_account(journal)
        if identity in value['ids']:raise ObserverError('duplicate_request_id')
        if value['reservations']>=_post_ceiling() or Decimal(str(value['estimated_cny']))+Decimal('.04')>2 or Decimal(str(value['estimated_usd']))+Decimal('.02')>2:
            raise ObserverError('api_budget_exhausted')
        _append(journal,dict(kind='reservation',id=identity,provider='DeepSeek',model='deepseek-flash',
            estimated_cny=.04,usd_budget_reservation=.02,started_ns=time.time_ns()))


def complete(journal,receipt):
    with _budget_lock(journal):
        _append(journal.with_suffix('.responses.jsonl'),receipt)
        _account(journal)


def handle_extraction(request,responder,journal):
    if not isinstance(request,dict) or set(request)!={'id','trusted_task','budget_ms'}:return unavailable('worker_schema')
    identity=request['id']
    if not isinstance(identity,str) or not identity or len(identity)>128:return unavailable('worker_request_id')
    task=extraction_input(request['trusted_task'])['trusted_task']
    if not os.environ.get('DEEPSEEK_API_KEY'):return unavailable('missing_credential')
    if sensitive_input(task):return unavailable('sensitive_task_withheld')
    try:reserve(journal,identity)
    except ObserverError as exc:return unavailable(exc.code)
    try:
        result=extract(task,responder)
    except Exception:
        # Keep the uncertain reservation. The next independent request can recover.
        return unavailable('worker_extraction_error')
    metadata=result['model_metadata'];usage=metadata.get('usage',{})
    metadata.update(worker_request_id=identity,provider='DeepSeek',provider_endpoint='https://api.deepseek.com/chat/completions',actual_post=bool(metadata.get('post_submitted')))
    result['responder_calls']=int(metadata['actual_post'])
    # No task/secret bodies in operational records. Keep shape and validation facts.
    raw=metadata.pop('raw_output',None);metadata.pop('request_payload',None)
    if isinstance(raw,str):
        metadata['output_bytes']=len(raw.encode())
        try:
            parsed=strict_json(raw)
            metadata['output_structure']={k:{'status':v.get('status'),'value_type':type(v.get('value')).__name__} if isinstance(v,dict) else type(v).__name__ for k,v in parsed.items()} if isinstance(parsed,dict) else type(parsed).__name__
        except ObserverError:metadata['output_structure']='invalid_json'
    receipt=dict(id=identity,status=result['status'],actual_post=metadata['actual_post'],usage=usage,
        response_model=metadata.get('response_model'),response_id=metadata.get('provider_response_id'),
        elapsed_ms=metadata.get('elapsed_ms'),finish_reason=metadata.get('finish_reason'),
        error_code=result.get('error_code'),validation_error_field=metadata.get('validation_error_field'),
        http_status=metadata.get('http_status'))
    complete(journal,receipt)
    return result


def serve(args):
    if args.key_file:
        key=Path(args.key_file)
        if key.stat().st_mode&0o077:raise ValueError('secret_file_permissions')
        os.environ['DEEPSEEK_API_KEY']=key.read_text().strip()
    responder=TaskExtractorResponder(constraint_schema=PAIRING_SCHEMA,prompt_version=CONVERGED_PAIRING_PROMPT_VERSION,measure=True)
    journal=Path(args.journal);journal.parent.mkdir(parents=True,exist_ok=True)
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            value=budget_snapshot(journal) if self.path=='/budget' else {'status':'ready'}
            self.send_response(200);self.end_headers();self.wfile.write(json.dumps(value).encode())
        def do_POST(self):
            result=unavailable('invalid_input');identity=None
            try:
                length=int(self.headers.get('Content-Length','0'))
                if length<1 or length>16384:raise ValueError('input_size')
                request=strict_json(self.rfile.read(length).decode())
                if set(request)!={'id','trusted_task','budget_ms'}:raise ValueError('worker_schema')
                identity=request['id'];task=extraction_input(request['trusted_task'])['trusted_task']
                result=handle_extraction(request,responder,journal)
            except ObserverError as exc:
                result=unavailable(exc.code)
            except Exception as exc:
                result=unavailable('worker_'+type(exc).__name__)
            body=json.dumps(dict(id=identity,**result),ensure_ascii=False,separators=(',',':')).encode()
            self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
        def log_message(self,*args):pass
    host,port=args.listen.rsplit(':',1)
    try:HTTPServer((host,int(port)),Handler).serve_forever()
    finally:responder.close()


def relay(endpoint):
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for line in sys.stdin:
        try:
            request=strict_json(line)
            raw=line.encode();req=urllib.request.Request(endpoint,data=raw,headers={'Content-Type':'application/json'})
            with op.open(req,timeout=30) as response:
                body=response.read(131073)
            if len(body)>131072:raise ValueError('worker_response_size')
            result=strict_json(body.decode())
            if result.get('id')!=request.get('id'):raise ValueError('worker_response_binding')
        except Exception:
            result=dict(id=locals().get('request',{}).get('id'),**unavailable('semantic_transport_error'))
        print(json.dumps(result,ensure_ascii=False,separators=(',',':')),flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--connect');p.add_argument('--listen');p.add_argument('--key-file');p.add_argument('--journal',default='/artifacts/measurements/semantic-api.jsonl');args=p.parse_args()
    if bool(args.connect)==bool(args.listen):p.error('choose --connect or --listen')
    if args.connect:relay(args.connect)
    else:serve(args)

if __name__=='__main__':main()
