"""可关闭的串行校准采样；不调用模型、不授予权限、不使用信号。"""
from datetime import datetime, timezone
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import uuid

from traceguard.evaluation import normalize_cpu, parse_size

_sink_lock = threading.Lock()


def clock_domain():
    domain = dict(clock='CLOCK_MONOTONIC', boot_id=None, time_namespace=None)
    errors = []
    for key, reader in (('boot_id', lambda: Path('/proc/sys/kernel/random/boot_id').read_text().strip()),
                        ('time_namespace', lambda: os.readlink('/proc/self/ns/time'))):
        try: domain[key] = reader()
        except OSError as exc:
            if isinstance(exc, TimeoutError): raise
            errors.append(dict(stage=key, error=type(exc).__name__))
    if errors: domain['measurement_error'] = errors
    return domain


def stamp(*, read_domain=True):
    return dict(utc=datetime.now(timezone.utc).isoformat(), monotonic_ns=time.monotonic_ns(),
                process_cpu_ns=time.process_time_ns(),
                pid=os.getpid(), clock_domain=clock_domain() if read_domain else None,thread_name=threading.current_thread().name,
                main_thread=threading.current_thread() is threading.main_thread())


def begin_span(kind, **refs):
    return dict(span_id=uuid.uuid4().hex, kind=kind, start=stamp(), **refs)


def finish_span(span, **fields):
    end=stamp()
    points = [span['start'], *span.get('points', {}).values(), end]
    errors=list(span.get('measurement_error', []))+[e for point in points for e in (point.get('clock_domain') or {}).get('measurement_error',[])]
    return dict(span, end=end, elapsed_ms=(end['monotonic_ns']-span['start']['monotonic_ns'])/1e6,
                process_cpu_seconds_delta=(end['process_cpu_ns']-span['start']['process_cpu_ns'])/1e9,
                measurement_valid=not errors, clock_comparability='same_process_only' if errors else 'known_domain',
                measurement_error=errors, **fields)


def measurement_error(errors, stage, exc):
    # 不再读取失败的 /proc 元数据，也不把异常消息/凭据写入观测记录。
    errors.append(dict(kind='measurement_error',stage=stage,error=type(exc).__name__,errno=getattr(exc,'errno',None),observed=stamp(read_domain=False)))


def emit_measurement(sink, value, errors):
    metadata_errors=(value.get('observed',{}).get('clock_domain') or {}).get('measurement_error',[])
    for error in value.get('measurement_error',[])+metadata_errors:
        errors.append(dict(kind='measurement_error',**error))
    try: sink(value)
    except OSError as exc:
        if isinstance(exc, TimeoutError): raise
        measurement_error(errors, 'optional_sink', exc)


def start_measurement(kind, errors, **refs):
    try: return begin_span(kind, **refs)
    except OSError as exc:
        if isinstance(exc, TimeoutError): raise
        measurement_error(errors, kind+'_start', exc)
        return None


def end_measurement(span, sink, errors, **fields):
    if span is None: return None
    try: value=finish_span(span, **fields)
    except OSError as exc:
        if isinstance(exc, TimeoutError): raise
        measurement_error(errors, span['kind']+'_end', exc)
        return None
    if sink is not None: emit_measurement(sink, value, errors)
    else:
        errors.extend(dict(kind='measurement_error',**e) for e in value.get('measurement_error',[]))
    return value


def configured_sink():
    """Only host configuration enables the optional, separate timing log."""
    destination = os.environ.get('TRACEGUARD_MEASUREMENTS')
    if not destination:
        return None
    flag = os.environ.get('TRACEGUARD_MEASUREMENT_FLAG')
    if flag:
        try:
            if Path(flag).read_text(encoding='utf-8').strip() != 'on':
                return None
        except OSError:
            return None
    path = Path(destination)
    def append(value):
        with _sink_lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(value, ensure_ascii=False, separators=(',', ':'))+'\n')
    return append


def mark_measurement(span, name, errors, **refs):
    if span is None:
        return
    span.update(refs)
    try:
        span.setdefault('points', {})[name] = stamp()
    except OSError as exc:
        if isinstance(exc, TimeoutError): raise
        measurement_error(errors, name, exc)
        span.setdefault('measurement_error', []).append(dict(stage=name, error=type(exc).__name__))


@contextmanager
def measured_span(kind, sink, errors, **refs):
    """An optional interval; preserve the original result and exception."""
    span = start_measurement(kind, errors, **refs) if sink is not None else None
    failure = None
    try:
        yield span
    except BaseException as exc:
        failure = type(exc).__name__
        raise
    finally:
        if sink is not None:
            end_measurement(span, sink, errors, error=failure)


def process_sample(pid):
    raw=Path(f'/proc/{pid}/stat').read_text();fields=raw[raw.rfind(')')+2:].split()
    ticks=os.sysconf('SC_CLK_TCK')
    status={line.split(':',1)[0]:line.split(':',1)[1].strip() for line in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in line}
    return dict(kind='process_resource', observed=stamp(), measured_pid=pid,
                user_cpu_seconds=int(fields[11])/ticks, system_cpu_seconds=int(fields[12])/ticks,
                cpu_seconds=(int(fields[11])+int(fields[12]))/ticks,
                rss_bytes=int(status['VmRSS'].split()[0])*1024,
                memory_semantics='Linux /proc/PID/status VmRSS，单位 bytes')


def summarize_process(samples, *, logical_cpus):
    if not samples:return dict(n=0, cpu=None, rss=None, missing_reason='无进程采样')
    if len({s['measured_pid'] for s in samples})!=1:raise ValueError('cannot combine distinct PID peaks')
    ordered=sorted(samples,key=lambda s:s['observed']['monotonic_ns']);first,last=ordered[0],ordered[-1]
    seconds=(last['observed']['monotonic_ns']-first['observed']['monotonic_ns'])/1e9
    cpu=normalize_cpu(last['cpu_seconds']-first['cpu_seconds'],seconds,logical_cpus) if seconds>0 else None
    return dict(n=len(ordered),pid=first['measured_pid'],window_start=first['observed'],window_end=last['observed'],
        cpu_seconds_delta=last['cpu_seconds']-first['cpu_seconds'],wall_seconds=seconds,cpu=cpu,
        rss_mean_bytes=sum(s['rss_bytes'] for s in ordered)/len(ordered),rss_max_sample_bytes=max(s['rss_bytes'] for s in ordered),
        sample_intervals_ms=[(b['observed']['monotonic_ns']-a['observed']['monotonic_ns'])/1e6 for a,b in zip(ordered,ordered[1:])],
        limitation='同PID Agent/Guard/fixture及采样线程合计；未扣采样开销，RSS最大样本不是连续峰值')


class ResourceSampler:
    def __init__(self, sink, *, pids, containers=(), interval_seconds=1, errors=None):
        self.sink=sink;self.pids=sorted(set(pids));self.containers=list(containers)
        self.errors=errors if errors is not None else []
        self.interval_seconds=interval_seconds;self.stop_event=threading.Event();self.thread=None

    def sample_processes(self, **refs):
        result=[]
        for pid in self.pids:
            try:value=process_sample(pid)
            except (OSError,KeyError,ValueError) as exc:
                if isinstance(exc, TimeoutError): raise
                measurement_error(self.errors, 'process_resource', exc)
                value=dict(kind='process_resource_error',observed=stamp(read_domain=False),measured_pid=pid,error=type(exc).__name__)
            value.update(refs);emit_measurement(self.sink,value,self.errors);result.append(value)
        return result

    def sample_containers(self):
        if not self.containers:return
        span=start_measurement('container_collection', self.errors)
        try:
            result=subprocess.run(['docker','stats','--no-stream','--no-trunc','--format','{{json .}}',*self.containers],
                                  capture_output=True,text=True,timeout=5)
            if result.returncode:raise OSError('docker_stats_failed')
            for line in result.stdout.splitlines():
                row=json.loads(line)
                emit_measurement(self.sink,dict(kind='container_resource',container_id=row['ID'],container_name=row['Name'],
                    requested_container_ids=self.containers,collection_start=span['start'] if span else None,observed=stamp(),
                    cpu_docker_percent=float(row['CPUPerc'].rstrip('%')),
                    memory_usage_bytes=parse_size(row['MemUsage'].split('/')[0].strip()),raw=row,
                    memory_semantics='docker stats CLI MemUsage，非进程RSS；采样时刻为CLI观测，内部统计窗未知'),self.errors)
        except (OSError,ValueError,KeyError,subprocess.TimeoutExpired) as exc:
            if isinstance(exc, TimeoutError): raise
            measurement_error(self.errors, 'container_resource', exc)
            emit_measurement(self.sink,dict(kind='container_resource_error',observed=stamp(read_domain=False),requested_container_ids=self.containers,error=type(exc).__name__),self.errors)
        finally:end_measurement(span,self.sink,self.errors)

    def _run(self):
        while not self.stop_event.is_set():
            self.sample_processes(reason='periodic');self.sample_containers()
            if self.errors: break
            self.stop_event.wait(self.interval_seconds)

    def start(self):
        self.thread=threading.Thread(target=self._run,name='resource-sampler',daemon=True);self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:self.thread.join(timeout=7)
        if self.thread and self.thread.is_alive():raise RuntimeError('resource_sampler_not_stopped')
