"""TraceGuard Docker 后端：Linux CLI 和 AF_UNIX 使用同一固定 socket；无权限回退。"""
import datetime
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import threading
import time
from urllib.parse import quote
import uuid

ROOT = Path(__file__).resolve().parents[1]
SOCKET = '/mnt/wsl/docker-desktop/shared-sockets/guest-services/docker.proxy.sock'
CLI = '/mnt/wsl/docker-desktop/cli-tools/usr/bin/docker'
PROFILE = ROOT / '.local/engine.json'

def selected_state(root):
    """显式环境变量优先；新终端读取操作者选定记录，不猜最近实例。"""
    local = Path(root).resolve() / '.local'
    selected = os.environ.get('TRACEGUARD_STATE_DIR')
    marker = local / 'current-instance.json'
    if selected is None and marker.exists():
        record = json.loads(marker.read_text())
        relative = record.get('state_dir')
        if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
            raise ValueError('STATE_PATH_INVALID：当前实例记录必须使用 .local 内的相对路径')
        selected = str(local / relative)
    if selected is None:
        candidates = ([local] if (local / 'instance.json').exists() else [])
        candidates += [p.parent for p in local.glob('**/instance.json') if p.parent != local]
        if len(candidates) > 1 or candidates and candidates[0] != local:
            raise ValueError('STATE_SELECTION_REQUIRED：先用 select --state-dir 选择实例，或设置 TRACEGUARD_STATE_DIR')
        selected = str(local)
    path = Path(selected).resolve()
    if not path.is_relative_to(local):
        raise ValueError('STATE_PATH_INVALID：状态目录必须位于当前产品 .local 内')
    return path

def profile():
    if not PROFILE.is_file():
        raise ValueError('ENGINE_NOT_BOUND：先运行 traceguard.py bind --engine-id <实际UUID>')
    return json.loads(PROFILE.read_text())

def bound_engine_id():
    return profile()['engine_id']

ENGINE_ID = None  # No machine UUID embedded in the distributable product.
CLI_CONFIG = ROOT / 'cli-config'


def trace(**row):
    path = os.environ.get('TRACEGUARD_NATIVE_TRACE')
    if path:
        with Path(path).open('a') as stream:
            stream.write(json.dumps(dict(utc_ns=time.time_ns(), pid=os.getpid(), **row))+'\n')


def failure(layer, command, stdout=b'', stderr=b'', **fields):
    folder = ROOT / '.local/private/native-failures' / uuid.uuid4().hex
    folder.mkdir(parents=True)
    record = dict(layer=layer, command=command, utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), **fields)
    for name, raw in [('stdout', stdout), ('stderr', stderr)]:
        (folder/(name+'.bin')).write_bytes(raw)
        record[name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    (folder/'receipt.json').write_text(json.dumps(record, ensure_ascii=False, indent=2)+'\n')
    return str(folder)


def cli_argv(args):
    # Callers supply a Docker subcommand, never a second global endpoint/config.
    if not args or args[0].startswith('-'):
        raise ValueError('必须指定 Docker 子命令；端点只能由原生后端指定')
    p = profile()
    return [p['docker_cli'], '--host', 'unix://'+p['socket'], '--config', str(CLI_CONFIG), *args]


def run_cli(*args, timeout=60, check=True):
    command = cli_argv(list(args))
    trace(layer='linux-cli', executable=command[0], socket=profile()['socket'], command=list(args))
    try:
        result = subprocess.run(command, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        location = failure('linux-cli', list(args), error.stdout or b'', error.stderr or b'',
                           returncode=None, native_exit='UNKNOWN_TIMEOUT', timeout_seconds=timeout)
        raise TimeoutError('原生 CLI 超时；原字节：'+location) from error
    if result.returncode:
        location = failure('linux-cli', list(args), result.stdout, result.stderr,
                           returncode=result.returncode, timeout_seconds=timeout)
        if check:
            raise RuntimeError('原生 CLI 非零退出；原字节：'+location)
    try:
        return result.stdout.decode('utf-8')
    except UnicodeDecodeError as error:
        location = failure('linux-cli-decode', list(args), result.stdout, result.stderr,
                           returncode=result.returncode, error=repr(error))
        raise RuntimeError('CLI 输出不能严格解码；原字节：'+location) from error


class Engine(http.client.HTTPConnection):
    """一个真实 Unix HTTP 连接，沿用有界请求及单连接复用，无 dial-stdio。"""
    def __init__(self, timeout=10, socket_path=None, expected_engine=None):
        super().__init__('localhost', timeout=timeout)
        self._limit = timeout
        self._condition = threading.Condition()
        self._deadline = None
        self._expired = False
        self._closed = False
        self._watch = None
        selected = profile() if socket_path is None else {'socket': socket_path, 'engine_id': expected_engine}
        self._socket_path = selected['socket']
        self.expected_engine = selected['engine_id']
        if self.expected_engine is None or self.get('/info')['ID'] != self.expected_engine:
            self.close()
            raise ValueError('ENGINE_ID_MISMATCH：实际端点与显式绑定不一致')

    def connect(self):
        trace(layer='unix-api-connect', socket=self._socket_path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock

    def _monitor(self):
        with self._condition:
            while not self._closed:
                if self._deadline is None:
                    self._condition.wait()
                    continue
                delay = self._deadline-time.monotonic()
                if delay > 0:
                    self._condition.wait(delay)
                    continue
                self._expired = True
                self._deadline = None
                sock = self.sock
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

    def _call(self, method, route, body=None, allow_missing=False):
        raw = b''
        status = None
        trace(layer='unix-api-request', socket=self._socket_path, method=method, path=route)
        with self._condition:
            if self._closed:
                raise RuntimeError('Engine 连接已关闭')
            if self._watch is None:
                self._watch = threading.Thread(target=self._monitor, daemon=True)
                self._watch.start()
            self._expired = False
            self._deadline = time.monotonic()+self._limit
            self._condition.notify()
        try:
            headers = {} if body is None else {'Content-Type': 'application/x-tar', 'Content-Length': str(len(body))}
            self.request(method, route, body=body, headers=headers)
            response = self.getresponse()
            status = response.status
            chunks = []
            try:
                while chunk := response.read1(65536):
                    chunks.append(chunk)
                if response.length not in (None, 0):
                    raise http.client.IncompleteRead(b'', response.length)
            except http.client.IncompleteRead as error:
                chunks.append(error.partial)
                raise
            finally:
                raw = b''.join(chunks)
            if self._expired:
                raise TimeoutError('Engine 请求超过总截止时间')
            if status == 404 and allow_missing:
                return None
            if status != 200:
                raise RuntimeError(('Engine HTTP status', status))
            return raw
        except BaseException as error:
            location = failure('unix-api', [method, route], raw, b'', http_status=status,
                               native_exit='NOT_A_PROCESS', timeout_seconds=self._limit,
                               timed_out=self._expired or isinstance(error, (TimeoutError, socket.timeout)), error=repr(error))
            if self._expired or isinstance(error, (TimeoutError, socket.timeout)):
                raise TimeoutError('原生 API 超时；原字节：'+location) from error
            raise RuntimeError('原生 API 失败；原字节：'+location) from error
        finally:
            with self._condition:
                self._deadline = None
                self._condition.notify()

    def get(self, path):
        raw = self._call('GET', path)
        try:
            return json.loads(raw) if raw.startswith((b'{', b'[')) else raw.decode('utf-8')
        except (ValueError, UnicodeDecodeError) as error:
            location = failure('unix-api-decode', ['GET', path], raw, error=repr(error), http_status=200)
            raise RuntimeError('API 响应不能严格解码；原字节：'+location) from error

    def put_archive(self, cid, path, body):
        route = '/containers/'+quote(cid, safe='')+'/archive?path='+quote(path, safe='')+'&noOverwriteDirNonDir=1'
        self._call('PUT', route, body)
        return dict(status=200, method='PUT', path=route)

    def archive(self, cid, path):
        route = '/containers/'+quote(cid, safe='')+'/archive?path='+quote(path, safe='')
        raw = self._call('GET', route, allow_missing=True)
        if raw is None:
            return None
        with tarfile.open(fileobj=io.BytesIO(raw)) as stream:
            entries = [entry for entry in stream.getmembers() if entry.isfile()]
            if len(entries) != 1:
                raise RuntimeError('archive 必须只包含一个文件')
            return stream.extractfile(entries[0]).read()

    def close(self):
        with self._condition:
            self._closed = True
            self._deadline = None
            self._condition.notify()
        super().close()
        if self._watch is not None and self._watch is not threading.current_thread():
            self._watch.join(timeout=1)
