"""HTTP/stdio transport to the unmodified, frozen official filesystem server.

No mapping, authorization, task registration, credentials, or ledger access.
The backend network is the access boundary; every received request is recorded.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import threading
import time

proc = subprocess.Popen(['/fs-runtime/node','/fs-runtime/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js','/tg-fs'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
lock = threading.Lock()
log = Path('/fs-evidence/ingress.jsonl')

def exchange(raw):
    proc.stdin.write(raw.strip()+'\n');proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:raise RuntimeError('filesystem stdio closed')
        value = json.loads(line)
        if 'id' in value:return line.encode()

initial = exchange(json.dumps({'jsonrpc':'2.0','id':'bridge-init','method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'traceguard-transport-research','version':'06'}}}))
Path('/fs-evidence/initialize.json').write_bytes(initial)
proc.stdin.write(json.dumps({'jsonrpc':'2.0','method':'notifications/initialized'})+'\n');proc.stdin.flush()

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers();self.wfile.write(b'{"status":"ready"}')
    def do_POST(self):
        raw=self.rfile.read(int(self.headers['Content-Length']))
        with lock:
            with log.open('a') as f:f.write(json.dumps({'phase':'INGRESS','raw_hex':raw.hex(),'time_ns':time.monotonic_ns()})+'\n')
            response=exchange(raw.decode())
            with log.open('a') as f:f.write(json.dumps({'phase':'RESPONSE','raw_hex':response.hex(),'time_ns':time.monotonic_ns()})+'\n')
        self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(response)));self.end_headers()
        try:self.wfile.write(response)
        except (BrokenPipeError,ConnectionResetError):pass
    def log_message(self,*args):pass

ThreadingHTTPServer(('0.0.0.0',8000),Handler).serve_forever()
