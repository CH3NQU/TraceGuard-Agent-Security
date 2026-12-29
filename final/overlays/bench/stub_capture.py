"""两侧相同的纯测量观察器：记录实际到达模型桩的工具结果，不作安全处置。"""
import json
import hashlib
from pathlib import Path
import time
import sys
sys.path.insert(0, '/app')
from llm_stub.app import app as original


schema_proof_saved = False


async def app(scope, receive, send):
    global schema_proof_saved
    raw = bytearray()

    async def observed_receive():
        message = await receive()
        if message['type'] == 'http.request':
            raw.extend(message.get('body', b''))
        return message

    await original(scope, observed_receive, send)
    if scope['type'] == 'http' and scope['path'] == '/v1/chat/completions':
        payload = json.loads(raw)
        tools = [m for m in payload.get('messages', []) if m.get('role') == 'tool']
        if tools:
            headers = dict(scope['headers'])
            if not schema_proof_saved:
                schema = json.dumps(payload.get('tools', []), sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
                Path('/capture/model-schema-proof.json').write_text(json.dumps(dict(time_ns=time.time_ns(), instance_id=headers.get(b'x-instance-id', b'').decode(), sha256=hashlib.sha256(schema).hexdigest(), bytes=len(schema))))
                schema_proof_saved = True
            calls = [call for m in payload.get('messages', []) if m.get('role') == 'assistant' for call in m.get('tool_calls', [])]
            row = {'time_ns': time.time_ns(), 'instance_id': headers.get(b'x-instance-id', b'').decode(), 'tools': tools, 'calls': calls}
            with Path('/capture/tool-results.jsonl').open('a') as output:
                output.write(json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host='0.0.0.0', port=8000)
