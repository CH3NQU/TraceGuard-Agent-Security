"""Host UI byte bridge: one persistent process, bytes copied once, no ledger decoding."""
import base64,json,pathlib,sys,time
root=pathlib.Path('/experiment-artifacts');offsets={};keys={}
while True:
    for relative in ('trusted-runtime/events.jsonl','trusted-runtime/contexts.jsonl','trusted-runtime/relations.jsonl','trusted-runtime/executions.jsonl'):
        path=root/relative
        try:
            st=path.stat();key=(st.st_dev,st.st_ino);offset=offsets.get(relative,0)
            reset=keys.get(relative)!=key or st.st_size<offset
            if reset:offset=0
            with path.open('rb') as stream:
                stream.seek(offset);chunk=stream.read(1024*1024)
            if chunk or reset:
                print(json.dumps(dict(path=relative,offset=offset,reset=reset,data=base64.b64encode(chunk).decode())),flush=True)
                offsets[relative]=offset+len(chunk);keys[relative]=key
        except FileNotFoundError:pass
    time.sleep(1)
