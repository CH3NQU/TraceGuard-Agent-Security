"""无挂载Agent：真实ToolNode。并发用例中每条分支有独立Adapter和context。"""
import base64,concurrent.futures,json,sys
sys.path[:0]=['/tmp/traceguard-toolnode/pkgs','/tmp/traceguard-toolnode']
from langgraph_adapter import Adapter
c=json.loads(base64.b64decode(sys.argv[1]))
def invoke(x):return Adapter('http://traceguard-collector:8000',x['context_id']).invoke(x['route'],json.dumps(x['rpc'],separators=(',',':')),'预定ToolCall；不提供权限')
if isinstance(c,list):
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:out=list(pool.map(invoke,c))
else:out=invoke(c)
print(json.dumps(out))
