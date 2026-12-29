"""Host元数据上下文不能替换正在使用的回放轨迹。全部本地替身，供应商POST=0。"""
import base64,contextlib,io,json,runpy,sys
from pathlib import Path
from unittest.mock import patch
root=Path(__file__).resolve().parents[1];tracks={'ongoing-a':[{'content':'original a'}],'ongoing-b':[{'content':'original b'}]};original=json.loads(json.dumps(tracks));calls=[]
class Reply:
 def __init__(self,body,headers=None):self.status=200;self.headers=headers or {};self.body=json.dumps(body).encode()
 def __enter__(self):return self
 def __exit__(self,*args):pass
 def read(self):return self.body
class Opener:
 def open(self,request,timeout):
  calls.append(request.full_url);body=json.loads(request.data)
  if request.full_url.endswith('/admin/trajectories'):tracks.clear();tracks.update(body['trajectories']);return Reply({'count':len(tracks)})
  if request.full_url.endswith('/login'):return Reply({'access_token':'synthetic-session-only'})
  assert request.full_url.endswith('/run');return Reply({'content':'synthetic completion'},{'X-Trace-Id':'synthetic-context'})
command=base64.b64encode(json.dumps({'op':'context','relations':[]}).encode()).decode()
with patch('urllib.request.build_opener',return_value=Opener()),patch.object(sys,'argv',['trusted_host.py',command]),contextlib.redirect_stdout(io.StringIO()) as output:runpy.run_path(str(root/'adapters/trusted_host.py'),run_name='__main__')
assert tracks==original,'普通Host上下文创建替换了运行中的轨迹'
assert not any('/admin/trajectories' in url for url in calls),'普通上下文不得调用桩轨迹管理'
assert json.loads(output.getvalue())['context_id']=='synthetic-context'
print('Host普通上下文不改变并发回放轨迹：PASS；供应商POST=0')
