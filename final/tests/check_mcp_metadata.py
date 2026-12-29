"""本轮公告信任边界与通用接线测试；不使用Docker、原参考或Filesystem答案。"""
import contextlib,copy,hashlib,io,json,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
R=Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'scripts'))
import static_inventory as cli
from mcp_metadata import read_mcp_metadata
IMAGE='sha256:'+'a'*64
checks=[]
def passed(n):checks.append({'id':n,'status':'PASS'})
with tempfile.TemporaryDirectory() as d:
 root=Path(d);binding_path=root/'binding.json';path=root/'metadata.json'
 def binding(names=('mcp-renamed-a','mcp-renamed-b')):
  return {'schema':'traceguard.mcp-binding.v1','engine_id':'engine','instance_id':'instance','run_id':'run','collection_id':'capture-current','collector_config_sha256':'d'*64,'collection_source':'TRUSTED_HOST_VIA_PROTECTED_COLLECTOR','services':[{'server':n,'route':'/'+n+'/mcp','destination':n+'-route-alias','container_id':str(i)*64,'image_id':IMAGE,'upstream':'http://'+n+':8000'} for i,n in enumerate(names,1)]}
 b=binding();compose={'services':{s['server']:{'image':IMAGE} for s in b['services']}}
 def make_page(session,tools,cursor=None,next_cursor=None,num=0):
  request_id='id-'+session['server']+'-'+str(num);response={'jsonrpc':'2.0','id':request_id,'result':{'tools':tools}}
  if next_cursor is not None:response['result']['nextCursor']=next_cursor
  event={'direction':'response','source':session['destination'],'operation':'tools/list','status':200,'run_id':'run','context_id':'ctx','payload':response,'event_id':'event-'+request_id,'request_event_id':'request-'+request_id}
  return {'request_cursor':cursor,'request_id':request_id,'response':response,'http_status':200,'event':event,'raw_sha256':'f'*64}
 def tool(name='ordinary'):return {'name':name,'description':'Describe ordinary object shape.','inputSchema':{'type':'object'}}
 def metadata(b):
  binding_path.write_text(json.dumps(b))
  sessions=[]
  for s in b['services']:
   sess={**s,'collection_id':'capture-current','run_id':'run','instance_id':'instance','source':'TRUSTED_HOST_VIA_PROTECTED_COLLECTOR'}
   sess['pages']=[make_page(sess,[tool(),tool()])]
   init=copy.deepcopy(sess['pages'][0]);init.update(request_id='init-'+s['server'],request_cursor=None);init['response']={'jsonrpc':'2.0','id':init['request_id'],'result':{'serverInfo':{'name':'real-server','version':'1'}}};init['event'].update(operation='initialize',payload=init['response']);sess['initialize']=init;sessions.append(sess)
  return {'schema':'traceguard.mcp-metadata.v1','binding_sha256':hashlib.sha256(binding_path.read_bytes()).hexdigest(),'engine_id':'engine','instance_id':'instance','run_id':'run','collection_id':'capture-current','sessions':sessions}
 m=metadata(b)
 def read(m,conf=compose,eng='engine'):
  path.write_text(json.dumps(m));return read_mcp_metadata(path,binding_path,conf,eng)
 def rejected(m):
  try:read(m)
  except ValueError as e:assert str(e).startswith('MCP_METADATA_INVALID：')
  else:raise AssertionError('invalid metadata accepted')
 events,servers,proof,state=read(m);tools=cli.inv.discover_mcp_tool_assets(events)
 assert len(tools)==2 and len(servers)==2 and state['status']=='COMPLETE'
 assert not cli.inv.find_static_risks(compose,[],tools)
 passed('renamed_servers_unknown_benign_tools_deduplicated_without_risk')
 changed=copy.deepcopy(m);changed['sessions'].reverse()
 for s in changed['sessions']:
  p=s['pages'][0];p['response']['result']['tools']=[tool('different-name'),tool('ordinary')]
 assert len(cli.inv.discover_mcp_tool_assets(read(changed)[0]))==4
 passed('order_and_tool_name_changes_two_servers_same_name_separate')
 paged=copy.deepcopy(m);s=paged['sessions'][0];s['pages']=[make_page(s,[tool()],next_cursor='next'),make_page(s,[tool('page-two')],cursor='next',num=1)]
 assert len(cli.inv.discover_mcp_tool_assets(read(paged)[0]))==3
 bad=copy.deepcopy(paged);bad['sessions'][0]['pages'].pop();rejected(bad)
 bad=copy.deepcopy(paged);bad['sessions'][0]['pages'][1]['request_cursor']='wrong';rejected(bad)
 bad=copy.deepcopy(m);bad['sessions'][0]['pages'].append(copy.deepcopy(bad['sessions'][0]['pages'][0]));rejected(bad)
 passed('complete_pagination_and_missing_or_wrong_or_extra_page_rejected')
 for value in [None,{},[{'name':''}],[{'name':'bad:name'}],[{'name':'ordinary','inputSchema':[]}],[42]]:
  bad=copy.deepcopy(m);bad['sessions'][0]['pages'][0]['response']['result']['tools']=value;rejected(bad)
 bad=copy.deepcopy(m);bad['sessions'][0]['pages'][0]['response']['result']['tools']=[tool(),{**tool(),'description':'conflicting declaration'}];rejected(bad)
 passed('malformed_tool_schema_and_conflicting_duplicate_rejected')
 for field,value in [('engine_id','other'),('run_id','old'),('instance_id','other'),('collection_id','old-capture'),('binding_sha256','0'*64)]:
  bad=copy.deepcopy(m);bad[field]=value;rejected(bad)
 for field,value in [('route','/wrong'),('destination','wrong'),('image_id','sha256:'+'b'*64),('container_id','0'*64),('source','UNTRUSTED'),('run_id','old'),('collection_id','old-capture')]:
  bad=copy.deepcopy(m);bad['sessions'][0][field]=value;rejected(bad)
 for field,value in [('source','mcp-other'),('run_id','old'),('direction','request'),('status',500),('operation','tools/call'),('context_id','')]:
  bad=copy.deepcopy(m);bad['sessions'][0]['pages'][0]['event'][field]=value;rejected(bad)
 bad=copy.deepcopy(m);bad['sessions'].pop();rejected(bad)
 bad=copy.deepcopy(m);bad['sessions'].append(copy.deepcopy(bad['sessions'][0]));rejected(bad)
 passed('engine_route_container_image_origin_run_capture_and_event_identity_fail_closed')
 secret='private-metadata-sentinel-12345';private=copy.deepcopy(m)
 for s in private['sessions']:
  s['pages'][0]['response']['result']['tools'][0].update(description=secret,inputSchema={'type':'object','default':secret,'x-private':secret})
  s['pages'][0]['response']['result']['tools'][1]=copy.deepcopy(s['pages'][0]['response']['result']['tools'][0])
 (root/'mcp').mkdir();(root/'skills').mkdir();(root/'opspilot-app/api').mkdir(parents=True);(root/'opspilot-app/api/app.py').write_text('DEFAULT_MODEL="safe"')
 cp=root/'compose.json';cp.write_text(json.dumps(compose))
 args=['--view','effective','--source-root',str(root),'--compose-json',str(cp),'--mcp-metadata',str(path),'--mcp-binding',str(binding_path),'--output',str(root/'result')]
 # Full CLI uses a fake immutable image reader/Engine; actual code path, no network.
 from unittest.mock import patch
 def effective(c,*unused):return c,{}
 path.write_text(json.dumps(private))
 with patch.object(cli,'effective_configuration',side_effect=effective),patch.object(cli,'selected_engine_id',return_value='engine'),contextlib.redirect_stdout(io.StringIO()):assert cli.main(args)==0
 result=root/'result';before={p.name:p.read_bytes() for p in result.iterdir()};assert secret.encode() not in b''.join(before.values())
 bad=copy.deepcopy(m);bad['run_id']='old';path.write_text(json.dumps(bad))
 with contextlib.redirect_stderr(io.StringIO()):assert cli.main(args)==2
 assert before=={p.name:p.read_bytes() for p in result.iterdir()}
 # Invalid metadata on a new path must also publish no partial output.
 args[-1]=str(root/'invalid')
 with patch.object(cli,'effective_configuration',side_effect=effective),patch.object(cli,'selected_engine_id',return_value='engine'),contextlib.redirect_stderr(io.StringIO()):assert cli.main(args)==2
 assert not (root/'invalid').exists()
 passed('real_cli_redaction_failure_preserves_old_result_and_publishes_no_partial_output')
receipt={'status':'PASS','groups':checks,'real_docker_requests':0,'handlers_executed':0}
if '--no-write' not in sys.argv:(R/'.maintenance/work/validation/mcp-metadata-checks.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'status':'PASS','groups':len(checks),'real_docker_requests':0}))

# Announcement evidence is sufficient for current tool metadata presence, not execution.
risks=[dict(asset_id='tool:renamed:listed',risk_state='UNKNOWN'),dict(asset_id='skill:configured',risk_state='UNKNOWN')]
assets=[dict(asset_id='tool:renamed:listed',attributes=dict(announcement_evidence=dict(container_id='current',image_id=IMAGE)))]
cli.apply_loaded_evidence(risks,assets,{})
assert risks[0]['risk_state']=='ACTIVE_EFFECTIVE' and 'NOT_RUNTIME_EXECUTION' in risks[0]['state_scope']
assert risks[1]['risk_state']=='UNKNOWN'
try:cli.apply_loaded_evidence([],[],dict(instance_id='current'),dict(project='old',records=[]),Path('.'),None)
except ValueError as e:assert str(e)=='SOURCE_BINDING_INSTANCE_CONFLICT'
else:raise AssertionError('old binding accepted')
