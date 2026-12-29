import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { createRuntimeSessions } from '../python/ui/lib/runtime-session.mjs'
import { renderDashboard, renderCurrentResults, renderRequestDetail } from '../python/ui/src/render.mjs'
import { createInitialState, reduceState } from '../python/ui/src/app-state.mjs'
import { loadConsoleEvidence } from '../python/ui/lib/current-evidence.mjs'
import { createRequestDetails } from '../python/ui/lib/live-request.mjs'
import { loadLiveEvidence } from '../python/ui/lib/evidence-loader.mjs'
import { createEvidenceReader } from '../python/ui/lib/evidence-page.mjs'
import { readFile } from 'node:fs/promises'

test('CLI-only UP with a selected session shows read-only history without reset/run controls', () => {
  const html = renderDashboard({...createInitialState(), liveStatus: {cli_only:true,
    runtime:'UP',run_id:'traceguard-test',session_ready:false,task:{state:'IDLE'},sessions:[]},
    liveEvidence:{session_selected:true,events:{status:'available',records:[{event_id:'request',direction:'request',operation:'read'}],range:{scope:'recent'}}}})
  assert.match(html, /工作区空闲 · 调用活动按账本独立更新/)
  assert.doesNotMatch(html, /请先重置|请先启动|data-action="live-control"|data-action="live-scenario-select"/)
  assert.match(html, /近期工具调用/)
  assert.doesNotMatch(html,/data-event-type="request"/)
})

test('LIVE renders ledger times in Asia/Shanghai without a time zone label', () => {
  const observedAt = '2026-12-10T18:01:03.563600Z'
  const request = {event_id:'request', direction:'request', operation:'read', observed_at:observedAt}
  const html = renderDashboard({...createInitialState(),
    liveStatus:{cli_only:true, runtime:'UP', run_id:'traceguard-test', sessions:[]},
    liveEvidence:{session_selected:true, traffic:{status:'available',range:{loaded_count:1},records:[{request}]}},
  })

  assert.match(html, /2026-12-11 02:01:03\.564/)
  assert.doesNotMatch(html, /UTC\+8|北京时间/)
  assert.equal(request.observed_at, observedAt)
})

test('CPU uses every signed pair and the supplied mean instead of the old host-normalized schema', () => {
  const sample = (mean) => ({console:{status:'available', data:{formal:{provenance:{version:'test'},
    counts:{TP:2,TN:8,FP:0,FN:0},refusals:3,refused_cases:2,
    rpc:{n:3,max_ms:7},task:{n:10,max_ms:29},
    cpu:{mean_delta_pp:mean,threshold_pp:5,pairs:[-2,8,1,7,-3,9,2,6,-1,11,3,4].map((n,i)=>({baseline:i*2+1,protected:i*2+2,delta_pp:n}))},
    business:{opspilot_completed:6,baseline_not_found:2},workload:{normal_tasks:8,control_tasks:2,target_rate:3},
    static:{STATIC_ASSET_DISCOVERY:{TP:4,FP:0,FN:0},STATIC_ASSET_RISK:{TP:1,TN:3,FP:0,FN:0}}}}}})
  const first=renderCurrentResults(sample(3.75)), second=renderCurrentResults(sample(4.25))
  assert.match(first,/2026-10-23 正式提交结果/)
  assert.match(first,/4\.839/)
  assert.match(first,/控制台录制批次 · test/)
  assert.match(first,/单核百分点/)
  for (const value of ['-2.000000','8.000000','-3.000000','9.000000','-1.000000','11.000000','3.750000','23 / 24','12 对算术平均']) assert.ok(first.includes(value),value)
  assert.ok(second.includes('4.250000'))
  assert.doesNotMatch(first,/主机归一化|分母为.*逻辑 CPU/)
})

test('snapshot corruption fails closed and declaration/current/functional inventories remain separate',async()=>{
  const root=await mkdtemp(path.join(tmpdir(),'traceguard-console-'))
  try {
    assert.equal((await loadConsoleEvidence(root)).status,'missing')
    const data=JSON.parse(await readFile(new URL('../python/artifacts/console/evidence.json',import.meta.url),'utf8'))
    data.formal.cpu.pairs=[-2,8,1,7,-3,9,2,6,-1,11,3,4].map((delta_pp,i)=>({baseline:i*2+1,protected:i*2+2,delta_pp}))
    data.formal.cpu.mean_delta_pp=data.formal.cpu.pairs.reduce((s,p)=>s+p.delta_pp,0)/12
    const folder=path.join(root,'artifacts/console');await mkdir(folder,{recursive:true})
    const file=path.join(folder,'evidence.json')
    await writeFile(file,JSON.stringify(data))
    const result=await loadConsoleEvidence(root);assert.equal(result.status,'available')
    assert.equal(result.data.formal.cpu.pairs.length,12)
    assert.equal(result.data.formal.cpu.pairs[9].delta_pp,11)
    assert.strictEqual(await loadConsoleEvidence(root),result)
    let state=reduceState(createInitialState(),{type:'load-succeeded',evidence:{console:result,inventory_views:data.inventories}})
    assert.equal(state.evidence.assets.data.asset_count,data.inventories.effective.asset_count)
    const current=state.evidence.assets.data.provenance.instance
    state=reduceState(state,{type:'inventory-view-selected',view:'functional'})
    assert.equal(state.evidence.assets.data.asset_count,data.inventories.functional.asset_count)
    assert.equal(state.evidence.assets.data.provenance,data.inventories.functional.provenance)
    state=reduceState(state,{type:'inventory-view-selected',view:'source'})
    assert.equal(state.evidence.assets.data.asset_count,data.inventories.source.asset_count)
    data.formal.cpu.pairs[0].delta_pp=-7
    data.formal.cpu.mean_delta_pp=data.formal.cpu.pairs.reduce((s,p)=>s+p.delta_pp,0)/data.formal.cpu.pairs.length
    await writeFile(file,JSON.stringify(data))
    const changed=await loadConsoleEvidence(root)
    assert.equal(changed.status,'available');assert.equal(changed.data.formal.cpu.pairs[0].delta_pp,-7)
    assert.ok(renderCurrentResults({console:changed}).includes('-7.000000'))
    data.examples[0].detail.run_id='foreign-run'
    await writeFile(file,JSON.stringify(data))
    assert.equal((await loadConsoleEvidence(root)).status,'invalid')
    await writeFile(file,'{"schema":"broken"}')
    const broken=await loadConsoleEvidence(root);assert.equal(broken.status,'invalid');assert.equal(broken.data,null)
    const html=renderCurrentResults({console:broken})
    assert.doesNotMatch(html,/PASS|<dd>0<\/dd>/)
  } finally {await rm(root,{recursive:true})}
})

test('request detail only joins the selected run, redacts editing bodies, escapes fields and caches on demand',async()=>{
  const root=await mkdtemp(path.join(tmpdir(),'traceguard-detail-'))
  try {
    const folder=path.join(root,'trusted-runtime');await mkdir(folder)
    const request={event_id:'request-1',direction:'request',run_id:'run-a',context_id:'ctx',invocation_id:'inv',attempt_id:'attempt',permission_snapshot_id:'permission',operation:'<b>tool</b>'}
    const store=async(name,rows)=>writeFile(path.join(folder,name+'.jsonl'),rows.map(r=>JSON.stringify(r)+'\n').join(''))
    await store('events',[request,{...request,run_id:'run-b',operation:'FOREIGN_REQUEST'},
      {run_id:'run-b',direction:'decision',request_event_id:'request-1',payload:{decision:'FOREIGN_DECISION'}},
      {run_id:'run-a',context_id:'ctx',attempt_id:'attempt',direction:'decision',request_event_id:'request-1',payload:{decision:'block'},status:403}])
    await store('contexts',[{kind:'context',ref:{run_id:'run-a',context_id:'ctx'},tool_relation_binding:[{action:'EDIT_FILE_V1',object:'PRIVATE_EDIT_BODY',target:'filesystem-v1'}]},
      {kind:'context',ref:{run_id:'run-b',context_id:'ctx'},context_status:'FOREIGN_CONTEXT'}])
    const rel={request_event_id:'request-1',attempt_id:'attempt',context_id:'ctx',permission_snapshot_id:'permission'}
    await store('relations',[{...rel,review:{status:'ALLOW',actual:{action:'EDIT_FILE_V1',object:'PRIVATE_EDIT_BODY',target:'filesystem-v1'}}},
      {...rel,run_id:'run-b',review:{status:'FOREIGN_RELATION'}}])
    await store('executions',[
      {request_event_id:'request-1',attempt_id:'attempt',execution_phase:'NotSent'},
      {request_event_id:'request-1',attempt_id:'another-attempt',execution_phase:'ResponseReceived'},
      {request_event_id:'other-request',attempt_id:'attempt',execution_phase:'DispatchStarted'},
      {request_event_id:'request-1',attempt_id:'attempt',run_id:'run-b',execution_phase:'OutcomeUnknown'},
    ])
    const reader=createRequestDetails(), result=await reader.load(root,'run-a','request-1')
    assert.equal(result.status,'available');assert.equal(result.data.related.length,1);assert.equal(result.data.relations.length,1)
    assert.equal(result.data.relations[0].review.actual_relations[0].action,'EDIT_FILE_V1')
    assert.equal(result.data.side_effects,null)
    assert.doesNotMatch(JSON.stringify(result),/FOREIGN_|PRIVATE_EDIT_BODY/)
    const html=renderRequestDetail(result)
    assert.ok(html.includes('&lt;b&gt;tool&lt;/b&gt;'));assert.ok(!html.includes('<b>tool</b>'))
    assert.deepEqual(result.data.executions.map(row=>row.execution_phase),['NotSent'])
    assert.equal(result.data.executions[0].attempt_id,'attempt')
    assert.match(html,/NotSent/)
    const scans=reader.metrics.scans
    assert.equal((await reader.load(root,'run-a','request-1')).status,'available')
    assert.equal(reader.metrics.scans,scans);assert.equal(reader.metrics.cache_hits,1)
    assert.equal((await reader.load(root,'run-c','request-1')).status,'missing')
    assert.equal((await reader.load(root,'run-a','../escape')).status,'invalid')
  } finally {await rm(root,{recursive:true})}
})

test('original bounded evidence pages keep their generation and reject stale cursors',async()=>{
  const root=await mkdtemp(path.join(tmpdir(),'traceguard-pages-'))
  try {
    const file=path.join(root,'events.jsonl');await writeFile(file,'{"id":1}\n{"id":2}\n')
    const reader=createEvidenceReader(),first=await reader.page(root,'events.jsonl',{limit:1})
    const cursor={offset:first.range.next_offset,generation:first.range.generation,limit:1}
    assert.equal((await reader.page(root,'events.jsonl',cursor)).rows[0].id,2)
    await writeFile(file,'{"id":3}\n{"id":4}\n{"id":5}\n')
    assert.equal((await reader.page(root,'events.jsonl',cursor)).restart_required,true)
  } finally {await rm(root,{recursive:true})}
})

test('desktop polish keeps one page h1, real section anchors and every asset in the collapsed graph workspace',async()=>{
  const data=JSON.parse(await readFile(new URL('../python/artifacts/console/evidence.json',import.meta.url),'utf8'))
  const evidence={console:{status:'available',data},inventory_views:data.inventories}
  const loaded=reduceState(createInitialState(),{type:'load-succeeded',evidence})
  const state={...loaded,liveStatus:{cli_only:true,runtime:'UP',run_id:'test',session_ready:false,task:{state:'IDLE'},sessions:[]}}
  for(const activeView of ['live','validated','semantic']){
    const html=renderDashboard({...state,activeView})
    assert.equal((html.match(/<h1[ >]/g)||[]).length,1,activeView)
    assert.match(html,/<strong class="brand-name">TraceGuard <span>3\.0<\/span><\/strong>/)
    if(activeView==='validated'){
      const nav=html.match(/data-section-nav[\s\S]*?<\/nav>/)[0]
      const ids=[...nav.matchAll(/href="#([^"]+)"/g)].map(m=>m[1])
      const positions=ids.map(id=>html.indexOf(`id="${id}"`))
      assert.ok(positions.every(p=>p>=0))
      assert.deepEqual(positions,[...positions].sort((a,b)=>a-b))
      assert.match(html,/data-action="back-to-top" hidden/)
      assert.match(html,/<details class="panel asset-graph"[^>]*data-details-key="asset-graph:effective"[^>]*>/)
      assert.doesNotMatch(html,/<details class="panel asset-graph"[^>]*\bopen\b/)
      assert.equal((html.match(/class="select-card asset-card/g)||[]).length,data.inventories.effective.asset_count)
      assert.match(html,/data-scroll-key="assets:effective:all"/)
    }
  }
})

test('LIVE accepts selected literal paths and rejects foreign ownership and symlinks', async () => {
  const temporary = await mkdtemp(path.join(tmpdir(), 'traceguard-live-'))
  const previous = process.env.TRACEGUARD_LIVE_RUNTIME_ROOT
  try {
    const repo = path.join(temporary, 'product')
    const root = path.join(temporary, 'state with + sign', 'runtime')
    const id = 'traceguard-test'
    const directory = path.join(root, id)
    await mkdir(directory, { recursive: true })
    process.env.TRACEGUARD_LIVE_RUNTIME_ROOT = root
    const record = source => `export TRACEGUARD_RUN_ID=${id}\nexport TRACEGUARD_COMPOSE_PROJECT=${id}\nexport TRACEGUARD_ARTIFACTS_ROOT=${directory}\nexport TRACEGUARD_SOURCE_ROOT=${source}\nexport TRACEGUARD_AGENT_RANGE_ROOT=${repo}/testbed/agent-range\nexport TRACEGUARD_RUNTIME_PROFILE=full\n`
    await writeFile(path.join(directory, 'runtime.env'), record(path.join(repo, 'src')))
    const sessions = createRuntimeSessions(repo)
    assert.equal((await sessions.select(id)).root, directory)
    await writeFile(path.join(directory, 'runtime.env'), record('/foreign/src'))
    await assert.rejects(sessions.select(id), /ownership mismatch/)
    await symlink(directory, path.join(root, 'traceguard-alias'))
    await assert.rejects(sessions.select('traceguard-alias'), /path mismatch/)
  } finally {
    if (previous === undefined) delete process.env.TRACEGUARD_LIVE_RUNTIME_ROOT
    else process.env.TRACEGUARD_LIVE_RUNTIME_ROOT = previous
    await rm(temporary, { recursive: true })
  }
})

test('event and request status follows explicit decisions, never HTTP, permission or test PASS', () => {
  const history = (record) => renderDashboard({...createInitialState(),liveStatus:{cli_only:true,runtime:'UP',run_id:'test',task:{state:'IDLE'},sessions:[]},
    liveEvidence:{session_selected:true,events:{status:'available',records:[record],range:{scope:'page'}}}})
  const detail = (record,extra={}) => renderRequestDetail({status:'available',data:{run_id:'test',
    request:{event_id:'request',operation:'initialize',permission_status:'VALID',semantic_mode:'Shadow'},
    related:[record],relations:[],executions:[],...extra}})
  for (const [record,state,label] of [
    [{direction:'decision',decision:'BLOCK',verdict:'PASS'},'blocked','策略拒绝'],
    [{direction:'decision',decision:'block',enforcement_status:'APPLIED'},'blocked','已阻断'],
    [{direction:'response',decision:'Allow'},'allowed','已放行'],
    [{direction:'response',results:{business:'success'}},'completed','已完成'],
    [{direction:'request',decision:'ALERT'},'alert','告警'],
    [{direction:'dispatch',execution_phase:'DispatchStarted'},'processing','处理中'],
    [{direction:'request',operation:'initialize',decision:null,results:{business:'unknown'}},'unknown','未判定'],
    [{direction:'response',status:200,permission_status:'VALID',verdict:'PASS'},'unknown','未判定'],
    [{direction:'response',status:403},'unknown','未判定'],
  ]) {
    for (const html of [history(record),detail(record)]) {
      assert.match(html,new RegExp(`data-outcome="${state}"`))
      assert.match(html,new RegExp(`class="outcome-label">${label}</span>`))
      if(state!=='allowed')assert.doesNotMatch(html,/class="outcome-label">已放行/)
    }
  }
  assert.match(history({direction:'response',decision:'block'}),/data-event-type="response" data-outcome="blocked"/)
  assert.match(detail({direction:'response',status:200},{relations:[{review:{status:'ALLOW'}}]}),/data-outcome="allowed"/)
  assert.match(detail({decision:'block',verdict:'PASS'},{relations:[{review:{status:'ALLOW'}}]}),/data-outcome="blocked"/)
  assert.match(detail({decision:'alert'},{relations:[{review:{status:'ALLOW'}}]}),/data-outcome="alert"/)
})

test('recorded cases expose real request status even while collapsed',async()=>{
  const data=JSON.parse(await readFile(new URL('../python/artifacts/console/evidence.json',import.meta.url),'utf8'))
  const loaded=reduceState(createInitialState(),{type:'load-succeeded',evidence:{console:{status:'available',data},inventory_views:data.inventories}})
  for(const activeView of ['validated','semantic']) {
    const html=renderDashboard({...loaded,activeView})
    assert.match(html,/<details class="console-case outcome-card" data-outcome="blocked"[^>]*><summary>已阻断请求[\s\S]*?class="outcome-label">已阻断<\/span><\/summary>/)
    assert.match(html,/<details class="console-case outcome-card" data-outcome="allowed"[^>]*><summary>ToolNode读取两个真实文件[\s\S]*?class="outcome-label">已放行<\/span><\/summary>/)
    assert.match(html,/<details class="console-case outcome-card" data-outcome="unknown"[^>]*><summary>正常工具调用[\s\S]*?class="outcome-label">未判定<\/span><\/summary>/)
    assert.match(html,/<details class="console-case outcome-card" data-outcome="blocked"[^>]*><summary>可信Host撤销后拒绝[\s\S]*?class="outcome-label">策略拒绝<\/span><\/summary>/)
  }
})

test('recent tool traffic joins both request and attempt and counts real calls only', async () => {
  const root=await mkdtemp(path.join(tmpdir(),'traceguard-traffic-'))
  try {
    const folder=path.join(root,'trusted-runtime')
    await mkdir(folder)
    const first={run_id:'run',channel:'mcp',direction:'request',event_id:'r-a',attempt_id:'a',
      destination:'mcp-filesystem-v1',operation:'read_multiple_files',payload:{method:'tools/call'}}
    const second={...first,event_id:'r-b',attempt_id:'b'}
    const reply={run_id:'run',direction:'response',request_event_id:'r-a',attempt_id:'a',
      channel:'mcp',upstream_forwarded:true,status:500}
    const deny={...reply,direction:'decision',request_event_id:'r-b',attempt_id:'b',
      status:200,upstream_forwarded:false,enforcement_status:'APPLIED',payload:{decision:'block'}}
    const store=(name,rows)=>writeFile(path.join(folder,name+'.jsonl'),rows.map(r=>JSON.stringify(r)+'\n').join(''))
    await store('events',[first,reply,second,deny,{...first,event_id:'list',payload:{method:'tools/list'}},
      {...first,event_id:'elsewhere',run_id:'other'}])
    await store('executions',[
      {request_event_id:'r-a',attempt_id:'a',execution_phase:'ResponseReceived'},
      {request_event_id:'r-b',attempt_id:'a',execution_phase:'ResponseReceived'},
      {request_event_id:'r-b',attempt_id:'b',execution_phase:'NotSent'},
    ])
    const live=await loadLiveEvidence({repoRoot:root,sessionRoot:'.',sessionReady:true,runId:'run',
      reader:createEvidenceReader(),recent:true,liveTraffic:true})
    assert.deepEqual(live.traffic.records.map(r=>[r.request.event_id,r.executions.map(e=>e.execution_phase)]),
      [['r-a',['ResponseReceived']],['r-b',['NotSent']]])
    const html=renderDashboard({...createInitialState(),liveStatus:{cli_only:true,runtime:'UP',run_id:'run'},liveEvidence:live})
    assert.match(html,/已放行/)
    assert.match(html,/执行前拒绝/)
    assert.match(html,/工具已响应/)
    assert.match(html,/未派发/)
    assert.doesNotMatch(html,/tools\/list/)
  } finally {await rm(root,{recursive:true})}
})
