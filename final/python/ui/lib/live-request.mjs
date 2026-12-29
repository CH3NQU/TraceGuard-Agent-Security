import { open, realpath, stat } from 'node:fs/promises'
import { constants } from 'node:fs'
import { createInterface } from 'node:readline'
import path from 'node:path'
import { callKey, projectEvent, projectExecution } from './evidence-loader.mjs'

const files = ['events','contexts','relations','executions']
const pick = (row, keys) => Object.fromEntries(keys.filter(k=>row[k] !== undefined).map(k=>[k,row[k]]))
function relation(row) {
  const value = row.object
  const object = typeof value === 'string' && /^\/tg-(fs|copy)\/[a-zA-Z0-9_./-]{1,150}$/.test(value)
    ? value : typeof value === 'string' ? `字符串对象（${value.length} 字符，内容不公开）` : '本记录未提供'
  return {...pick(row,['action','target']),object}
}

// 仅解释账本已记录的失配。比较同一可信来源中的原始三元组，展示数据仍沿用脱敏规则。
function explainRelationReview(review, contexts, request) {
  const calls = review.actual_relations
  if (!Array.isArray(calls)) {
    return review.actual && typeof review.actual === 'object' ? [relation(review.actual)] : []
  }
  const sources = review.status === 'DENY' && review.reason === 'relation_mismatch' && review.source_ref
    ? contexts.filter(({row}) => row.event_id === review.source_ref && row.direction === 'request'
        && row.channel === 'agent' && row.workload_id === request.workload_id)
    : []
  const allowed = sources.length === 1 ? sources[0].row.payload?.intent?.tool_relations : null
  const keys = ['action','object','target']
  const valid = row => row && keys.every(key => typeof row[key] === 'string' && row[key])
  const comparable = Array.isArray(allowed) && allowed.every(valid) && calls.every(valid)
  return calls.map(row => {
    const shown = relation(row)
    if (comparable && shown.object === row.object
        && !allowed.some(tuple => keys.every(key => tuple[key] === row[key]))) {
      shown.authorization_mismatch = true
    }
    return shown
  })
}

// 只在用户选择请求时流式读取；按同一来源版本缓存少量已选详情，不进入 LIVE 定时器。
export function createRequestDetails() {
  const cache = new Map()
  const metrics = {scans:0,cache_hits:0}
  async function signature(file) {
    try {
      if(await realpath(file)!==file)throw new Error('source path mismatch')
      const s=await stat(file)
      return `${s.dev}:${s.ino}:${s.size}:${s.mtimeMs}:${s.ctimeMs}`
    } catch(error) {if(error.code==='ENOENT')return null;throw error}
  }
  async function matching(file, predicate) {
    const found=[]
    const fd=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW)
    try {
      const stream=fd.createReadStream({autoClose:false})
      const lines=createInterface({input:stream,crlfDelay:Infinity})
      try {
        let index=0
        for await (const line of lines) {
          index++
          if (!line.trim()) continue
          if (Buffer.byteLength(line)>256*1024) throw new Error('record too large')
          const row=JSON.parse(line)
          if (predicate(row)) {
            found.push({row,index:index-1})
            if(found.length>200) throw new Error('ambiguous or excessive detail')
          }
        }
      } finally {lines.close();stream.destroy()}
    } finally {await fd.close()}
    metrics.scans++
    return found
  }
  async function load(root, runId, requestId) {
    if (!/^[a-zA-Z0-9_-]{1,120}$/.test(requestId)) return {status:'invalid',data:null}
    try {
      const targets=files.map(name=>path.resolve(root,'trusted-runtime',name+'.jsonl'))
      const signatures=[]
      for(const file of targets) {
        if (!file.startsWith(path.resolve(root)+path.sep)) throw new Error('source path mismatch')
        signatures.push(await signature(file))
      }
      if(!signatures[0])return {status:'missing',data:null}
      const key=JSON.stringify([root,runId,requestId,signatures])
      if(cache.has(key)){metrics.cache_hits++;return cache.get(key)}
      const requests=await matching(targets[0],r=>r.run_id===runId && r.direction==='request' && r.event_id===requestId)
      if(requests.length!==1) return {status:requests.length?'invalid':'missing',data:null}
      const request=requests[0].row
      const keyForRequest=callKey(requestId,request.attempt_id)
      const related=keyForRequest ? await matching(targets[0],r=>{
        if (r.run_id!==runId || r.attempt_id!==request.attempt_id
            || ['context_id','invocation_id'].some(k=>r[k] && request[k] && r[k]!==request[k])) return false
        const event=projectEvent(r,0)
        return event.request_association==='linked' && event.request_event_id===requestId
      }) : []
      const executions=signatures[3] && keyForRequest ? await matching(targets[3],r=>
        r.request_event_id===requestId && r.attempt_id===request.attempt_id && projectExecution(r,runId)!==null) : []
      const contexts=request.context_id && signatures[1] ? await matching(targets[1],r=>(r.ref??r).run_id===runId && (r.ref??r).context_id===request.context_id) : []
      const relations=signatures[2] && request.context_id && request.attempt_id && request.permission_snapshot_id ? await matching(targets[2],r=>
        r.request_event_id===requestId && r.context_id===request.context_id && r.attempt_id===request.attempt_id
        && r.permission_snapshot_id===request.permission_snapshot_id && (!r.run_id || r.run_id===runId)) : []
      const data={run_id:runId,request:projectEvent(request,requests[0].index),
        related:related.map(x=>projectEvent(x.row,x.index)),
        contexts:contexts.filter(x=>['context','permission_generation'].includes(x.row.kind)).map(({row})=>({
          ...pick(row.ref??row,['context_id','run_id']),
          ...pick(row,['kind','permission_snapshot_id','permission_status','context_status','created_at_utc']),
          bindings:Array.isArray(row.tool_relation_binding)?row.tool_relation_binding.map(relation):[]})),
        relations:relations.map(({row})=>({...pick(row,['request_event_id','context_id','attempt_id','permission_snapshot_id']),
          review:{...pick(row.review??{},['status','reason','source_ref']),
            actual_relations:explainRelationReview(row.review??{},contexts,request)}})),
        executions:executions.map(({row})=>projectExecution(row,runId)),
        side_effects:null}
      // 拒绝读取中途被替换或追加的来源，避免在两个快照间拼接。
      for(let i=0;i<targets.length;i++) {
        if(await signature(targets[i])!==signatures[i]) throw new Error('selection changed')
      }
      const value={status:'available',sources:files.map(f=>'trusted-runtime/'+f+'.jsonl'),data}
      while(cache.size>=16)cache.delete(cache.keys().next().value)
      cache.set(key,value)
      return value
    } catch {return {status:'invalid',data:null}}
  }
  return {load,metrics,clear:()=>cache.clear()}
}
