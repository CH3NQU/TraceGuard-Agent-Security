// 当前已录制结果的只读公开投影；不读取原始请求、模型消息或身份凭据。
import { readFile, stat, realpath } from 'node:fs/promises'
import path from 'node:path'
import { CURRENT_CAMPAIGN_ROOT, CONSOLE_EVIDENCE_PATH } from '../shared/dashboard-contract.mjs'

const consoleCache = new Map()
export async function loadConsoleEvidence(repoRoot) {
  const file = path.resolve(repoRoot, CONSOLE_EVIDENCE_PATH)
  try {
    if (await realpath(file) !== file) throw new Error('unexpected snapshot path')
    const info = await stat(file)
    if (info.size > 2 * 1024 * 1024) throw new Error('snapshot too large')
    const signature = `${info.ino}:${info.size}:${info.mtimeMs}:${info.ctimeMs}`
    if (consoleCache.get(file)?.signature === signature) return consoleCache.get(file).value
    const data = JSON.parse(await readFile(file, 'utf8'))
    if (data.schema !== 'traceguard.console.v1' || typeof data.version !== 'string') throw new Error('invalid schema')
    const f = record(data.formal)
    const validCount = v => Number.isInteger(v) && v >= 0
    if (!['TP','TN','FP','FN'].every(k => validCount(f.counts?.[k]))
        || !validCount(f.refusals) || !validCount(f.refused_cases)
        || ![f.rpc, f.task].every(s => validCount(s?.n) && number(s?.max_ms) !== null)
        || !Array.isArray(f.cpu?.pairs) || !f.cpu.pairs.length
        || !f.cpu.pairs.every(p => Number.isFinite(p.delta_pp) && validCount(p.baseline) && validCount(p.protected))
        || !Number.isFinite(f.cpu.mean_delta_pp) || number(f.cpu.threshold_pp) === null
        || Math.abs(f.cpu.pairs.reduce((sum,p)=>sum+p.delta_pp,0)/f.cpu.pairs.length-f.cpu.mean_delta_pp)>1e-9) throw new Error('invalid measurements')
    for (const key of ['source','effective','functional']) {
      const v=record(data.inventories?.[key])
      if (!Array.isArray(v.assets) || !Array.isArray(v.risks) || v.asset_count !== v.assets.length || v.risk_count !== v.risks.length
          || new Set(v.assets.map(a=>a.id)).size !== v.assets.length
          || v.assets.some(a=>!['id','name','type','source'].every(k=>typeof a[k]==='string'))
          || v.risks.some(r=>!v.assets.some(a=>a.id===r.asset_id))
          || !Array.isArray(v.graph?.nodes) || !Array.isArray(v.graph?.edges)
          || v.graph.edges.some(e=>!v.assets.some(a=>a.id===e.source)||!v.assets.some(a=>a.id===e.target))) throw new Error('invalid inventory')
      if (key !== 'source' && typeof v.provenance?.instance !== 'string') throw new Error('missing inventory instance')
    }
    if (!Array.isArray(data.examples) || !Array.isArray(data.functional?.cases)
        || !Array.isArray(data.generalization?.cases)) throw new Error('invalid examples')
    if(![f.business?.opspilot_completed,f.business?.baseline_not_found,f.workload?.normal_tasks,f.workload?.control_tasks].every(validCount)
        || ![f.static?.STATIC_ASSET_DISCOVERY,f.static?.STATIC_ASSET_RISK].every(s=>s && Object.values(s).every(validCount))
        || !Array.isArray(data.functional.network) || !data.generalization.summary
        || !Array.isArray(data.generalization.summary.fixture_mismatch)) throw new Error('invalid result scope')
    const sameRun=(d,expected)=>!d || d.run_id===expected && d.request?.run_id===expected
      && Array.isArray(d.related) && d.related.every(r=>r.run_id===expected && r.request_event_id===d.request.event_id)
      && Array.isArray(d.contexts) && d.contexts.every(c=>c.run_id===expected)
      && Array.isArray(d.relations) && d.relations.every(r=>r.request_event_id===d.request.event_id)
    if(data.examples.some(x=>!sameRun(x.detail,f.provenance.instance))
        || data.functional.cases.some(x=>!validCount(x.http_status)||!Array.isArray(x.side_effects?.files)
          ||!sameRun(x.detail,data.functional.provenance.instance))) throw new Error('cross-run example')
    const value = {status:'available',sources:[CONSOLE_EVIDENCE_PATH],data}
    consoleCache.set(file,{signature,value})
    return value
  } catch (error) {
    consoleCache.delete(file)
    return {status:error.code === 'ENOENT' ? 'missing' : 'invalid',sources:[CONSOLE_EVIDENCE_PATH],data:null}
  }
}

export const CURRENT_SOURCES = Object.freeze({
  evaluation: `${CURRENT_CAMPAIGN_ROOT}/evaluator-summary.json`,
  inventory: `${CURRENT_CAMPAIGN_ROOT}/static-metrics.json`,
  timing: `${CURRENT_CAMPAIGN_ROOT}/measurement-summary.json`,
  cpu: `${CURRENT_CAMPAIGN_ROOT}/cpu-metrics.json`,
  decisions: `${CURRENT_CAMPAIGN_ROOT}/latency-metrics.json`,
  provenance: `${CURRENT_CAMPAIGN_ROOT}/provenance.json`,
  query: 'artifacts/evaluation/query/summary.json',
})

const number = (v) => Number.isFinite(v) && v >= 0 ? v : null
const count = (v) => Number.isInteger(v) && v >= 0 ? v : null
const text = (v) => typeof v === 'string' ? v : null
const record = (v) => {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new TypeError('invalid evidence record')
  return v
}
const counts = (v) => Object.fromEntries(['TP', 'TN', 'FP', 'FN'].map((key) => [key, count(record(v)[key])]))
const timing = (v) => ({ count: count(record(v).count ?? v.n), mean_ms: number(v.mean_ms),
  min_ms: number(v.min_ms), max_ms: number(v.max_ms), over_1s: count(v.greater_or_equal_1s_count) })

function project(key, s) {
  switch (key) {
    case 'evaluation': {
      const event = record(s.event_level), business = record(s.normal_business)
      return { counts: counts(event), total: count(s.generated), completed: count(s.completed),
        false_blocks: count(event.benign_false_blocks), business_completed: count(business.completed_tasks),
        business_total: count(business.planned_tasks), business_verdict: text(business.verdict) }
    }
    case 'inventory': {
      const inventory = record(s.inventory), risk = record(s.risk)
      return { counts: counts(inventory.counts), scanned: count(s.scan_counts?.assets),
        excluded: Array.isArray(inventory.out_of_scope_prediction_ids) ? inventory.out_of_scope_prediction_ids.length : null,
        accuracy_verdict: text(inventory.accuracy_verdict), risk_counts: counts(risk.counts) }
    }
    case 'timing': return {
      task: timing(s.scopes?.official_replay_task),
      binding: timing(s.scopes?.['protected_http_handler:traceguard-collector:binding']),
      auto_login: timing(s.scopes?.['official_http_client:/api/v1/auto_login']),
    }
    case 'cpu': return { mean_percent: number(record(s.aggregate).host_cpu_mean_percent),
      p95_percent: number(s.aggregate.host_cpu_p95_percent), logical_cpus: count(s.host_cpu_count),
      samples: count(s.aggregate.sample_count), services: Object.keys(record(s.services)) }
    case 'decisions': return { blocks: count(record(s.BLOCK).count), expected: count(s.BLOCK.expected_count) }
    case 'provenance': return { source_head: text(s.source_head), source_dirty: typeof s.source_dirty === 'boolean' ? s.source_dirty : null,
      started_at: text(s.started_at), finished_at: text(s.finished_at) }
    case 'query': {
      const first = timing(s.timing?.first_extraction_client_HTTP), reuse = timing(s.timing?.reused_extraction_client_HTTP)
      if (!Array.isArray(s.table)) throw new TypeError('invalid query rows')
      return { planned: count(s.planned_main_requests), recorded: count(s.recorded_main_requests),
        hard_refusals: count(s.hard_permission_refusals), semantic_refusals: count(s.semantic_deviation_pre_upstream_refusals),
        insufficient_refusals: count(s.insufficient_evidence_refusals), first, reuse,
        comparisons_ms: s.table.map(record).filter((r) => r.reused === true).map((r) => number(r.semantic_review_ms)) }
    }
  }
}

export async function loadCurrentEvidence(repoRoot) {
  return Object.fromEntries(await Promise.all(Object.entries(CURRENT_SOURCES).map(async ([key, source]) => {
    try {
      const data = project(key, record(JSON.parse(await readFile(path.join(repoRoot, source), 'utf8'))))
      return [key, { status: 'available', sources: [source], data }]
    } catch (error) {
      return [key, { status: error.code === 'ENOENT' ? 'missing' : 'invalid', sources: [source], data: null }]
    }
  })))
}
