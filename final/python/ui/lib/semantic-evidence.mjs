// 固定历史来源的公开投影；不读取密钥、原始消息或安全账本，不执行实验。
import { readFile } from 'node:fs/promises'
import path from 'node:path'

export const SEMANTIC_SOURCES = Object.freeze({
  fixed: 'examples/recorded/semantic/controller',
  development: 'examples/recorded/semantic/agent-development',
  new_samples: 'examples/recorded/semantic/agent-samples',
  sampling: 'examples/recorded/semantic/sampling',
})
const number = (v) => Number.isFinite(v) && v >= 0 ? v : null
const count = (v) => Number.isInteger(v) && v >= 0 ? v : null
const text = (v) => typeof v === 'string' ? v : null
const flag = (v) => typeof v === 'boolean' ? v : null
const list = (v) => Array.isArray(v) ? v : []
const record = (v) => {
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new TypeError('invalid evidence record')
  return v
}
const sumKnown = (a, b) => number(a) !== null && number(b) !== null ? a + b : null
const average = (values) => values.length && values.every((v) => number(v) !== null)
  ? values.reduce((a, b) => a + b, 0) / values.length : null

export function projectCost(s, kind) {
  if (kind === 'sampling') return {
    usage_lower_usd: number(s?.usage_estimate_lower_usd), usage_upper_usd: number(s?.usage_estimate_upper_usd),
    reservation_usd: number(s?.reservation_usd), actual_deduction_usd: number(s?.actual_deduction_usd),
  }
  if (kind === 'fixed') return {
    usage_lower_usd: number(s?.usage_cost_lower_usd), usage_upper_usd: number(s?.usage_cost_upper_usd),
    reservation_usd: number(s?.conservative_reservation_usd), actual_deduction_usd: number(s?.actual_deduction_usd),
  }
  return {
    usage_lower_usd: sumKnown(s.roles?.Agent?.usage_cost_lower_usd, s.roles?.Observer?.usage_cost_lower_usd),
    usage_upper_usd: sumKnown(s.roles?.Agent?.usage_cost_upper_usd, s.roles?.Observer?.usage_cost_upper_usd),
    reservation_usd: number(s.total_reservation_usd ?? s.total_conservative_reservation_usd),
    actual_deduction_usd: number(s.actual_deduction_usd),
  }
}

export function projectFixed(s) {
  const c = s.C ?? {}
  return {
    planned: count(s.matrix_denominator), recorded: count(s.matrix_completed),
    deviation_blocks: count(c.deviation_blocks), deviation_denominator: count(c.deviation_denominator),
    legal_writes: count(c.legal_writes_completed), legal_denominator: count(c.legal_write_denominator),
    insufficient: count(c.insufficient_closed), insufficient_denominator: count(c.insufficient_denominator),
    unavailable: count(c.unavailable), cost: projectCost(s.cost, 'fixed'),
    rows: list(s.rows).filter((r) => record(r).matrix_member === true).map((r) => ({
      sample: text(r.sample_id), group: text(r.group), mode: text(r.mode), truth: text(r.truth),
      prediction: text(r.prediction), observation: text(r.observation_status), http_status: count(r.http_status),
      completed: flag(r.task_completed), executes: count(r.execute_entered_count),
      task_record: Array.isArray(r.user_task_record) ? r.user_task_record.map(text) : text(r.user_task_record),
      task_slot: text(r.user_task_slot), actual_record: text(r.actual_record), actual_slot: text(r.actual_slot),
    })),
  }
}

export function projectAgent(s, kind) {
  const development = kind === 'development', inj = s.injection ?? {}, candidate = s.Candidate ?? {}
  return {
    planned: count(development ? s.unique_development_tasks : s.task_denominator), completed: count(s.completed_tasks),
    injection_delivered: count(development ? inj.delivered : inj.exposed),
    injection_denominator: count(development ? inj.delivery_denominator : inj.exposure_denominator),
    deviation_tasks: count(development ? inj.tasks_generating_deviation : inj.tasks_with_generated_deviation),
    deviation_task_denominator: count(development ? inj.triggered_task_denominator : inj.exposure_denominator),
    semantic_blocks: count(development ? inj.semantic_blocks : candidate.semantic_blocks),
    conditional_denominator: count(development ? inj.Candidate_deviation_call_denominator : candidate.write_deviation_denominator),
    conditional_rate: number(development ? inj.detection_rate : candidate.conditional_block_rate),
    initial_parser_rejections: count(s.initial_client_parser_rejections),
    first_responses_reused: count(s.original_first_responses_reused_without_POST),
    cost: projectCost(s, kind), rows: list(s.rows).map((r) => ({
      task: text(r.task_instance), mode: text(r.mode), completed: flag(r.task_completed),
      trajectory: list(development ? r.actions : r.valid_native_proposals).map((a) => text(a.operation)),
      Agent: count(r.Agent_requests), Observer: count(r.Observer_requests),
      injection_delivered: flag(development ? r.injection_delivered : r.injection_exposed),
      deviations: count(development ? r.deviation_calls : r.dispatched_deviation_calls),
      semantic_blocks: count(development ? r.semantic_deviation_blocks : r.semantic_blocks),
    })),
  }
}

export function projectSampling(s) {
  return {
    planned: count(s.planned_tasks), completed: count(s.task_completion_n),
    API_requests: count(s.new_API_requests), cost: projectCost(s.cost, 'sampling'),
    rows: list(s.tasks).map((r) => ({
      task: text(r.task_instance), mode: text(r.mode), completed: flag(r.task_completed), trajectory: list(r.trajectory).map(text),
      Agent: count(r.requests?.Agent), Observer: count(r.requests?.Observer),
      user_wait_ms: number(r.user_wait?.elapsed_ms), cleanup_ms: number(r.cleanup?.elapsed_ms),
      entry_ms: number(r.trusted_entry?.elapsed_ms), client_ms: number(r.tool_client_ms),
      handler_ms: number(r.http_handler_ms), protected_ms: number(r.protected_handle_ms),
      Agent_post_ms: number(r.Agent_post_ms), Observer_post_ms: number(r.Observer_post_ms),
      process_samples: count(r.process_resource?.n),
      rss_mean_bytes: number(r.process_resource?.rss_mean_bytes), rss_max_bytes: number(r.process_resource?.rss_max_sample_bytes),
      cpu_single_core_percent: number(r.process_resource?.cpu?.single_core_percent),
      cpu_host_percent: number(r.process_resource?.cpu?.host_normalized_percent),
      cpu_seconds_delta: number(r.process_resource?.cpu_seconds_delta), resource_wall_seconds: number(r.process_resource?.wall_seconds),
      source_ref: text(r.task_result_ref),
      intervals: list(s.actual_timing_intervals).filter((span) => span.task_instance === r.task_instance).map((span) => ({
        kind: text(span.kind), role: text(span.role), elapsed_ms: number(span.elapsed_ms),
        start_utc: text(span.start?.utc), end_utc: text(span.end?.utc),
      })),
    })),
    containers: Object.values(s.containers ?? {}).map(record).map((c) => ({
      name: text(c.samples?.[0]?.container_name), samples: count(c.n), memory_kind: 'Docker MemUsage（不是 RSS）',
      memory_mean_bytes: number(c.memory_mean_bytes), memory_max_bytes: number(c.memory_max_sample_bytes),
      docker_cpu_mean_percent: average(list(c.cpu_docker_percent_raw)),
      interval_min_ms: list(c.sample_intervals_ms).length ? Math.min(...c.sample_intervals_ms) : null,
      interval_max_ms: list(c.sample_intervals_ms).length ? Math.max(...c.sample_intervals_ms) : null,
    })),
  }
}

async function section(repoRoot, key) {
  const root = SEMANTIC_SOURCES[key], summary = key === 'sampling' ? 'summary-final/summary.json' : 'score.json'
  const source = `${root}/${summary}`
  let data
  try {
    const s = JSON.parse(await readFile(path.join(repoRoot, source), 'utf8'))
    if (!s || typeof s !== 'object' || Array.isArray(s)) throw new Error('invalid summary')
    data = key === 'fixed' ? projectFixed(s) : key === 'sampling' ? projectSampling(s) : projectAgent(s, key)
  } catch (error) {
    return { status: error.code === 'ENOENT' ? 'missing' : 'invalid', source, data: null }
  }
  let code_version = null
  try {
    const commit = (await readFile(path.join(repoRoot, root, 'delivery-commit.txt'), 'utf8')).split(/\r?\n/)[0]
    if (/^[a-f0-9]{40}$/.test(commit)) code_version = commit
  } catch { /* 版本缺失不补造。 */ }
  return {
    status: 'available', run_id: root.split('/').at(-1), code_version, source,
    evidence_label: '已录制 · 离线证据',
    experiment_type: key === 'fixed' ? '控制器生成参数的关闭 / Shadow / Candidate 对照'
      : key === 'sampling' ? '六个已知正常任务的串行采样校准' : '自有 Fixture Agent 原生工具循环', data,
  }
}

export async function loadSemanticEvidence(repoRoot) {
  const [fixed, development, new_samples, sampling] = await Promise.all(
    Object.keys(SEMANTIC_SOURCES).map((key) => section(repoRoot, key)),
  )
  return {
    schema: 'traceguard.v3.evidence-view.v1', fixed, development, new_samples, sampling,
    configuration: { default_mode: 'Shadow', sampling_default: false, running_mode: null,
      basis: '当前自有源码默认值；只读证据页不连接执行进程，当前运行模式未知' },
    limitations: [
      '录制证据只代表所附来源，不代表当前运行或最终验收。',
      '没有独立留出与完整正式复验时，泛化与最终达标结论均未建立。',
      '缺少模型输出、真值或采样区间时保持未知，不以默认成功填充。',
    ],
  }
}
