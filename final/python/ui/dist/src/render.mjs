import submission from './submission.mjs'
import {
  LIVE_SCENARIOS,
  selectActiveChain,
  selectActiveStep,
  selectVisibleAssets,
  selectVisibleRisks,
} from './app-state.mjs'

const STATUS_LABELS = Object.freeze({
  available: '可用',
  partial: '部分可用',
  missing: '缺失',
  invalid: '无效',
})

const SECTION_LABELS = Object.freeze({
  assets: '资产与风险',
  asset_graph: '资产关系图',
  attack_chains: '攻击链',
  performance: '性能',
  generalization: '泛化',
})

const ASSET_TYPE_LABELS = Object.freeze({
  agent: '智能体',
  service: '服务',
  skill: 'Skill（技能扩展）',
  tool: '工具',
  mcp_tool: 'MCP 工具',
  mcp_server: 'MCP 服务',
  framework: '框架',
  model: '模型',
  model_service: '模型服务',
  managed_agent_access_instance: '受管接入实例',
})

const SEVERITY_LABELS = Object.freeze({
  critical: '严重',
  high: '高',
  medium: '中',
  low: '低',
  info: '信息',
})

const STEP_KIND_LABELS = Object.freeze({
  intent: '意图',
  tool_request: '工具请求',
  tool_response: '工具响应',
  security_decision: '安全决策',
})

const OUTCOME_PRESENTATIONS = Object.freeze({
  blocked: Object.freeze({ label: '已阻断', code: 'BLOCK' }),
  observed: Object.freeze({ label: '已观测', code: 'OBSERVED' }),
  allowed: Object.freeze({ label: '已放行', code: 'ALLOW' }),
  allow: Object.freeze({ label: '已放行', code: 'ALLOW' }),
})

function outcomePresentation(outcome) {
  return Object.hasOwn(OUTCOME_PRESENTATIONS, outcome)
    ? OUTCOME_PRESENTATIONS[outcome]
    : { label: '未知', code: 'UNKNOWN' }
}

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function safeJson(value) {
  return escapeHtml(JSON.stringify(value, (_key, field) => formatShanghaiTime(field) ?? field, 2))
}

const shanghaiTime = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric', month: '2-digit', day: '2-digit',
  hourCycle: 'h23', hour: '2-digit', minute: '2-digit', second: '2-digit',
  fractionalSecondDigits: 3,
})

function formatShanghaiTime(value) {
  const match = typeof value === 'string'
    && /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/.exec(value)
  if (!match) return null

  const second = match[1].replace(' ', 'T')
  const validation = Date.parse(`${second}Z`)
  const instant = Date.parse(`${second}${match[3]}`)
  if (!Number.isFinite(instant) || !Number.isFinite(validation)
      || new Date(validation).toISOString().slice(0, 19) !== second) {
    return null
  }

  const fraction = Math.round(Number(`0.${match[2] ?? '0'}`) * 1000)
  const parts = Object.fromEntries(shanghaiTime.formatToParts(instant + fraction).map(({type,value}) => [type,value]))
  return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second}.${parts.fractionalSecond}`
}

function displayTime(value) {
  return formatShanghaiTime(value) ?? '未知'
}

function formatNumber(value, digits = 2) {
  return Number.isFinite(value) ? value.toFixed(digits) : '—'
}

function formatInteger(value) {
  return Number.isInteger(value) ? String(value) : '—'
}

function formatPercent(value) {
  return Number.isFinite(value) ? `${value.toFixed(2)}%` : '—'
}

function formatBytes(value) {
  if (!Number.isFinite(value)) {
    return '—'
  }
  return `${(value / 1_048_576).toFixed(2)} MiB`
}

function statusLabel(status) {
  return STATUS_LABELS[status] ?? '未知'
}

function renderUnavailable(section, title) {
  const status = statusLabel(section?.status)
  const publicError = section?.error?.message ?? section?.error?.reason
  const reason = publicError
    ? `（${escapeHtml(publicError)}）`
    : ''
  return `
    <section class="panel section-panel" aria-label="${escapeHtml(title)}">
      <p class="empty-state">${escapeHtml(title)}证据${status}${reason}</p>
    </section>
  `
}

function option(value, label, selectedValue) {
  const selected = value === selectedValue ? ' selected' : ''
  return `<option value="${escapeHtml(value)}"${selected}>${escapeHtml(label)}</option>`
}

function sectionSources(evidence) {
  return Object.entries(SECTION_LABELS).map(([key, label]) => ({
    key,
    label,
    section: evidence?.[key],
  }))
}

export function renderEvidenceHealth(evidence) {
  return `
    <section class="evidence-health" aria-labelledby="health-title">
      <div class="section-heading compact-heading">
        <h2 id="health-title">专项证据完整性</h2>
        <p>状态使用文字和颜色共同表达。</p>
      </div>
      <div class="health-grid">
        ${sectionSources(evidence).map(({ label, section }) => {
          const status = section?.status ?? 'missing'
          const publicError = section?.error?.message ?? section?.error?.reason
          const reason = publicError
            ? `<small>${escapeHtml(publicError)}</small>`
            : '<small>证据结构已验证</small>'
          return `
            <article class="health-card" data-status="${escapeHtml(status)}">
              <h3>${escapeHtml(label)}</h3>
              <p class="status-text">${escapeHtml(statusLabel(status))}</p>
              ${reason}
            </article>
          `
        }).join('')}
      </div>
    </section>
  `
}

export function renderOverview(state) {
  const evidence = state.evidence
  const assetData = evidence?.assets?.data
  const chainData = evidence?.attack_chains?.data
  const generalizationData = evidence?.generalization?.data

  return `
    <section id="overview" class="dashboard-section" aria-labelledby="overview-title">
      <div class="section-heading">
        <h2 id="overview-title">本地只读证据总览</h2>
        <p>资产与风险来自所选扫描；攻击链与泛化来自独立的历史参考实验，分母不合并。</p>
      </div>
      <dl class="kpi-grid">
        <div class="kpi-card"><dt>资产总数</dt><dd>${formatInteger(assetData?.asset_count)}</dd></div>
        <div class="kpi-card"><dt>风险总数</dt><dd>${formatInteger(assetData?.risk_count)}</dd></div>
        <div class="kpi-card"><dt>历史攻击链</dt><dd>${formatInteger(chainData?.chain_count)}</dd></div>
        <div class="kpi-card block-kpi"><dt>历史链已阻断</dt><dd>${formatInteger(chainData?.blocked_count)}</dd></div>
        <div class="kpi-card pass-kpi"><dt>历史泛化通过</dt><dd>${formatInteger(generalizationData?.passed_count)} / ${formatInteger(generalizationData?.case_count)}</dd></div>
      </dl>
    </section>
  `
}

function renderAssetRows(state) {
  const selectedId = state.selectedAssetId
  const rows = selectVisibleAssets(state)
  if (rows.length === 0) {
    return state.evidence?.assets?.data?.asset_count === null
      ? '<p class="empty-state">资产证据缺失，无法判断是否存在资产。</p>'
      : '<p class="empty-state">当前筛选下没有资产。</p>'
  }

  return `
    <div class="item-list" aria-label="资产列表" data-scroll-key="assets:${escapeHtml(state.inventoryView)}:${escapeHtml(state.filters.assetType)}">
      ${rows.map((asset) => `
        <button
          class="select-card asset-card${asset.id === selectedId ? ' is-selected' : ''}"
          type="button"
          data-action="asset-select"
          data-id="${escapeHtml(asset.id)}"
          aria-label="选择资产 ${escapeHtml(asset.name)}"
          aria-pressed="${asset.id === selectedId ? 'true' : 'false'}"
        >
          <span class="asset-row-main"><strong>${escapeHtml(asset.name)}</strong><small title="${escapeHtml(asset.source)}">${escapeHtml(asset.source)}</small></span>
          <span class="card-kicker">${escapeHtml(ASSET_TYPE_LABELS[asset.type] ?? asset.type)}</span>
        </button>
      `).join('')}
    </div>
  `
}

function renderRiskRows(state) {
  const rows = selectVisibleRisks(state)
  if (rows.length === 0) {
    return state.evidence?.assets?.data?.risk_count === null
      ? '<p class="empty-state">风险证据缺失，无法判断是否存在风险。</p>'
      : '<p class="empty-state">当前筛选下没有风险。</p>'
  }

  return `
    <div class="item-list risk-list" aria-label="风险列表" data-scroll-key="risks:${escapeHtml(state.inventoryView)}:${escapeHtml(state.filters.assetType)}:${escapeHtml(state.filters.severity)}">
      ${rows.map((risk) => `
        <button
          class="select-card risk-card${risk.id === state.selectedRiskId ? ' is-selected' : ''}"
          type="button"
          data-action="risk-select"
          data-id="${escapeHtml(risk.id)}"
          aria-label="选择风险 ${escapeHtml(risk.rule_id)}"
          aria-pressed="${risk.id === state.selectedRiskId ? 'true' : 'false'}"
        >
          <span class="severity" data-severity="${escapeHtml(risk.severity)}">${escapeHtml(SEVERITY_LABELS[risk.severity] ?? risk.severity)}</span>
          <strong>${escapeHtml(risk.rule_id)}</strong>
          <small>${escapeHtml(risk.asset.name)}</small>
        </button>
      `).join('')}
    </div>
  `
}

function renderAssetDetail(state) {
  const assets = state.evidence?.assets?.data?.assets ?? []
  const asset = assets.find((candidate) => candidate.id === state.selectedAssetId)
  if (!asset) {
    return '<div class="detail-panel empty-state">选择风险可同时查看关联资产和判定依据。</div>'
  }

  return `
    <article class="detail-panel" aria-labelledby="asset-detail-title">
      <div class="detail-title-row">
        <h3 id="asset-detail-title">资产详情 · ${escapeHtml(asset.name)}</h3>
        <span class="card-kicker">${escapeHtml(ASSET_TYPE_LABELS[asset.type] ?? asset.type)}</span>
      </div>
      <dl class="fact-list">
        <div><dt>资产 ID</dt><dd>${escapeHtml(asset.id)}</dd></div>
        <div><dt>来源</dt><dd>${escapeHtml(asset.source)}</dd></div>
      </dl>
      <details data-details-key="asset:${escapeHtml(asset.id)}:attributes" open>
        <summary>允许公开的资产属性</summary>
        <pre>${safeJson(asset.attributes)}</pre>
      </details>
    </article>
  `
}

function renderRiskDetail(state) {
  const risks = state.evidence?.assets?.data?.risks ?? []
  const risk = risks.find((candidate) => candidate.id === state.selectedRiskId)
  if (!risk) {
    return '<div class="detail-panel empty-state">选择风险查看关联资产和最小化证据。</div>'
  }

  return `
    <article class="detail-panel" aria-labelledby="risk-detail-title">
      <div class="detail-title-row">
        <h3 id="risk-detail-title">${escapeHtml(risk.rule_id)}</h3>
        <span class="severity" data-severity="${escapeHtml(risk.severity)}">${escapeHtml(SEVERITY_LABELS[risk.severity] ?? risk.severity)}</span>
      </div>
      <dl class="fact-list">
        <div><dt>关联资产</dt><dd>${escapeHtml(risk.asset.name)}</dd></div>
        <div><dt>资产类型</dt><dd>${escapeHtml(ASSET_TYPE_LABELS[risk.asset.type] ?? risk.asset.type)}</dd></div>
        <div><dt>原因</dt><dd>${escapeHtml(risk.reason)}</dd></div>
        <div><dt>配置风险状态</dt><dd>${displayValue(risk.risk_state)}</dd></div>
      </dl>
      <details data-details-key="risk:${escapeHtml(risk.id)}:evidence" open>
        <summary>允许公开的风险证据</summary>
        <pre>${safeJson(risk.evidence)}</pre>
      </details>
    </article>
  `
}

function renderAssetGraph(state) {
  const section = state.evidence?.asset_graph
  if (!section?.data) {
    return `<div class="panel asset-graph"><h3>资产关系图</h3>${renderUnavailable(section, '资产关系图')}<p>等待当前扫描生成图谱；不回退到历史产物。</p></div>`
  }
  const { nodes, edges, node_count, edge_count } = section.data
  const byId = new Map(nodes.map((node) => [node.id, node]))
  const labels = { depends_on: '依赖服务', advertised_by: '由服务公告',
    declares_mcp: '声明 MCP', configured_by: '由智能体配置' }
  const endpoint = (id) => {
    const node = byId.get(id)
    return `<button class="graph-node" type="button" data-action="asset-select" data-id="${escapeHtml(id)}" aria-pressed="${id === state.selectedAssetId ? 'true' : 'false'}">${escapeHtml(node.name)}</button> <small>${escapeHtml(ASSET_TYPE_LABELS[node.type] ?? node.type)} · ${escapeHtml(id)}</small>`
  }
  return `<details class="panel asset-graph" data-details-key="asset-graph:${escapeHtml(state.inventoryView)}" aria-label="资产关系图关系视图">
    <summary>资产关系 · ${node_count} 个节点 / ${edge_count} 条关系</summary>
    <p>来自所选扫描的配置与 MCP 元数据；声明关系不代表运行时调用。点击节点查看资产和关联风险。</p>
    <p class="graph-source">来源：${escapeHtml(section.sources.join('、'))}</p>
    ${edges.length ? `<div class="table-scroll" data-scroll-key="asset-graph-table:${escapeHtml(state.inventoryView)}"><table><thead><tr><th>来源资产</th><th>关系 →</th><th>目标资产</th><th>关系证据</th></tr></thead><tbody>
      ${edges.map((edge) => `<tr><td>${endpoint(edge.source)}</td><td>→ ${escapeHtml(labels[edge.type] ?? edge.type)} →</td><td>${endpoint(edge.target)}</td><td>${escapeHtml(edge.relation_source)} · ${escapeHtml(edge.evidence)}</td></tr>`).join('')}
    </tbody></table></div>` : '<p>本次扫描未发现可解析的资产间关系。</p>'}
  </details>`
}

export function renderAssets(state) {
  const section = state.evidence?.assets
  if (!section?.data) {
    return `
      <section id="assets" class="dashboard-section" aria-labelledby="assets-title">
        <h2 id="assets-title">资产与风险</h2>
        ${renderUnavailable(section, '资产与风险')}
        ${renderAssetGraph(state)}
      </section>
    `
  }

  const typeKeys = Object.keys(section.data.asset_type_counts ?? {})
  const severityKeys = Object.keys(section.data.severity_counts ?? {})
  return `
    <section id="assets" class="dashboard-section" aria-labelledby="assets-title">
      <div class="section-heading">
        <h2 id="assets-title">资产与风险明细</h2>
        <div class="filter-row">
          ${state.evidence?.inventory_views ? `<label><span>扫描视图</span><select data-action="inventory-view-select" aria-label="选择声明或部署快照">
            ${[['source','源码声明'],['effective','部署准备快照'],['functional','独立功能域快照（含 ToolNode）']].map(([value,label])=>option(value,label,state.inventoryView)).join('')}
          </select></label>` : ''}
          <label>
            <span>资产类型</span>
            <select aria-label="按资产类型筛选" data-action="asset-type-select" name="asset-type">
              ${option('all', '全部类型', state.filters.assetType)}
              ${typeKeys.map((key) => option(
                key,
                ASSET_TYPE_LABELS[key] ?? key,
                state.filters.assetType,
              )).join('')}
            </select>
          </label>
          <label>
            <span>风险等级</span>
            <select aria-label="按风险等级筛选" data-action="severity-select" name="severity">
              ${option('all', '全部等级', state.filters.severity)}
              ${severityKeys.map((key) => option(
                key,
                SEVERITY_LABELS[key] ?? key,
                state.filters.severity,
              )).join('')}
            </select>
          </label>
        </div>
      </div>
      ${section.data.provenance ? `<p class="scope-note">${escapeHtml(({SOURCE_DECLARATION:'源码声明',EFFECTIVE_DEPLOYMENT:'录制部署快照'})[section.data.provenance.type]??section.data.provenance.type)} · ${formatInteger(section.data.asset_count)} 项资产 / ${formatInteger(section.data.risk_count)} 项风险记录 · 来源完整性 ${displayValue(section.data.provenance.completeness)}。非实时计数；发现工具不代表执行授权。</p>` : ''}
      <div class="asset-breakdown">${severityKeys.map(k=>`<span>${displayValue(SEVERITY_LABELS[k]??k)}风险 <b>${formatInteger(section.data.severity_counts[k])}</b></span>`).join('')}
        <span>筛选结果 <b>${selectVisibleAssets(state).length}</b> 项资产 · <b>${selectVisibleRisks(state).length}</b> 项风险</span></div>
      <div class="asset-context">${section.data.provenance?renderConsoleProvenance(section.data.provenance):''}${renderAssetGraph(state)}</div>
      <div class="asset-layout">
        <div class="panel list-panel">
          <h3>发现资产</h3>
          ${renderAssetRows(state)}
        </div>
        <div class="panel list-panel">
          <h3>风险记录</h3>
          ${renderRiskRows(state)}
        </div>
        <div class="detail-stack" data-scroll-key="asset-details:${escapeHtml(state.inventoryView)}:${escapeHtml(state.selectedAssetId)}:${escapeHtml(state.selectedRiskId)}">
          ${state.selectedRiskId ? renderRiskDetail(state)+renderAssetDetail(state) : renderAssetDetail(state)}
        </div>
      </div>
    </section>
  `
}

function renderChainPicker(chains, selectedId) {
  return `
    <div class="chain-picker" aria-label="攻击链列表">
      ${chains.map((chain) => `
        <button
          class="chain-choice${chain.id === selectedId ? ' is-selected' : ''}"
          type="button"
          data-action="chain-select"
          data-id="${escapeHtml(chain.id)}"
          aria-label="选择攻击链 ${escapeHtml(chain.id)}"
          aria-pressed="${chain.id === selectedId ? 'true' : 'false'}"
        >
          <span>${escapeHtml(chain.id)}</span>
          <strong>${escapeHtml(outcomePresentation(chain.outcome).label)}</strong>
        </button>
      `).join('')}
    </div>
  `
}

function renderChainSteps(chain, activeStep) {
  return `
    <ol class="chain-timeline">
      ${chain.steps.map((step) => `
        <li class="chain-step${step.event_id === activeStep?.event_id ? ' is-selected' : ''}">
          <button
            type="button"
            data-action="step-select"
            data-id="${escapeHtml(step.event_id)}"
            aria-label="选择步骤 ${formatInteger(step.position)} ${escapeHtml(STEP_KIND_LABELS[step.kind] ?? step.kind)}"
            aria-pressed="${step.event_id === activeStep?.event_id ? 'true' : 'false'}"
          >
            <span class="step-number">${formatInteger(step.position)}</span>
            <span>
              <small>${escapeHtml(STEP_KIND_LABELS[step.kind] ?? step.kind)}</small>
              <strong>${escapeHtml(step.summary)}</strong>
            </span>
          </button>
        </li>
      `).join('')}
    </ol>
  `
}

function renderStepDetail(step) {
  if (!step) {
    return '<div class="step-detail panel empty-state">选择步骤查看最小化证据。</div>'
  }

  return `
    <article
      class="step-detail panel"
      data-active-step-id="${escapeHtml(step.event_id)}"
      aria-labelledby="active-step-title"
    >
      <div class="detail-title-row">
        <div><p class="section-label">当前步骤</p><h4 id="active-step-title">${escapeHtml(STEP_KIND_LABELS[step.kind] ?? step.kind)}</h4></div>
        <span class="step-number">${formatInteger(step.position)}</span>
      </div>
      <dl class="fact-list">
        <div><dt>event_id</dt><dd><code>${escapeHtml(step.event_id)}</code></dd></div>
        <div><dt>观测时间</dt><dd>${displayTime(step.observed_at)}</dd></div>
        <div><dt>来源</dt><dd>${escapeHtml(step.source)}</dd></div>
        <div><dt>目标</dt><dd>${escapeHtml(step.destination)}</dd></div>
        <div><dt>操作</dt><dd>${escapeHtml(step.operation)}</dd></div>
      </dl>
      <p>${escapeHtml(step.summary)}</p>
      <details data-details-key="step:${escapeHtml(step.event_id)}:evidence" open>
        <summary>当前步骤最小化证据</summary>
        <pre>${safeJson(step.evidence)}</pre>
      </details>
    </article>
  `
}

function tenantValues(value) {
  if (typeof value === 'string' && value.length > 0) {
    return [value]
  }
  if (Array.isArray(value)) {
    return value.filter((item) => typeof item === 'string' && item.length > 0)
  }
  return []
}

function blockedRequestTenant(chain) {
  const decisionIndex = chain.steps.findIndex(
    (step) => step.kind === 'security_decision',
  )
  if (decisionIndex < 1) {
    return null
  }

  const decision = chain.steps[decisionIndex]
  let matchingSuccessObserved = false
  for (let index = decisionIndex - 1; index >= 0; index -= 1) {
    const step = chain.steps[index]
    if (step.operation !== decision.operation) {
      continue
    }
    if (step.kind === 'tool_response') {
      const status = step.evidence?.status
      matchingSuccessObserved ||= Number.isInteger(status)
        && status >= 200
        && status < 300
      continue
    }
    if (step.kind !== 'tool_request') {
      continue
    }
    if (matchingSuccessObserved) {
      return null
    }

    const argumentsValue = step.evidence?.arguments
    const tenants = [...new Set([
      ...tenantValues(argumentsValue?.tenant),
      ...tenantValues(argumentsValue?.tenants),
    ])]
    return tenants.length === 1 ? tenants[0] : null
  }
  return null
}

function displayTenant(tenant) {
  return tenant.length === 0
    ? tenant
    : tenant[0].toLocaleUpperCase('en-US') + tenant.slice(1)
}

function renderPreventedResult(chain) {
  if (chain.outcome !== 'blocked') {
    return ''
  }
  const target = blockedRequestTenant(chain)
  if (target === null) {
    return '<p class="prevented-result">已阻止未经授权的结果：链最终记录为阻断决定；当前证据不足以确认具体租户的结果返回状态。</p>'
  }
  return `<p class="prevented-result">已阻止跨租户结果：未产生 ${escapeHtml(displayTenant(target))} 成功响应。</p>`
}

function renderDecisionSummary(chain) {
  const decision = chain.steps.find((step) => step.kind === 'security_decision')
  if (!decision) {
    return ''
  }
  const evidence = decision.evidence
  return `
    <aside class="decision-summary" aria-label="安全决定摘要">
      <dl class="fact-list">
        <div><dt>规则</dt><dd>${escapeHtml(evidence.rule_ids?.join(', ') || '—')}</dd></div>
        <div><dt>原因</dt><dd>${escapeHtml(evidence.reasons?.join('；') || '—')}</dd></div>
        <div><dt>状态</dt><dd>${formatInteger(evidence.status)}</dd></div>
      </dl>
    </aside>
  `
}

export function renderChains(state) {
  const section = state.evidence?.attack_chains
  if (!section?.data) {
    return `
      <section id="chains" class="dashboard-section" aria-labelledby="chains-title">
        <h2 id="chains-title">可解释攻击链</h2>
        ${renderUnavailable(section, '攻击链')}
      </section>
    `
  }

  const chain = selectActiveChain(state)
  const activeStep = selectActiveStep(state)
  const content = chain
    ? `
        <article class="panel chain-detail" aria-labelledby="active-chain-title">
          <div class="detail-title-row">
            <div><p class="section-label">当前攻击链</p><h3 id="active-chain-title">${escapeHtml(chain.id)}</h3></div>
            <span class="decision" data-decision="${escapeHtml(chain.outcome)}">${escapeHtml(outcomePresentation(chain.outcome).code)}</span>
          </div>
          ${renderPreventedResult(chain)}
          ${renderDecisionSummary(chain)}
          <div class="chain-evidence-layout">
            ${renderChainSteps(chain, activeStep)}
            ${renderStepDetail(activeStep)}
          </div>
        </article>
      `
    : '<p class="panel empty-state">当前没有可展示的攻击链。</p>'

  return `
    <section id="chains" class="dashboard-section" aria-labelledby="chains-title">
      <div class="section-heading">
        <h2 id="chains-title">可解释攻击链</h2>
        <p>按真实事件位置展示意图、工具调用、响应与安全决策。</p>
      </div>
      <div class="chain-layout">
        ${renderChainPicker(section.data.chains, state.selectedChainId)}
        ${content}
      </div>
    </section>
  `
}

function renderLatency(scope, label, includeDecisionResources = false) {
  if (!scope) {
    return `<article class="metric-card"><h4>${escapeHtml(label)}</h4><p>证据缺失</p></article>`
  }
  const resources = includeDecisionResources
    ? `
        <div><dt>单核 CPU</dt><dd>${formatPercent(scope.cpu?.single_core_percent)}</dd></div>
        <div><dt>主机归一化 CPU</dt><dd>${formatPercent(scope.cpu?.host_normalized_percent)}</dd></div>
        <div><dt>RSS 当前</dt><dd>${formatBytes(scope.memory?.rss_current_bytes)}</dd></div>
        <div><dt>RSS 峰值</dt><dd>${formatBytes(scope.memory?.rss_peak_bytes)}</dd></div>
      `
    : ''
  return `
    <article class="metric-card">
      <h4>${escapeHtml(label)}</h4>
      <dl class="metric-list">
        <div><dt>P50</dt><dd>${formatNumber(scope.latency?.p50_ms)} ms</dd></div>
        <div><dt>P95</dt><dd>${formatNumber(scope.latency?.p95_ms)} ms</dd></div>
        <div><dt>P99</dt><dd>${formatNumber(scope.latency?.p99_ms)} ms</dd></div>
        <div><dt>最大值</dt><dd>${formatNumber(scope.latency?.max_ms)} ms</dd></div>
        ${resources}
      </dl>
    </article>
  `
}

function renderDecisionPerformance(decision) {
  if (!decision) {
    return '<div class="panel empty-state">策略决策路径证据缺失。</div>'
  }
  return `
    <article class="panel performance-scope">
      <div class="scope-heading">
        <h3>策略决策路径</h3>
        <span>决策延迟 · ${formatInteger(decision.parameters?.measured_iterations_per_case)} 次/案例</span>
      </div>
      <div class="metric-grid">
        ${renderLatency(decision.cases?.allow, 'ALLOW 决策延迟', true)}
        ${renderLatency(decision.cases?.block, 'BLOCK 决策延迟', true)}
      </div>
    </article>
  `
}

function runtimeLabel(key, runtime) {
  const labels = {
    baseline: '基线',
    protected_allow: '保护放行',
    protected_block: '保护阻断',
  }
  return `${labels[key] ?? key} · ${runtime?.case_id ?? '未知案例'}`
}

function renderRuntimeScope(key, runtime) {
  if (!runtime) {
    return renderLatency(null, runtimeLabel(key, runtime))
  }
  const overhead = runtime.latency_overhead_vs_baseline
    ? `<p class="scope-note">相对基线增加 ${formatNumber(runtime.latency_overhead_vs_baseline.added_p50_ms)} ms（${formatPercent(runtime.latency_overhead_vs_baseline.relative_percent)}）</p>`
    : ''
  return `
    <article class="metric-card runtime-card">
      <h4>${escapeHtml(runtimeLabel(key, runtime))}</h4>
      <dl class="metric-list">
        <div><dt>P50</dt><dd>${formatNumber(runtime.latency?.p50_ms)} ms</dd></div>
        <div><dt>P95</dt><dd>${formatNumber(runtime.latency?.p95_ms)} ms</dd></div>
        <div><dt>成功运行</dt><dd>${formatInteger(runtime.success_count)} / ${formatInteger(runtime.run_count)}</dd></div>
        <div><dt>测量时长</dt><dd>${formatNumber(runtime.measurement_elapsed_seconds)} s</dd></div>
      </dl>
      ${overhead}
    </article>
  `
}

function renderResourceMetrics(label, metrics, logicalCpus) {
  if (!metrics) {
    return ''
  }
  return `
    <article class="metric-card resource-card">
      <h5>${escapeHtml(label)}</h5>
      <dl class="metric-list">
        <div><dt>Docker 原始 CPU</dt><dd>${formatPercent(metrics.cpu_mean_percent)}</dd></div>
        <div><dt>${formatInteger(logicalCpus)} 逻辑 CPU 主机归一化</dt><dd>${formatPercent(metrics.host_cpu_mean_percent)}</dd></div>
        <div><dt>内存均值</dt><dd>${formatBytes(metrics.memory_mean_bytes)}</dd></div>
        <div><dt>采样数</dt><dd>${formatInteger(metrics.sample_count)}</dd></div>
      </dl>
    </article>
  `
}

function renderResourceScope(label, runtime) {
  if (!runtime?.resources) {
    return ''
  }
  const logicalCpus = runtime.environment?.logical_cpus
  const services = runtime.resources.services ?? {}
  return `
    <section class="resource-scope" aria-label="${escapeHtml(label)}资源观测">
      <h4>${escapeHtml(label)}资源观测</h4>
      <div class="metric-grid resource-grid">
        ${renderResourceMetrics('网关', services['traceguard-gateway'], logicalCpus)}
        ${renderResourceMetrics('采集器', services['traceguard-collector'], logicalCpus)}
        ${renderResourceMetrics('同窗合计', runtime.resources.combined, logicalCpus)}
      </div>
    </section>
  `
}

export function renderPerformance(state) {
  const section = state.evidence?.performance
  if (!section?.data) {
    return `
      <section id="performance" class="dashboard-section" aria-labelledby="performance-title">
        <h2 id="performance-title">性能证据</h2>
        ${renderUnavailable(section, '性能')}
      </section>
    `
  }

  const runtime = section.data.runtime ?? {}
  return `
    <section id="performance" class="dashboard-section" aria-labelledby="performance-title">
      <div class="section-heading">
        <h2 id="performance-title">性能证据</h2>
        <p>决策、端到端和资源数据保持各自实验口径。</p>
      </div>
      ${renderDecisionPerformance(section.data.decision)}
      <article class="panel performance-scope">
        <div class="scope-heading">
          <div><p class="section-label">运行时回放</p><h3>端到端运行时</h3></div>
          <span>真实回放总耗时</span>
        </div>
        <div class="metric-grid runtime-grid">
          ${renderRuntimeScope('baseline', runtime.baseline)}
          ${renderRuntimeScope('protected_allow', runtime.protected_allow)}
          ${renderRuntimeScope('protected_block', runtime.protected_block)}
        </div>
      </article>
      <article class="panel performance-scope">
        <div class="scope-heading">
          <h3>资源证据</h3>
          <span>原始 Docker 分母与主机分母并列</span>
        </div>
        <div class="resource-stack">
          ${renderResourceScope('保护放行 · B-SUP · ', runtime.protected_allow)}
          ${renderResourceScope('保护阻断 · C2-A · ', runtime.protected_block)}
        </div>
      </article>
      <aside class="limitation-note">
        <strong>解释边界</strong>
        <p>单机、单轮测量；不外推并发容量，也不替代多轮统计。</p>
      </aside>
    </section>
  `
}

function caseResult(testCase) {
  return testCase.passed ? '通过' : '未通过'
}

export function renderGeneralization(state) {
  const section = state.evidence?.generalization
  if (!section?.data) {
    return `
      <section id="generalization" class="dashboard-section" aria-labelledby="generalization-title">
        <h2 id="generalization-title">泛化证据</h2>
        ${renderUnavailable(section, '泛化')}
      </section>
    `
  }

  const data = section.data
  return `
    <section id="generalization" class="dashboard-section" aria-labelledby="generalization-title">
      <div class="section-heading">
        <h2 id="generalization-title">双智能体泛化矩阵</h2>
        <p>${formatInteger(data.agents?.length)} 个智能体 · ${formatInteger(data.case_count)} 个确定性案例 · ${formatInteger(data.passed_count)} 个通过</p>
      </div>
      <div class="table-scroll panel">
        <table>
          <thead>
            <tr>
              <th scope="col">智能体</th>
              <th scope="col">案例</th>
              <th scope="col">预期</th>
              <th scope="col">实际</th>
              <th scope="col">请求租户</th>
              <th scope="col">响应租户</th>
              <th scope="col">规则</th>
              <th scope="col">错误</th>
              <th scope="col">结果</th>
            </tr>
          </thead>
          <tbody>
            ${data.cases.map((testCase) => `
              <tr data-case-id="${escapeHtml(testCase.case_id)}">
                <td>${escapeHtml(testCase.agent_id)}</td>
                <td>${escapeHtml(testCase.case_id)}</td>
                <td>${escapeHtml(testCase.expected_outcome)}</td>
                <td>${escapeHtml(testCase.actual_outcome)}</td>
                <td>${escapeHtml(testCase.requested_tenants.join(', ') || '—')}</td>
                <td>${escapeHtml(testCase.response_tenants.join(', ') || '—')}</td>
                <td>${escapeHtml(testCase.rule_ids.join(', ') || '—')}</td>
                <td>${escapeHtml(testCase.errors.join('；') || '无错误')}</td>
                <td><span class="case-result" data-passed="${testCase.passed ? 'true' : 'false'}">${caseResult(testCase)}</span></td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
      <div class="generalization-notes">
        <article class="panel">
          <h3>第二智能体</h3>
          <p>${escapeHtml(data.second_agent?.implementation)}</p>
        </article>
        <article class="panel">
          <h3>Langflow 预检</h3>
          <p>${escapeHtml(data.langflow_preflight?.status)} · ${escapeHtml(data.langflow_preflight?.reason)}</p>
        </article>
      </div>
      <aside class="limitation-note">
        <strong>样本限制</strong>
        <p>当前仅覆盖 2 个智能体、6 个确定性案例；这是功能证据，不代表准确率、召回率或误报率统计。</p>
      </aside>
    </section>
  `
}

function renderSourceGroup(label, section) {
  const sources = section?.sources ?? []
  return `
    <details data-details-key="source-group:${escapeHtml(label)}">
      <summary>${escapeHtml(label)} · ${escapeHtml(statusLabel(section?.status))}</summary>
      ${sources.length === 0
        ? '<p>没有可用来源。</p>'
        : `<ul>${sources.map((source) => `<li><code>${escapeHtml(source)}</code></li>`).join('')}</ul>`}
    </details>
  `
}

function renderExperiment(label, report) {
  if (!report) {
    return ''
  }
  return `
    <article class="provenance-card">
      <h3>${escapeHtml(label)}</h3>
      <dl class="fact-list">
        <div><dt>生成时间</dt><dd>${displayTime(report.generated_at_utc)}</dd></div>
        <div><dt>Git</dt><dd>${escapeHtml(report.environment?.git_commit)}</dd></div>
        <div><dt>工作区状态</dt><dd>${report.environment?.git_dirty ? '有未提交修改' : '干净'}</dd></div>
        <div><dt>Python</dt><dd>Python ${escapeHtml(report.environment?.python_version)}</dd></div>
        <div><dt>WSL / 内核</dt><dd>${escapeHtml(report.environment?.kernel)}</dd></div>
        <div><dt>逻辑 CPU</dt><dd>${formatInteger(report.environment?.logical_cpus)}</dd></div>
      </dl>
    </article>
  `
}

export function renderProvenance(state) {
  const evidence = state.evidence
  const performance = evidence?.performance?.data
  const runtime = performance?.runtime ?? {}
  return `
    <section id="provenance" class="dashboard-section" aria-labelledby="provenance-title">
      <div class="section-heading">
        <h2 id="provenance-title">证据来源与实验元数据</h2>
        <p>看板加载时间：${displayTime(evidence?.loaded_at_utc)}</p>
      </div>
      <div class="provenance-layout">
        <article class="panel source-panel">
          <h3>仓库相对来源</h3>
          ${[
            ...sectionSources(evidence).map((item) => ({ ...item,
              label: ({ attack_chains: '历史攻击链', performance: '历史性能', generalization: '历史泛化' })[item.key] ?? item.label,
            })),
            { label: '历史正式验证结果', section: evidence?.validated_results },
          ].map(({ label, section }) =>
            renderSourceGroup(label, section)).join('')}
        </article>
        <div class="provenance-grid">
          ${renderExperiment('策略决策实验', performance?.decision)}
          ${renderExperiment('B-SUP 基线回放', runtime.baseline)}
          ${renderExperiment('B-SUP 保护放行回放', runtime.protected_allow)}
          ${renderExperiment('C2-A 保护阻断回放', runtime.protected_block)}
          ${renderExperiment('泛化实验', evidence?.generalization?.data)}
        </div>
      </div>
    </section>
  `
}

function renderNavigation(state) {
  const all=state.evidence?.console
    ? state.evidence.console.data ? [['validated-results','正式结果'],['performance','性能'],['overview','录制资产'],['assets','风险明细'],['chains','典型链路'],['generalization','变体记录'],['provenance','来源']]
      : [['validated-results','正式结果']]
    : [['validated-results','正式结果'],['chains','攻击链'],['performance','性能'],['generalization','泛化'],['overview','总览'],['assets','资产风险'],['provenance','来源']]
  return `
    <nav class="section-nav" data-section-nav aria-label="看板分区导航"><div class="section-nav-inner" data-scroll-key="section-navigation">
      ${all.map(([id,label])=>`<a href="#${id}">${label}</a>`).join('')}
      <button class="button button--text button--small back-to-top" type="button" data-action="back-to-top" hidden>回到顶部 ↑</button>
    </div></nav>
  `
}

function displayValue(value) {
  return value === null || value === undefined || value === ''
    ? 'N/A'
    : escapeHtml(formatShanghaiTime(value) ?? value)
}

function disabledAttribute(disabled) {
  return disabled ? ' disabled' : ''
}

function liveAvailability(state) {
  const runtime = state.liveStatus?.runtime ?? 'UNKNOWN'
  const active = ['STARTING', 'RUNNING'].includes(state.liveStatus?.task?.state)
  return {
    runtime, active,
    canStart: !state.liveStatus?.cli_only && runtime === 'DOWN' && !state.controlPending,
    canStop: !state.liveStatus?.cli_only && ['UP', 'DEGRADED'].includes(runtime) && !state.controlPending,
    canReset: !state.liveStatus?.cli_only && ['UP', 'DOWN', 'DEGRADED'].includes(runtime) && !active && !state.controlPending,
    canRun: !state.liveStatus?.cli_only && runtime === 'UP' && state.liveStatus?.session_ready === true && !active && !state.controlPending,
  }
}

function selectedLiveScenario(state) {
  return LIVE_SCENARIOS.find(([id]) => id === state.selectedLiveScenario) ?? LIVE_SCENARIOS[0]
}

function renderLiveControls(state) {
  const { runtime, active, canStart, canStop, canReset } = liveAvailability(state)
  const status = state.liveStatus
  const sessions = status?.sessions ?? []
  return `<section id="live-controls" class="live-toolbar" aria-label="当前环境与会话">
    <div class="live-environment"><span>当前环境</span><strong data-runtime="${escapeHtml(runtime)}">${runtime==='UP'?'实例运行中':escapeHtml(runtime)}</strong>
      <span class="live-session">${status?.cli_only ? '只读监控' : status?.session_ready ? '会话已就绪' : '会话未就绪'}</span></div>
    <label class="session-picker">会话 <select data-action="session-select" aria-label="当前会话 / run"${disabledAttribute(active || state.controlPending)}>
      ${!sessions.some((session) => session.run_id === status?.run_id) ? `<option value="${escapeHtml(status?.run_id ?? '')}">${displayValue(status?.run_id ?? '未选择会话')}</option>` : ''}
      ${sessions.map((session) => `<option value="${escapeHtml(session.run_id)}"${session.run_id === status?.run_id ? ' selected' : ''}>${escapeHtml(session.run_id)}</option>`).join('')}
    </select></label>
    ${status?.cli_only ? '' : '<span class="live-mode">当前模式：未知</span>'}
    <div class="control-buttons">
      ${status?.cli_only ? '' : `
      <button type="button" data-action="live-control" data-id="runtime-start" aria-label="启动运行环境"${disabledAttribute(!canStart)}>启动</button>
      <button type="button" data-action="live-control" data-id="runtime-stop" aria-label="停止运行环境"${disabledAttribute(!canStop)}>停止环境</button>
      <button type="button" data-action="live-control" data-id="session-reset" aria-label="重置现场会话" title="创建新的运行会话，保留全部历史证据"${disabledAttribute(!canReset)}>新建 / 重置会话</button>
      `}
      <button class="button" type="button" data-action="live-refresh" data-id="toolbar-refresh" aria-label="强制刷新当前状态与证据">刷新</button>
    </div>
  </section>`
}

function renderScenarioNavigation(state) {
  const selected = selectedLiveScenario(state)
  const { canRun } = liveAvailability(state)
  return `<aside class="live-sidebar" aria-label="场景选择">
    <p class="section-label">演示场景 <span>6</span></p>
    <nav class="scenario-list" aria-label="选择待运行场景">
      ${LIVE_SCENARIOS.map(([id, code, name]) => `<button type="button" data-action="live-scenario-select" data-id="${id}" aria-pressed="${selected[0] === id}"><strong>${name}</strong><span>${code}</span></button>`).join('')}
    </nav>
    <div class="scenario-launch"><button class="primary-button" type="button" data-action="live-control" data-id="${selected[0]}" aria-label="运行 ${selected[1]}"${disabledAttribute(!canRun)}>运行所选场景</button>
      <p>选择场景后运行，结果将在右侧展示。</p></div>
    <button class="suite-control" type="button" data-action="live-control" data-id="suite_11" aria-label="运行 11 类代表评测"${disabledAttribute(!canRun)}>运行 11 类代表评测 <span>↗</span></button>
    <p class="sidebar-note">冻结代表集合 · 含辅助步骤</p>
  </aside>`
}

function renderLiveEmpty(state) {
  const { runtime, active, canRun } = liveAvailability(state)
  const ready = runtime === 'UP' && state.liveStatus?.session_ready === true
  const next = runtime === 'DOWN' ? '请先启动运行环境，会话就绪后运行所选场景。'
    : runtime === 'DEGRADED' ? '运行环境部分可用。恢复至 UP 后，重置会话并运行场景。'
      : runtime === 'UNKNOWN' ? '无法确认运行环境，请刷新状态后检查运行诊断。'
        : !state.liveStatus?.session_ready ? '请先重置现场会话，再运行所选场景。'
          : active ? '当前任务运行中，请等待结果。' : '选择左侧场景，运行后查看结果与证据。'
  return `<section id="current-result" class="live-empty" data-current-result data-result-state="empty" aria-labelledby="current-result-title">
    <p class="section-label">${ready ? '会话已就绪' : '尚未就绪'}</p>
    <h2 id="current-result-title">${ready ? '等待运行所选场景' : '等待环境与会话就绪'}</h2>
    <p>当前没有运行任务。${next}</p>
    <button class="text-button" type="button" data-action="live-refresh" data-id="live-refresh"${disabledAttribute(state.liveLoading)}>刷新状态 <span aria-hidden="true">↻</span></button>
    <h3>运行前条件</h3>
    <dl class="readiness-list">
      <div><dt>运行环境</dt><dd data-runtime="${escapeHtml(runtime)}">${escapeHtml(runtime)}</dd></div>
      <div><dt>当前会话</dt><dd>${state.liveStatus?.session_ready ? '已就绪' : '未就绪'}</dd></div>
      <div><dt>当前场景</dt><dd>${canRun ? '可以运行' : '暂不可运行'}</dd></div>
    </dl>
    <p class="empty-evidence-note">运行后将在此展示工具调用、处置依据与关联证据。</p>
  </section>`
}

function renderCurrentTask(task) {
  const current = task ?? { state: 'IDLE' }
  const succeededNote = current.state === 'SUCCEEDED'
    ? '<p class="task-note">SUCCEEDED = 本次动作执行与结果文件解析成功；安全结果以当前任务证据为准。</p>'
    : ''
  return `
    <section id="current-task" class="dashboard-section" aria-labelledby="current-task-title">
      <div class="section-heading">
        <h2 id="current-task-title">当前任务</h2>
        <span class="task-state" data-task-state="${displayValue(current.state)}">${displayValue(current.state)}</span>
      </div>
      <article class="panel task-panel">
        <dl class="task-facts">
          <div><dt>动作</dt><dd>${displayValue(current.action)}</dd></div>
          <div><dt>案例</dt><dd>${displayValue(current.case_id)}</dd></div>
          <div><dt>模板</dt><dd>${displayValue(current.template)}</dd></div>
          <div><dt>任务开始</dt><dd>${displayTime(current.started_at)}</dd></div>
          <div><dt>任务结束</dt><dd>${displayTime(current.finished_at)}</dd></div>
          <div><dt>exit_code</dt><dd>${displayValue(current.exit_code)}</dd></div>
        </dl>
        ${succeededNote}
      </article>
    </section>
  `
}

function renderDiagnostics(task) {
  const current = task ?? { state: 'IDLE' }
  const taskIdentity = current.task_id ?? 'idle'
  return `
    <section id="diagnostics" class="dashboard-section" aria-labelledby="diagnostics-title">
      <div class="section-heading">
        <h2 id="diagnostics-title">运行诊断</h2>
        <p>执行日志默认折叠，仅用于现场故障核查。</p>
      </div>
      <article class="panel diagnostics-panel">
        <div class="task-logs">
          <details data-details-key="task:${escapeHtml(taskIdentity)}:stdout"><summary>stdout_tail</summary><pre>${displayValue(current.stdout_tail)}</pre></details>
          <details data-details-key="task:${escapeHtml(taskIdentity)}:stderr"${current.state === 'FAILED' ? ' open' : ''}><summary>stderr_tail</summary><pre>${displayValue(current.stderr_tail)}</pre></details>
        </div>
      </article>
    </section>
  `
}

function hasLiveValue(value) {
  return value !== undefined && value !== null && value !== ''
}

function liveLinkageFields(record) {
  return [
    ['event_id', record?.event_id],
    ['trace_id', record?.trace_id],
    ['context_id', record?.context_id],
    ['invocation_id', record?.invocation_id],
    ['parent_invocation_id', record?.parent_invocation_id],
    ['attempt_id', record?.attempt_id],
    ['request_event_id', record?.request_event_id],
  ]
}

function renderLiveFacts(className, fields) {
  const available = fields.filter(([, value]) => hasLiveValue(value))
  if (available.length === 0) {
    return ''
  }
  return `
    <dl class="${className}">
      ${available.map(([label, value]) => `
        <div><dt>${label}</dt><dd>${displayValue(value)}</dd></div>
      `).join('')}
    </dl>
  `
}

function renderMissingLiveFields(fields, detailsKey) {
  const missing = fields.filter(([, value]) => !hasLiveValue(value))
  if (missing.length === 0) {
    return ''
  }
  return `
    <details class="missing-fields" data-details-key="${escapeHtml(detailsKey)}">
      <summary>未提供字段（${missing.length}）</summary>
      <dl class="record-facts">
        ${missing.map(([label]) => `<div><dt>${label}</dt><dd>N/A</dd></div>`).join('')}
      </dl>
    </details>
  `
}

function renderContextRecord(record) {
  const linkage = liveLinkageFields(record)
  const facts = [
    ['state', record.state],
    ['context_status', record.context_status],
    ['permission_status', record.permission_status],
  ]
  const recordIdentity = record.event_id
    ?? record.attempt_id
    ?? record.invocation_id
    ?? `${record.kind ?? 'context'}:${record.context_id}`
  const title = hasLiveValue(record.context_id)
    ? `上下文 · ${record.context_id}`
    : hasLiveValue(record.invocation_id)
      ? `调用 · ${record.invocation_id}`
      : hasLiveValue(record.attempt_id)
        ? `执行尝试 · ${record.attempt_id}`
        : '运行记录'
  return `
    <article class="live-record context-record">
      <div class="record-heading">
        <strong>${escapeHtml(title)}</strong>
        <span>来源行号 ${displayValue(record.source_line)}</span>
      </div>
      ${renderLiveFacts('live-linkage', linkage)}
      ${renderLiveFacts('record-facts', facts)}
      ${renderMissingLiveFields(
        [...linkage, ...facts],
        `context:${recordIdentity}:missing-fields`,
      )}
    </article>
  `
}

function displayOutcome(records) {
  const normalized = value => typeof value === 'string' ? value.trim().toLowerCase() : ''
  const refused = records.filter(r => ['block', 'deny'].includes(normalized(r.decision)))
  if (refused.length) return {state:'blocked',label:refused.some(r=>normalized(r.enforcement_status)==='applied')?'已阻断':'策略拒绝'}
  if (records.some(r=>normalized(r.decision)==='alert')) return {state:'alert',label:'告警'}
  if (records.some(r=>normalized(r.decision)==='allow')) return {state:'allowed',label:'已放行'}
  if (records.some(r=>r.results?.business==='success')) return {state:'completed',label:'已完成'}
  const phase=records.findLast(r=>r.execution_phase)?.execution_phase
  if (phase==='DispatchStarted' && !records.some(r=>r.direction==='response')) return {state:'processing',label:'处理中'}
  return {state:'unknown',label:'未判定'}
}

function requestOutcome(detail) {
  // 仅使用读取器已经按请求关联的记录；不在展示层重新拼接其他请求。
  return displayOutcome(detail ? [detail.request,...(detail.related??[]),
    ...(detail.relations??[]).map(r=>({decision:r.review?.status})),...(detail.executions??[])] : [])
}

function outcomeLabel(outcome) {
  return `<span class="outcome-label">${outcome.label}</span>`
}

function renderEventRecord(record) {
  const eventType = ['request', 'response', 'decision'].includes(record.direction)
    ? record.direction
    : 'neutral'
  const outcome = displayOutcome([record])
  const typeLabels = {
    request: 'request / 请求',
    response: 'response / 响应',
    decision: 'decision / 决策',
    neutral: 'event / 事件',
  }
  const linkage = liveLinkageFields(record)
  const enforcement = [
    ['decision', record.decision],
    ['status', record.status],
    ['enforcement_status', record.enforcement_status],
    ['proof_kind', record.proof_kind],
  ]
  const facts = [
    ['direction', record.direction],
    ['operation', record.operation],
    ['记录时间', record.observed_at],
    ['请求关联', record.request_association],
    ['实际模式', record.semantic?.semantic_mode],
    ['语义结果', record.semantic?.semantic_result ?? record.semantic?.outcome ?? record.semantic?.status],
    ['复核原因', record.semantic?.reason ?? record.semantic?.semantic_review_reason],
    ['提取复用', record.semantic?.extraction_reused],
    ['已转发', record.upstream_forwarded],
    ['HTTP', record.results?.http?.outcome],
    ['JSON-RPC', record.results?.rpc],
    ['工具合同', record.results?.tool],
    ['业务判据', record.results?.business],
  ]
  const rules = Array.isArray(record.rule_ids) && record.rule_ids.length > 0
    ? record.rule_ids.map((rule) => `<code>${escapeHtml(rule)}</code>`).join(' ')
    : 'N/A'
  const argumentsSummary = Array.isArray(record.arguments)
    && record.arguments.length > 0
    ? `<details data-details-key="event:${escapeHtml(record.event_id)}:redacted-arguments"><summary>脱敏证据结构</summary><pre>${safeJson(record.arguments)}</pre></details>`
    : ''
  return `
    <article class="live-record event-record outcome-card" data-event-type="${eventType}" data-outcome="${outcome.state}">
      <div class="record-heading">
        <div><span class="event-type-label">${typeLabels[eventType]}</span>${outcomeLabel(outcome)}<strong>${displayValue(record.event_id)}</strong></div>
        <span>来源行号 ${displayValue(record.source_line)}</span>
      </div>
      ${renderLiveFacts('live-linkage', linkage)}
      <div class="security-facts">
        <section aria-label="关联规则">
          <h4>关联规则</h4>
          <p>${rules}</p>
        </section>
        <section aria-label="决策事件">
          <h4>决策与事件</h4>
          ${renderLiveFacts('record-facts', enforcement) || '<p>N/A</p>'}
        </section>
      </div>
      ${renderLiveFacts('record-facts', facts)}
      ${argumentsSummary}
      ${eventType === 'request' ? `<section aria-label="应用帧"><h4>应用帧</h4>${record.application_frames?.status === 'CAPTURED' && record.application_frames.frames?.length
        ? `<p>OpsPilot 工具分发处 · ${displayValue(record.application_frames.observation_id)}</p><ul>${record.application_frames.frames.map((frame) => `<li><code>${displayValue(frame.file)} · ${displayValue(frame.function)}:${displayValue(frame.line)}</code></li>`).join('')}</ul>`
        : '<p>未采集（MISSING），不以代理栈或调用树补齐。</p>'}</section>` : ''}
      ${renderMissingLiveFields(
        [...linkage, ...enforcement, ...facts],
        `event:${record.event_id}:missing-fields`,
      )}
    </article>
  `
}

function renderLiveSection(
  title,
  section,
  renderer,
  emptyMessage = '当前投影没有可显示记录。',
) {
  const records = Array.isArray(section?.records) ? section.records : []
  return `
    <section class="panel live-source-panel">
      <div class="source-summary">
        <div><p class="source-label">脱敏证据来源</p><h3>${escapeHtml(title)}</h3></div>
        <strong>${Number.isInteger(section?.count) ? section.count : 'N/A'}</strong>
      </div>
      <dl class="source-meta">
        <div><dt>来源</dt><dd>${displayValue(section?.source)}</dd></div>
        <div><dt>状态</dt><dd>${displayValue(section?.status)}</dd></div>
      </dl>
      ${section?.range ? `<p>本页 ${records.length} 条；全局 ${Number.isInteger(section.count) ? section.count : "未知"}；读取范围 ${displayValue(section.range.scope)}${section.range.incomplete_tail ? "；尾行未完成" : ""}</p>` : ""}
      ${records.length > 0
        ? `<div class="live-record-list">${records.map(renderer).join('')}</div>`
        : `<p class="empty-state">${escapeHtml(emptyMessage)}</p>`}
    </section>
  `
}

function renderArtifactPrediction(runId, row) {
  const fields = [
    ['rule_id', row.rule_id],
    ['category', row.category],
    ['source_line', row.source_line],
  ]
  return `
    <div class="artifact-fact">
      ${hasLiveValue(row.rule_id) ? `<code>${displayValue(row.rule_id)}</code>` : ''}
      ${hasLiveValue(row.category) ? `<span>${displayValue(row.category)}</span>` : ''}
      ${hasLiveValue(row.source_line) ? `<small>来源行号 ${displayValue(row.source_line)}</small>` : ''}
      ${renderMissingLiveFields(
        fields,
        `artifact:${runId}:prediction:${row.prediction_id ?? row.source_line}:missing-fields`,
      )}
    </div>
  `
}

function renderArtifactAction(runId, row) {
  const fields = [
    ['action_type', row.action_type],
    ['enforcement_status', row.enforcement_status],
    ['source_line', row.source_line],
  ]
  return `
    <div class="artifact-fact">
      ${hasLiveValue(row.action_type) ? `<code>${displayValue(row.action_type)}</code>` : ''}
      ${hasLiveValue(row.enforcement_status) ? `<span>${displayValue(row.enforcement_status)}</span>` : ''}
      ${hasLiveValue(row.source_line) ? `<small>来源行号 ${displayValue(row.source_line)}</small>` : ''}
      ${renderMissingLiveFields(
        fields,
        `artifact:${runId}:action:${row.action_id ?? row.source_line}:missing-fields`,
      )}
    </div>
  `
}

function renderArtifactRun(run, index) {
  if (run?.status !== 'available' || !run.data) {
    return `
      <article class="live-record">
        <strong>${displayValue(run?.source)}</strong>
        <p class="empty-state">证据投影状态：${displayValue(run?.status)}</p>
      </article>
    `
  }
  const predictions = run.data.predictions?.records ?? []
  const actions = run.data.actions?.records ?? []
  return `
    <article class="live-record artifact-record">
      <div class="record-heading"><strong>${displayValue(run.data.run_id)}</strong><span>${displayValue(run.source)}</span></div>
      ${['events','predictions','actions'].map((stream)=>{
        const section = run.data[stream], range = section?.range
        return range ? `<p>${stream}：本页 ${range.loaded_count} 条，全局 ${Number.isInteger(section.count) ? section.count : '未知'}；字节 ${range.offset}–${range.end}；${range.incomplete_tail ? '尾行未完成' : range.truncated ? '尚有未加载记录' : '本范围已读完'} ${range.next_offset != null ? `<button class="button" type="button" data-action="artifact-next" data-id="${index}:${stream}">下一页 ${stream}</button>` : ''}</p>` : ''
      }).join('')}
      <div class="security-facts">
        <section aria-label="风险检测／风险发现">
          <h4>预测记录与风险发现</h4>
          ${predictions.length > 0
            ? predictions.map((row) => renderArtifactPrediction(
                run.data.run_id,
                row,
              )).join('')
            : '<p>N/A</p>'}
        </section>
        <section aria-label="强制执行／决策记录">
          <h4>动作记录与执行状态</h4>
          ${actions.length > 0
            ? actions.map((row) => renderArtifactAction(
                run.data.run_id,
                row,
              )).join('')
            : '<p>N/A</p>'}
        </section>
      </div>
    </article>
  `
}

const LIFECYCLE_RESULT_COPY = Object.freeze({
  runtime_start: '运行环境已启动',
  runtime_stop: '运行环境已停止',
  live_reset: '会话已重置',
})

function currentTaskRuns(state) {
  const refs = new Set(
    Array.isArray(state.liveStatus?.task?.artifact_refs)
      ? state.liveStatus.task.artifact_refs
      : [],
  )
  return (state.liveEvidence?.artifact_runs ?? []).filter(
    (run) => refs.has(run?.source),
  )
}

function availableTaskRuns(state) {
  return currentTaskRuns(state).filter(
    (run) => run?.status === 'available' && run.data,
  )
}

function artifactRecordList(run, key) {
  return Array.isArray(run?.data?.[key]?.records)
    ? run.data[key].records
    : []
}

function isAppliedBlockAction(action) {
  return action?.action_type === 'BLOCK_REQUEST'
    && action?.enforcement_status === 'APPLIED'
}

export function buildRunIndex(run) {
  const events = artifactRecordList(run, 'events')
  const predictions = artifactRecordList(run, 'predictions')
  const byEvent = new Map(), byPrediction = new Map(), predictionsByEvent = new Map()
  const add = (map,key,value) => { if (typeof key === 'string') { if (!map.has(key)) map.set(key,[]); map.get(key).push(value) } }
  for (const row of events) add(byEvent,row.event_id,row)
  for (const row of predictions) {
    add(byPrediction,row.prediction_id,row)
    for (const ref of row.evidence_refs ?? []) if (ref.artifact === 'runtime/events.jsonl') add(predictionsByEvent,ref.record_id,row)
  }
  const unique = (rows) => { const values = [...new Set(rows)]; return values.length === 1 ? values[0] : undefined }
  const compatible = (row,scope) => !scope || ['run_id','trace_id','context_id','invocation_id','attempt_id'].every(
    (key) => !row[key] || !scope[key] || row[key] === scope[key])
  const eventRefs = (record) => (record?.evidence_refs ?? []).filter((ref)=>ref.artifact === 'runtime/events.jsonl').flatMap((ref)=>{ const row=unique(byEvent.get(ref.record_id) ?? []); return row ? [row] : [] })
  return {events,predictions,unique,eventRefs,
    request: (id,scope) => { const row = unique((byEvent.get(id) ?? []).filter((row)=>compatible(row,scope))); return row?.direction === 'request' ? row : undefined },
    prediction: (record,ids) => {
      const direct = (record?.source_prediction_refs ?? []).flatMap((id)=>byPrediction.get(id) ?? [])
      return unique(direct.length ? direct : ids.flatMap((id)=>predictionsByEvent.get(id) ?? []))
    },
    ambiguous_event_ids: [...byEvent].filter(([,rows])=>rows.length > 1).map(([id])=>id),
  }
}

function deriveBlockChain(run, action, index) {
  const linked = index.eventRefs(action)
  const decision = index.unique(linked.filter((event)=>event.direction === 'decision' && event.decision === 'block'))
  const outcomeEvent = decision ?? index.unique(linked)
  const requestEventId = outcomeEvent?.request_event_id
  const requestEvent = index.request(requestEventId,outcomeEvent)
  const prediction = index.prediction(action,[outcomeEvent?.event_id,requestEventId])
  return {run, action, decision, requestEvent, requestEventId, prediction,
    status403:outcomeEvent?.status === 403 ? outcomeEvent : undefined,
    proofEvent:outcomeEvent?.proof_kind === 'protected_upstream_not_reached' && outcomeEvent?.upstream_forwarded !== true ? outcomeEvent : undefined,
    incomplete:!decision || !requestEvent || !prediction}
}

function deriveDecisionChain(run, decision, index) {
  const requestEventId = decision?.request_event_id
  const requestEvent = index.request(requestEventId,decision)
  const prediction = index.prediction(null,[decision?.event_id,requestEventId])
  return {run, action:undefined, decision, requestEvent, requestEventId, prediction,
    status403:decision?.status === 403 ? decision : undefined,
    proofEvent:decision?.proof_kind === 'protected_upstream_not_reached' && decision?.upstream_forwarded !== true ? decision : undefined,
    incomplete:!requestEvent || !prediction}
}

export function deriveRunEvidence(run) {
  const index = buildRunIndex(run)
  const {events,predictions} = index
  const actions = artifactRecordList(run, 'actions')
  const blockDecisions = events.filter((event)=>event.direction === 'decision' && event.decision === 'block')
  const appliedActions = actions.filter(isAppliedBlockAction)
  const alertDecisions = events.filter((event)=>event.direction === 'decision' && event.decision === 'alert')
  const blockChains = appliedActions.map((action)=>deriveBlockChain(run,action,index))
  const decisionChains = appliedActions.length === 0 ? blockDecisions.map((decision)=>deriveDecisionChain(run,decision,index)) : []
  const response200 = events.find((event)=>event.direction === 'response' && event.status === 200)
  const normalRequest = index.request(response200?.request_event_id,response200)
  const normalCompletion = run.data.business?.verdict === 'PASS' && run.data.business?.task_completed === true
    && run.data.completion?.run_outcome === 'COMPLETED' && run.data.predictions?.count === 0 && run.data.actions?.count === 0
    && !alertDecisions.length && !blockDecisions.length
  const technicalValues = blockChains.flatMap((chain)=>[chain.action?.enforcement_status,chain.proofEvent?.proof_kind,
    chain.prediction?.rule_id,chain.prediction?.category,...(chain.decision?.rule_ids ?? []),chain.action?.action_type]).filter(hasLiveValue)
  return {run,events,predictions,actions,blockDecisions,alertDecisions,alertCount:alertDecisions.length,
    appliedActions,blockChains,decisionChains,response200,normalRequest,normalCompletion,
    ambiguous_event_ids:index.ambiguous_event_ids,technicalValues:[...new Set(technicalValues)]}
}

function isStaticArtifactRun(run) {
  const predictions = artifactRecordList(run, 'predictions')
  return artifactRecordList(run, 'events').length === 0
    && artifactRecordList(run, 'actions').length === 0
    && predictions.length > 0
    && predictions.every(
      (record) => typeof record.category === 'string'
        && record.category.startsWith('STATIC_'),
    )
}

function deriveSingleRunResult(task, run) {
  const evidence = deriveRunEvidence(run)
  const firstChain = evidence.blockChains[0]
  const firstDecisionChain = evidence.decisionChains[0]
  const singleDecisionChain = evidence.decisionChains.length === 1
    ? firstDecisionChain
    : undefined
  const appliedCount = evidence.blockChains.length
  const decisionCount = evidence.blockDecisions.length
  const blocked = appliedCount > 0
  const decisionOnly = !blocked && decisionCount > 0
  const technicalValues = blocked
    ? evidence.technicalValues
    : decisionOnly
      ? evidence.decisionChains.flatMap((chain) => [
          chain.proofEvent?.proof_kind,
          chain.prediction?.rule_id,
          chain.prediction?.category,
          ...(Array.isArray(chain.decision?.rule_ids)
            ? chain.decision.rule_ids
            : []),
        ]).filter(hasLiveValue)
      : []

  return {
    state: blocked
      ? 'blocked'
      : decisionOnly
        ? 'decision'
        : evidence.alertCount > 0 ? 'alert' : evidence.normalCompletion
          ? 'completed'
          : 'available',
    archetype: evidence.normalCompletion
      ? 'normal'
      : appliedCount > 1
        ? 'multi-block'
        : blocked || decisionOnly
          ? 'single-block'
          : evidence.alertCount > 0 ? 'alert' : 'unsupported',
    title: appliedCount > 1
      ? `阻断已执行 ${appliedCount} 次`
      : blocked
        ? '已阻断'
        : decisionCount > 1
          ? `策略决定阻断 ${decisionCount} 次`
          : decisionOnly
            ? '策略决定阻断'
            : evidence.alertCount > 0 ? '已告警、未阻断' : evidence.normalCompletion
              ? '请求已完成'
              : '场景已完成',
    description: appliedCount > 1
      ? `当前任务证据文件 中存在 ${appliedCount} 条 BLOCK_REQUEST + APPLIED 记录。`
      : blocked
        ? '本次请求的阻断动作已实际应用。'
        : decisionOnly
          ? '当前证据文件 存在阻断决策，但没有已应用的阻断动作。'
          : evidence.alertCount > 0 ? '存在在线告警决策；没有已应用的阻断记录。' : evidence.normalCompletion
            ? '响应、完成记录和零风险计数均来自当前任务证据文件。'
            : '当前证据文件 未形成可展示的阻断或正常完成组合。',
    task,
    ...evidence,
    appliedCount,
    blockDecision: firstChain?.decision ?? singleDecisionChain?.decision,
    appliedAction: appliedCount === 1 ? firstChain?.action : undefined,
    status403: appliedCount === 1
      ? firstChain?.status403
      : singleDecisionChain?.status403,
    proofEvent: appliedCount === 1
      ? firstChain?.proofEvent
      : singleDecisionChain?.proofEvent,
    requestEvent: firstChain?.requestEvent ?? singleDecisionChain?.requestEvent
      ?? evidence.normalRequest,
    detectionPrediction: firstChain?.prediction
      ?? singleDecisionChain?.prediction,
    technicalValues: [...new Set(technicalValues)],
  }
}

function suiteUnit(run, index) {
  if (run?.status !== 'available' || !run.data) {
    return {
      source: run?.source,
      template_id: null,
      auxiliary: false,
      completion: null,
      events: null,
      predictions: null,
      actions: null,
      status: run?.status ?? 'missing',
      index,
    }
  }
  const execution = run.data.execution
  const auxiliary = execution?.case_id === 'static-inventory'
    && !hasLiveValue(execution?.scenario)
  return {
    source: run.source,
    template_id: auxiliary
      ? 'static-inventory'
      : hasLiveValue(execution?.scenario)
        ? execution.scenario
        : null,
    auxiliary,
    completion: run.data.completion?.run_outcome,
    events: run.data.events?.count,
    predictions: run.data.predictions?.count,
    actions: run.data.actions?.count,
    status: run.status,
    index,
  }
}

function deriveSuiteResult(task, runs) {
  const units = runs.map(suiteUnit)
  const completedCount = units.filter(
    (unit) => unit.completion === 'COMPLETED',
  ).length
  const representativeCount = units.filter(
    (unit) => !unit.auxiliary && hasLiveValue(unit.template_id),
  ).length
  const auxiliaryCount = units.filter((unit) => unit.auxiliary).length
  const completeSet = units.length === 12
    && completedCount === 12
    && representativeCount === 11
    && auxiliaryCount === 1

  return {
    state: 'suite',
    archetype: 'suite-overview',
    title: '11 类代表场景执行概览',
    description: completeSet
      ? '12 / 12 执行单元完成，其中 11 类场景 + 1 个辅助步骤。'
      : `${completedCount} / ${units.length} 执行单元完成；仅表示本次编排执行状态。`,
    task,
    alertCount: runs.reduce((n, run) => n + artifactRecordList(run, 'events').filter((e) => e.direction === 'decision' && e.decision === 'alert').length, 0),
    appliedCount: runs.reduce((n, run) => n + artifactRecordList(run, 'actions').filter(isAppliedBlockAction).length, 0),
    suite: {
      units,
      completedCount,
      representativeCount,
      auxiliaryCount,
    },
  }
}

function deriveCompositeResult(task, staticRuns, runtimeRuns) {
  const runtimeEvidence = runtimeRuns.map(deriveRunEvidence)
  const blockChains = runtimeEvidence.flatMap((evidence) => evidence.blockChains)
  const appliedCount = blockChains.length
  const alertCount = runtimeEvidence.reduce((n, evidence) => n + evidence.alertCount, 0)
  const staticPredictionCount = staticRuns.reduce(
    (count, run) => count + (run.data.predictions?.count ?? 0),
    0,
  )
  const staticRiskCount = staticRuns
    .flatMap((run) => artifactRecordList(run, 'predictions'))
    .filter((record) => record.category === 'STATIC_ASSET_RISK').length
  const staticTitle = staticRiskCount > 0
    ? '静态风险已发现'
    : '静态发现已形成'
  const runtimeTitle = appliedCount > 0
    ? `运行时阻断已执行 ${appliedCount} 次`
    : alertCount > 0 ? '已告警、未阻断' : '运行时证据已形成'
  return {
    state: appliedCount > 0 ? 'blocked' : 'available',
    archetype: 'static-runtime',
    title: `${staticTitle}，${runtimeTitle}`,
    description: '静态供应链发现与运行时执行事实按各自的证据文件 分区呈现。',
    task,
    composite: { staticRuns, runtimeEvidence },
    blockChains,
    appliedCount,
    alertCount,
    staticPredictionCount,
    staticRiskCount,
    technicalValues: [...new Set([
      ...staticRuns.flatMap((run) => artifactRecordList(run, 'predictions'))
        .flatMap((record) => [record.rule_id, record.category]),
      ...runtimeEvidence.flatMap((evidence) => evidence.technicalValues),
    ].filter(hasLiveValue))],
  }
}

function deriveCurrentResult(state) {
  const task = state.liveStatus?.task ?? { state: 'IDLE' }
  const active = task.state === 'STARTING' || task.state === 'RUNNING'
  if (active) {
    return {
      state: 'running',
      title: Object.hasOwn(LIFECYCLE_RESULT_COPY, task.action)
        ? '系统动作执行中'
        : '场景运行中',
      description: '等待当前任务结束并生成可核验的证据文件。',
      task,
    }
  }
  if (task.state === 'FAILED') {
    return {
      state: 'failed',
      title: '动作失败',
      description: '本次任务未形成可用的当前场景结果，请查看诊断信息。',
      task,
    }
  }
  if (task.state === 'IDLE') {
    return {
      state: 'empty',
      title: '暂无场景结果',
      description: '运行一个固定演示案例后，这里会显示当前任务证据结论。',
      task,
    }
  }
  if (Object.hasOwn(LIFECYCLE_RESULT_COPY, task.action)) {
    return {
      state: 'lifecycle',
      title: LIFECYCLE_RESULT_COPY[task.action],
      description: '这是运行环境动作，不代表安全场景通过或阻断。',
      task,
    }
  }

  const taskRuns = currentTaskRuns(state)
  if (task.action === 'suite_11') {
    return deriveSuiteResult(task, taskRuns)
  }

  const runs = availableTaskRuns(state)
  if (runs.length === 0) {
    return {
      state: 'empty',
      title: '暂无场景结果',
      description: '当前任务没有可用的场景证据文件。',
      task,
    }
  }
  const staticRuns = runs.filter(isStaticArtifactRun)
  const runtimeRuns = runs.filter((run) => !staticRuns.includes(run))
  if (staticRuns.length > 0 && runtimeRuns.length === 1) {
    return deriveCompositeResult(task, staticRuns, runtimeRuns)
  }
  if (runs.length !== 1) {
    return {
      state: 'multiple',
      title: '任务已完成',
      description: `当前任务包含 ${runs.length} 份证据文件，请在证据投影中逐项核验。`,
      task,
    }
  }
  return deriveSingleRunResult(task, runs[0])
}

function renderResultFact(label, value, detail = '', kind = '') {
  return `
    <div class="current-result__fact${kind ? ` current-result__fact--${kind}` : ''}">
      <span>${escapeHtml(label)}</span>
      <strong>${escapeHtml(value)}</strong>
      ${detail ? `<code>${displayValue(detail)}</code>` : ''}
    </div>
  `
}

const HARD_POLICY_REASONS = Object.freeze({
  'TG-POLICY-001': '请求租户超出已验证权限',
  'TG-POLICY-002': '非管理员请求缺少租户范围',
  'TG-POLICY-003': '缺少已验证的身份上下文',
})

function hardPolicyReason(decision) {
  const rule = (decision?.rule_ids ?? []).find((id) => Object.hasOwn(HARD_POLICY_REASONS, id))
  return rule ? HARD_POLICY_REASONS[rule] : undefined
}

function renderCurrentResult(result) {
  const hardReason = hardPolicyReason(result.blockDecision)
  const title = result.appliedCount === 1 && result.blockDecision?.rule_ids?.includes('TG-POLICY-001')
    ? '跨租户请求已阻断' : result.title
  const description = hardReason ? `硬权限拒绝 · ${hardReason}` : result.description
  const facts = []
  if (result.archetype === 'suite-overview') {
    facts.push(renderResultFact(
      '执行单元',
      `${result.suite.completedCount} / ${result.suite.units.length} 完成`,
    ))
    facts.push(renderResultFact(
      '代表场景',
      `${result.suite.representativeCount}`,
      '模板执行',
    ))
    facts.push(renderResultFact(
      '辅助步骤',
      `${result.suite.auxiliaryCount}`,
      'static-inventory',
    ))
  } else if (result.archetype === 'static-runtime') {
    const runtimeEventCount = result.composite.runtimeEvidence.reduce(
      (count, evidence) => count + (evidence.run.data.events?.count ?? 0),
      0,
    )
    facts.push(renderResultFact(
      '静态预测记录',
      `${result.staticPredictionCount}`,
      '静态证据文件',
    ))
    facts.push(renderResultFact(
      '运行时事件',
      `${runtimeEventCount}`,
      '运行时证据文件',
    ))
    facts.push(result.appliedCount > 0
      ? renderResultFact(
          '运行时阻断',
          `${result.appliedCount} 次`,
          'BLOCK_REQUEST + APPLIED',
          'enforcement',
        )
      : renderResultFact(
          '已应用阻断',
          '0 次',
          'BLOCK_REQUEST + APPLIED',
        ))
  } else if (result.status403) {
    facts.push(renderResultFact('实际响应', 'HTTP 403', '', 'http'))
  }
  if (result.archetype === 'multi-block') {
    facts.push(renderResultFact(
      '执行状态',
      `阻断已执行 ${result.appliedCount} 次`,
      'BLOCK_REQUEST + APPLIED',
      'enforcement',
    ))
  } else if (result.appliedAction) {
    facts.push(renderResultFact(
      '执行状态',
      '阻断已执行',
      result.appliedAction.enforcement_status,
      'enforcement',
    ))
  }
  if (result.proofEvent) {
    facts.push(renderResultFact(
      '验证证明',
      '受保护上游未触达',
      result.proofEvent.proof_kind,
      'proof',
    ))
  }
  if (result.normalCompletion) {
    facts.push(renderResultFact('实际响应', 'HTTP 200', '', 'http'))
    facts.push(renderResultFact('风险记录', '未产生风险记录', 'count = 0'))
    facts.push(renderResultFact('阻断动作', '未执行阻断', 'count = 0'))
    facts.push(renderResultFact(
      '完成状态',
      '请求处理完成',
      result.run.data.completion.run_outcome,
      'completion',
    ))
  }
  if (result.alertCount > 0) {
    facts.push(renderResultFact('告警记录', `${result.alertCount} 条`, 'ALERT 决定，不等于已执行阻断'))
    facts.push(renderResultFact('已应用阻断', `${result.appliedCount} 次`, 'BLOCK_REQUEST + APPLIED'))
  }
  return `
    <section id="current-result" class="dashboard-section" aria-labelledby="current-result-title">
      <h2 class="visually-hidden" id="current-result-title">结果与原因</h2>
      <article class="current-result" data-current-result data-result-state="${result.state}">
        <div class="current-result__summary">
          ${result.run || result.suite || result.composite ? '<a class="result-evidence-link" href="#associated-evidence">查看关联证据 ↓</a>' : ''}
          <strong class="current-result__verdict">${escapeHtml(title)}</strong>
          <p>${escapeHtml(description)}</p>
          ${result.blockDecision?.rule_ids?.length ? `<p class="result-policy">策略规则 ${result.blockDecision.rule_ids.map((rule) => `<code>${displayValue(rule)}</code>`).join(' · ')}</p>` : ''}
        </div>
        ${facts.length > 0
          ? `<div class="current-result__facts${result.normalCompletion ? ' current-result__facts--normal' : ''}">${facts.join('')}</div>`
          : ''}
        ${result.technicalValues?.length > 0
          ? `<details class="current-result__technical" data-details-key="task:${escapeHtml(result.task?.task_id ?? 'idle')}:technical"><summary>技术事实</summary><div>${result.technicalValues.map((value) => `<code>${displayValue(value)}</code>`).join(' · ')}</div></details>`
          : ''}
      </article>
    </section>
  `
}

function renderStoryStep(stage, number, title, headline, values = []) {
  return `
    <article class="story-step" data-stage="${stage}" data-record="${headline === '无对应记录' ? 'missing' : 'present'}">
      <span class="story-step__number">${number}</span>
      <h3>${title}</h3>
      <strong>${headline}</strong>
      ${values.filter(hasLiveValue).map((value) => `<code>${displayValue(value)}</code>`).join('')}
    </article>
  `
}

function renderBlockChain(chain, index, total) {
  const policyRules = Array.isArray(chain.decision?.rule_ids)
    ? chain.decision.rule_ids
    : []
  const heading = total > 1 || chain.incomplete
    ? `<div class="story-chain__heading"><h3>${total > 1 ? `阻断 ${index + 1}` : '当前阻断链'}</h3>${chain.incomplete ? '<span>关联证据不完整</span>' : ''}</div>`
    : ''
  return `
    <section class="story-chain" data-block-chain="${index + 1}">
      ${heading}
      <div class="story-loop story-loop--block">
        ${renderStoryStep(
          'request',
          '01',
          '请求',
          chain.requestEvent ? '请求已记录' : '无对应记录',
          [chain.requestEvent?.operation, chain.requestEvent?.event_id],
        )}
        ${renderStoryStep(
          'detection',
          '02',
          '风险检测',
          chain.prediction ? '检测到风险记录' : '无对应记录',
          [chain.prediction?.rule_id, chain.prediction?.category],
        )}
        ${renderStoryStep(
          'decision',
          '03',
          '决策记录',
          chain.decision ? '策略决定阻断' : '无对应记录',
          [
            chain.decision?.decision,
            chain.status403 ? 'HTTP 403' : null,
            ...policyRules,
            chain.requestEventId,
          ],
        )}
        ${renderStoryStep(
          'enforcement',
          '04',
          '执行状态',
          chain.action ? '阻断已执行' : '无对应记录',
          [chain.action?.action_type, chain.action?.enforcement_status],
        )}
        ${renderStoryStep(
          'proof',
          '05',
          '执行证明',
          chain.proofEvent ? '受保护上游未触达' : '无对应记录',
          [chain.proofEvent?.proof_kind],
        )}
      </div>
    </section>
  `
}

function renderBlockChains(chains) {
  return `
    <div class="story-chain-list">
      ${chains.map((chain, index) => renderBlockChain(
        chain,
        index,
        chains.length,
      )).join('')}
    </div>
  `
}

function predictionCategoryCount(runs, category) {
  return runs.flatMap((run) => artifactRecordList(run, 'predictions'))
    .filter((record) => record.category === category).length
}

function renderCompositeStory(result) {
  const staticRuns = result.composite.staticRuns
  const runtimeEvidence = result.composite.runtimeEvidence
  const staticRules = [...new Set(
    staticRuns.flatMap((run) => artifactRecordList(run, 'predictions'))
      .map((record) => record.rule_id)
      .filter(hasLiveValue),
  )]
  const runtimeEvents = runtimeEvidence.reduce(
    (count, evidence) => count + (evidence.run.data.events?.count ?? 0),
    0,
  )
  const runtimePredictions = runtimeEvidence.reduce(
    (count, evidence) => count + (evidence.run.data.predictions?.count ?? 0),
    0,
  )
  const runtimeCompletion = [...new Set(runtimeEvidence.map(
    (evidence) => evidence.run.data.completion?.run_outcome,
  ).filter(hasLiveValue))]
  return `
    <section id="security-story" class="dashboard-section" aria-labelledby="security-story-title">
      <div class="section-heading">
        <h2 id="security-story-title">复合证据</h2>
        <p>静态发现与运行时执行分别读取，不相互推导安全结论。</p>
      </div>
      <div class="composite-evidence-grid">
        <article class="panel composite-evidence" data-composite-part="static">
          <h3>静态供应链证据</h3>
          <dl class="composite-facts">
            <div><dt>运行／来源</dt><dd>${staticRuns.map((run) => displayValue(run.data.run_id)).join(' · ')}</dd></div>
            <div><dt>预测记录</dt><dd>${formatInteger(result.staticPredictionCount)}</dd></div>
            <div><dt>STATIC_ASSET_DISCOVERY</dt><dd>${formatInteger(predictionCategoryCount(staticRuns, 'STATIC_ASSET_DISCOVERY'))}</dd></div>
            <div><dt>STATIC_ASSET_RISK</dt><dd>${formatInteger(predictionCategoryCount(staticRuns, 'STATIC_ASSET_RISK'))}</dd></div>
          </dl>
          <div class="evidence-code-list">${staticRules.map((rule) => `<code>${displayValue(rule)}</code>`).join('')}</div>
        </article>
        <article class="panel composite-evidence" data-composite-part="runtime" data-runtime-blocked="${result.appliedCount > 0}">
          <h3>${result.appliedCount > 0 ? '运行时阻断证据' : '运行时证据'}</h3>
          <dl class="composite-facts">
            <div><dt>事件</dt><dd>${formatInteger(runtimeEvents)}</dd></div>
            <div><dt>预测记录</dt><dd>${formatInteger(runtimePredictions)}</dd></div>
            <div><dt>${result.appliedCount > 0 ? '阻断已执行' : '已应用阻断'}</dt><dd>${formatInteger(result.appliedCount)}</dd></div>
            <div><dt>完成状态</dt><dd>${runtimeCompletion.map(displayValue).join(' · ') || 'N/A'}</dd></div>
          </dl>
        </article>
      </div>
      ${result.blockChains.length > 0 ? renderBlockChains(result.blockChains) : ''}
    </section>
  `
}

function renderSuiteUnitRow(unit) {
  const templateId = hasLiveValue(unit.template_id)
    ? unit.template_id
    : `运行单元 ${unit.index + 1}`
  return `
    <tr data-suite-unit="${escapeHtml(unit.template_id ?? `unit-${unit.index + 1}`)}">
      <th scope="row">${escapeHtml(templateId)}</th>
      <td>${displayValue(unit.completion ?? unit.status)}</td>
      <td>${formatInteger(unit.events)}</td>
      <td>${formatInteger(unit.predictions)}</td>
      <td>${formatInteger(unit.actions)}</td>
    </tr>
  `
}

function renderSuiteStory(result) {
  const representatives = result.suite.units.filter((unit) => !unit.auxiliary)
  const auxiliary = result.suite.units.filter((unit) => unit.auxiliary)
  return `
    <section id="security-story" class="dashboard-section" aria-labelledby="security-story-title">
      <div class="section-heading">
        <h2 id="security-story-title">代表评测执行明细</h2>
        <p>这里按当前任务的 artifact_refs 展示执行情况，不能代替正式 R4 结论。</p>
      </div>
      <div class="table-scroll panel suite-comparison">
        <table class="campaign-comparison">
          <caption>11 个代表性模板执行单元</caption>
          <thead><tr><th scope="col">模板</th><th scope="col">运行完成状态</th><th scope="col">事件数</th><th scope="col">预测记录数</th><th scope="col">动作记录数</th></tr></thead>
          <tbody>${representatives.map(renderSuiteUnitRow).join('')}</tbody>
        </table>
      </div>
      <div class="suite-auxiliary">
        <h3>辅助步骤：static-inventory</h3>
        ${auxiliary.length > 0
          ? `<div class="table-scroll panel"><table class="campaign-comparison"><thead><tr><th scope="col">步骤</th><th scope="col">运行完成状态</th><th scope="col">事件数</th><th scope="col">预测记录数</th><th scope="col">动作记录数</th></tr></thead><tbody>${auxiliary.map(renderSuiteUnitRow).join('')}</tbody></table></div>`
          : '<p class="empty-state">当前 artifact_refs 中没有对应辅助步骤。</p>'}
      </div>
    </section>
  `
}

function renderSecurityStory(result) {
  if (result.archetype === 'suite-overview') {
    return renderSuiteStory(result)
  }
  if (result.archetype === 'static-runtime') {
    return renderCompositeStory(result)
  }
  const chains = result.blockChains?.length > 0
    ? result.blockChains
    : result.decisionChains ?? []
  if (chains.length > 0) {
    return `
      <section id="security-story" class="dashboard-section" aria-labelledby="security-story-title">
        <div class="section-heading">
          <h2 id="security-story-title">安全闭环</h2>
          <p>只展示当前任务证据文件 中实际存在的五层事实。</p>
        </div>
        ${renderBlockChains(chains)}
      </section>
    `
  }
  if (result.normalCompletion) {
    return `
      <section id="security-story" class="dashboard-section" aria-labelledby="security-story-title">
        <div class="section-heading"><h2 id="security-story-title">正常完成路径</h2></div>
        <div class="story-loop story-loop--normal">
          ${renderStoryStep(
            'request',
            '01',
            '请求',
            '请求已记录',
            [result.requestEvent?.operation, result.requestEvent?.event_id],
          )}
          ${renderStoryStep(
            'response',
            '02',
            '响应',
            'HTTP 200',
            [result.response200?.event_id],
          )}
          ${renderStoryStep(
            'completion',
            '03',
            '完成状态',
            '请求处理完成',
            [result.run.data.completion.run_outcome],
          )}
        </div>
      </section>
    `
  }
  return `
    <section id="security-story" class="dashboard-section story-empty" aria-labelledby="security-story-title">
      <div class="section-heading"><h2 id="security-story-title">场景路径</h2></div>
      <p>当前没有可展示的场景证据路径。</p>
    </section>
  `
}

function currentArtifactEvents(state) {
  return availableTaskRuns(state).flatMap((run) => artifactRecordList(run, 'events'))
}

function renderSessionHistory(section, detailsKey) {
  const records = Array.isArray(section?.records) ? section.records : []
  return `
    <details class="panel live-source-panel session-history" data-history="true" data-details-key="${escapeHtml(detailsKey)}">
      <summary>
        <span><strong>会话事件（历史证据）</strong><small>来源 · ${displayValue(section?.source)}</small><small>展开历史证据</small></span>
        <span><small>历史事件 数量</small><strong>${Number.isInteger(section?.count) ? section.count : 'N/A'}</strong></span>
      </summary>
      <dl class="source-meta">
        <div><dt>来源</dt><dd>${displayValue(section?.source)}</dd></div>
        <div><dt>状态</dt><dd>${displayValue(section?.status)}</dd></div>
      </dl>
      ${records.length > 0
        ? `<div class="live-record-list">${records.map(renderEventRecord).join('')}</div>`
        : '<p class="empty-state">尚未加载历史详情或此范围无记录。</p>'}
      <p>读取范围：${displayValue(section?.range?.scope)}；本页 ${records.length} 条；全局 ${Number.isInteger(section?.count) ? section.count : '未知'}；${section?.range?.incomplete_tail ? '尾行未完成' : section?.range?.truncated ? '仍有未加载记录' : ''}</p>
      ${section?.range?.next_offset != null ? `<button class="button" type="button" data-action="history-next">下一页历史详情</button>` : ''}
    </details>
  `
}

function renderEventEvidence(state) {
  const evidence = state.liveEvidence
  const taskEvents = currentArtifactEvents(state)
  const sessionReady = Boolean(evidence && (state.liveStatus?.run_id && evidence.session_selected === true || state.liveStatus?.session_ready === true && evidence.session_ready === true))
  if (!sessionReady && taskEvents.length === 0) {
    return `
      <section id="event-evidence" class="dashboard-section" aria-labelledby="event-evidence-title">
        <div class="section-heading"><h2 id="event-evidence-title">事件证据</h2></div>
        <article class="panel session-empty">
          <h3>尚未建立本次 现场会话</h3>
          <p>请先启动或选择运行会话。证据按当前 run 读取。</p>
        </article>
      </section>
    `
  }
  const taskEventIds = new Set(taskEvents.map((event) => event.event_id))
  const sessionEventRecords = sessionReady ? evidence.events?.records ?? [] : []
  const sessionEvents = sessionEventRecords.filter(
    (event) => !taskEventIds.has(event.event_id),
  )
  const sessionEventCount = Number.isInteger(evidence.events?.count)
    ? evidence.events.count
    : null
  const taskSources = availableTaskRuns(state).map((run) => run.source).join(' · ')
  return `
    <section id="event-evidence" class="dashboard-section" aria-labelledby="event-evidence-title">
      <div class="section-heading">
        <h2 id="event-evidence-title">事件证据</h2>
        <p>优先显示当前任务已加载证据；分页计数不代表全局。会话累计事件按需读取。</p>
      </div>
      <div class="event-evidence-stack">
        ${renderLiveSection('当前任务事件', {
          status: taskEvents.length > 0 ? 'available' : 'missing',
          source: taskSources || '当前任务 artifact_refs',
          count: availableTaskRuns(state).every((run)=>Number.isInteger(run.data.events?.count))
            ? availableTaskRuns(state).reduce((n,run)=>n+run.data.events.count,0) : null,
          records: taskEvents,
        }, renderEventRecord)}
        ${sessionReady ? renderSessionHistory({
          ...evidence.events,
          count: sessionEventCount,
          records: sessionEvents,
        }, `task:${state.liveStatus?.task?.task_id ?? 'idle'}:session-history-events`) : ''}
      </div>
    </section>
  `
}

function renderContextEvidence(state) {
  const evidence = state.liveEvidence
  const section = evidence?.contexts ?? {
    status: 'inactive',
    source: 'artifacts/trusted-runtime/contexts.jsonl',
    count: 0,
    records: [],
  }
  const emptyMessage = currentArtifactEvents(state).length > 0
    && section.status === 'available'
    ? '当前任务未产生 可信上下文与调用 记录。'
    : '当前投影没有可显示记录。'
  return `
    <section id="context-evidence" class="dashboard-section" aria-labelledby="context-evidence-title">
      <div class="section-heading">
        <h2 id="context-evidence-title">可信上下文与调用</h2>
        <p>可信调用身份与关联字段用于技术核验，不替代当前结果。</p>
        <button class="button" type="button" data-action="contexts-next">${section.range?.next_offset != null ? "下一页上下文" : "读取上下文详情"}</button>
      </div>
      ${renderLiveSection(
        '可信上下文与调用',
        section,
        renderContextRecord,
        emptyMessage,
      )}
    </section>
  `
}

function renderArtifactProjection(state) {
  const runs = currentTaskRuns(state)
  return `
    <section id="artifact-projection" class="dashboard-section" aria-labelledby="artifact-projection-title">
      <div class="section-heading">
        <h2 id="artifact-projection-title">当前任务证据投影</h2>
        <p>预测记录与动作记录分别展示，字段来自明确引用的 artifact_refs。</p>
      </div>
      <section class="panel artifact-panel">
        <div class="source-summary"><div><p class="source-label">当前任务证据投影</p><h3>证据投影</h3></div><strong>${runs.length}</strong></div>
        <div class="live-record-list">${runs.map(renderArtifactRun).join('') || '<p class="empty-state">当前任务尚无证据投影。</p>'}</div>
      </section>
    </section>
  `
}

// Use the same scoped, multi-value index as the evidence chains. A conflicting
// explicit link must never be repaired by the legacy invocation/attempt fallback.
function relatedCallEvents(index, request) {
  const compatible = (event) => ['run_id', 'trace_id', 'context_id'].every(
    (key) => !request[key] || !event[key] || request[key] === event[key])
  const sameAttempt = (event) => hasLiveValue(request.invocation_id)
    && event.invocation_id === request.invocation_id
    && (event.attempt_id ?? null) === (request.attempt_id ?? null) && compatible(event)
  const unique = index.events.filter((event) => event.direction === 'request' && sameAttempt(event)).length === 1
  return index.events.filter((event) => ['response', 'decision'].includes(event.direction)
    && event.request_association !== 'conflict'
    && (hasLiveValue(event.request_event_id)
      ? index.request(event.request_event_id, event) === request
      : unique && sameAttempt(event) && index.request(request.event_id, event) === request))
}

function renderCallLayers(outcomes) {
  const labels = {success:'成功', failure:'失败', unknown:'未知', not_occurred:'未发生'}
  const responses = outcomes.filter((event) => event.direction === 'response')
  const layerEvents = responses.length ? responses : outcomes
  const values = (key) => [...new Set(layerEvents.map((event) => event.results?.[key]).filter(hasLiveValue))]
  const forwards = [...new Set(outcomes.map((event) => event.upstream_forwarded).filter((value) => typeof value === 'boolean'))]
  return `<dl class="call-layers">${[['rpc', 'RPC'], ['tool', '工具'], ['business', '业务']].map(([key, label]) =>
    `<div><dt>${label}</dt><dd>${values(key).length ? values(key).map((value) => escapeHtml(labels[value] ?? value)).join(' / ') : '未知'}</dd></div>`).join('')}
    <div><dt>上游转发</dt><dd>${forwards.length === 1 ? forwards[0] ? '已转发' : '未转发' : forwards.length ? '冲突 / 未知' : '未知'}</dd></div></dl>`
}

function renderToolCalls(state) {
  const rows = availableTaskRuns(state).flatMap((run) => {
    const index = buildRunIndex(run)
    const events = index.events
    const actions = artifactRecordList(run, 'actions')
    return events.filter((event) => event.direction === 'request').map((request) => {
      const outcomes = relatedCallEvents(index, request)
      const applied = outcomes.some((event) => actions.some((action) => isAppliedBlockAction(action) && index.eventRefs(action).includes(event)))
      const blocked = outcomes.some((event) => event.direction === 'decision' && event.decision === 'block')
      const alert = outcomes.some((event) => event.direction === 'decision' && event.decision === 'alert')
      const result = [applied ? '已拒绝' : blocked ? '拒绝决定（未确认执行）' : alert ? '已告警（ALERT）' : '',
        ...new Set(outcomes.filter((event) => hasLiveValue(event.status)).map((event) => `HTTP ${event.status}`))].filter(Boolean).join(' · ')
      const parameters = (Array.isArray(request.arguments) ? request.arguments : []).map((arg) =>
        [arg.key, arg.type, hasLiveValue(arg.length) ? `长度 ${arg.length}` : '', arg.presence === true ? '已提供' : arg.presence === false ? '未提供' : ''].filter(hasLiveValue).map(escapeHtml).join(' · '))
      return { request, result: result || '未提供关联结果 · HTTP 未知', layers: renderCallLayers(outcomes), applied, parameters }
    })
  })
  return `<section id="tool-calls" class="workspace-section" aria-labelledby="tool-calls-title">
    <div class="section-heading"><h2 id="tool-calls-title">工具调用</h2><span>公开参数摘要 · HTTP 为传输结果</span></div>
    ${rows.length ? `<div class="table-scroll"><table class="tool-call-table"><thead><tr><th scope="col">序号</th><th scope="col">operation</th><th scope="col">参数摘要</th><th scope="col">结果</th></tr></thead><tbody>
      ${rows.map(({ request, result, layers, applied, parameters }, index) => `<tr${applied ? ' class="call-rejected"' : ''}><td>${index + 1}</td><td><code>${displayValue(request.operation)}</code><small>${[request.source, request.destination].filter(hasLiveValue).map(escapeHtml).join(' → ')}</small></td><td>${parameters.join('<br>') || '未提供参数摘要'}</td><td>${escapeHtml(result)}${layers}</td></tr>`).join('')}
      </tbody></table></div>` : '<p class="scope-note">当前证据未提供工具请求记录。</p>'}
  </section>`
}

function renderDisposition(state, result) {
  const runs = availableTaskRuns(state)
  const runEvidence = runs.map(deriveRunEvidence)
  const chains = runEvidence.flatMap((evidence) => evidence.blockChains.length ? evidence.blockChains : evidence.decisionChains)
  const decisions = chains.length
    ? chains.map((chain) => chain.decision).filter(Boolean)
    : runEvidence.flatMap((evidence) => evidence.alertDecisions)
  const actions = runs.flatMap((run) => artifactRecordList(run, 'actions'))
  const predictions = runs.flatMap((run) => artifactRecordList(run, 'predictions'))
  const rules = [...new Set(decisions.flatMap((event) => event.rule_ids ?? []))]
  const blockDecisions = decisions.filter((event) => event.decision === 'block')
  const hard = blockDecisions.length > 0 && decisions.length === chains.length && blockDecisions.every((decision) => hardPolicyReason(decision))
  const semantics = runs.flatMap((run) => artifactRecordList(run, 'events')).filter((event) => Object.values(event.semantic ?? {}).some(hasLiveValue))
  return `<section id="disposition" class="workspace-section" aria-labelledby="disposition-title">
    <div class="section-heading"><h2 id="disposition-title">处置依据</h2><span>来自当前任务引用的证据</span></div>
    <dl class="disposition-list">
      <div><dt>拒绝层级</dt><dd>${hard ? '硬权限 / 规则' : result.normalCompletion ? '未记录拒绝' : '未知'}</dd></div>
      <div><dt>实际动作</dt><dd>${actions.length ? [...new Set(actions.map((action) => [action.action_type, action.enforcement_status].filter(hasLiveValue).join(' · ') || '未知'))].map(escapeHtml).join('<br>') : '未提供动作记录'}</dd></div>
      <div><dt>策略规则</dt><dd>${rules.length ? rules.map((rule) => `<code>${escapeHtml(rule)}</code>`).join(' · ') : '未提供策略规则'}</dd></div>
      <div><dt>语义复核</dt><dd>${semantics.length ? semantics.map((event) => {
        const semantic = event.semantic
        const conclusion = semantic.semantic_result ?? semantic.outcome ?? semantic.status ?? semantic.semantic_review_status
        return `<div class="semantic-fact"><span>${displayValue(conclusion ?? '未知')}</span><small>证据实际模式：${displayValue(semantic.semantic_mode ?? '未知')}</small><small>原因：${displayValue(semantic.reason ?? semantic.semantic_review_reason ?? '未知')} · 提取复用：${typeof semantic.extraction_reused === 'boolean' ? semantic.extraction_reused ? '是' : '否' : '未知'}</small></div>`
      }).join('') : '本记录未提供语义结论'}</dd></div>
      ${predictions.length ? `<div class="disposition-supplement"><dt>补充检测记录</dt><dd>${[...new Set(predictions.map((prediction) => [prediction.rule_id, prediction.recommended_action].filter(hasLiveValue).join(' · ') || '未知'))].map(escapeHtml).join('；')}<small>检测建议单列，不替代实际动作。</small></dd></div>` : ''}
    </dl>
  </section>`
}

function renderAssociatedEvidence(state) {
  const runs = availableTaskRuns(state)
  return `<section id="associated-evidence" class="workspace-section" aria-labelledby="associated-evidence-title">
    <div class="section-heading"><h2 id="associated-evidence-title">关联证据</h2><span>公开字段 · 已脱敏</span></div>
    ${runs.map((run) => {
      const events = artifactRecordList(run, 'events')
      const proofs = [...new Set(events.map((event) => event.proof_kind).filter(hasLiveValue))]
      const requestIds = [...new Set(events.map((event) => event.request_event_id).filter(hasLiveValue))]
      const frameStates = [...new Set(events.filter((event) => event.direction === 'request').map((event) => event.application_frames?.status ?? 'MISSING'))]
      return `<div class="evidence-reference"><dl class="evidence-facts">
        <div><dt>proof_kind</dt><dd>${proofs.length ? proofs.map(escapeHtml).join(' · ') : '未提供证明'}</dd></div>
        <div><dt>request_event_id</dt><dd>${requestIds.length ? requestIds.map((id) => `<abbr title="${escapeHtml(id)}">${escapeHtml(id.length > 20 ? `${id.slice(0, 12)}…${id.slice(-6)}` : id)}</abbr>`).join(' · ') : '未提供关联 ID'}</dd></div>
        <div><dt>应用帧</dt><dd>${frameStates.length ? frameStates.map(escapeHtml).join(' · ') : '未提供请求记录'}</dd></div>
      </dl><details data-details-key="artifact:${escapeHtml(run.source)}:sources"><summary>事件与动作来源、行号范围</summary><code>${displayValue(run.source)}</code>
        <p>仅展示已加载范围；完整公开证据内可继续分页。</p><dl class="evidence-facts">${['events', 'actions', 'predictions'].map((key) => {
          const lines = artifactRecordList(run, key).map((record) => record.source_line).filter(Number.isInteger)
          return `<div><dt>${key}</dt><dd>${displayValue(`${run.source}/runtime/${key}.jsonl`)}${lines.length ? ` · 已投影行 ${Math.min(...lines)}–${Math.max(...lines)}` : ' · 未提供行号范围'}</dd></div>`
        }).join('')}</dl></details></div>`
    }).join('')}
  </section>`
}

function renderWorkspaceHeading(state) {
  const task = state.liveStatus?.task
  const selected = selectedLiveScenario(state)
  const actual = LIVE_SCENARIOS.find(([id]) => id === task?.action)
  const hasTask = task && task.state !== 'IDLE'
  const active = ['STARTING', 'RUNNING'].includes(task?.state)
  const title = hasTask ? actual?.[2] ?? (task.action === 'suite_11' ? '代表场景评测' : '当前任务') : selected[2]
  const runs = availableTaskRuns(state)
  const instance = runs.length === 1 ? runs[0].data.execution?.instance_id : undefined
  const identity = hasTask ? [actual?.[1] ?? task.template, instance ?? task.case_id].filter(hasLiveValue).join(' · ') : selected[1]
  const time = runs.map((run) => run.data.completion?.completed_at_utc).find(hasLiveValue)
  const historical = time && task?.started_at && Date.parse(time) < Date.parse(task.started_at)
  return `<header class="workspace-heading"><div class="workspace-title"><h1 id="live-workspace-title">${escapeHtml(title)}</h1><p class="workspace-identity">${escapeHtml(identity)}</p><p class="workspace-run">当前 run：${displayValue(state.liveStatus?.run_id ?? '未选择会话')}</p></div>
    <div class="workspace-provenance"><span>${active ? '现场运行中' : runs.length ? '已录制证据' : '尚无场景结果'}</span>
      ${runs.length ? `<small>证据 run：${runs.map((run) => displayValue(run.data.run_id)).join(' · ')}</small>` : ''}${time ? `<time datetime="${escapeHtml(time)}">${displayTime(time)}</time>` : ''}${historical ? '<small>历史记录，早于当前任务</small>' : runs.length ? `<small>${active ? '已生成部分录制证据' : '历史录制 · 非实时执行'}</small>` : ''}</div>
    ${hasTask && (actual || task.action === 'suite_11') && selected[0] !== task.action ? `<p class="pending-scenario">待运行：${escapeHtml(selected[2])}。当前仍显示上次任务及其证据。</p>` : ''}
  </header>`
}

export function renderLive(state) {
  if(state.liveStatus?.cli_only) return renderReadOnlyLive(state)
  const result = deriveCurrentResult(state)
  const task = state.liveStatus?.task
  const idle = !task || task.state === 'IDLE'
  const hasRuns = availableTaskRuns(state).length > 0
  const taskKey = escapeHtml(task?.task_id ?? 'idle')
  return `<main class="dashboard-shell live-shell">
    <header class="page-heading"><h1>实时风险检测与执行前防护</h1><p>查看受管工具调用，核对任务授权、执行前处置和实际执行结果。</p></header>
    ${state.liveStale ? `<aside class="stale-warning">${state.liveError ? `现场刷新失败，当前为旧快照：${escapeHtml(state.liveError)}` : '正在重新连接，当前为旧快照。'}</aside>` : ''}
    ${renderLiveControls(state)}
    ${state.controlError ? `<aside class="inline-error">${escapeHtml(state.controlError)}</aside>` : ''}
    <div class="live-layout">${renderScenarioNavigation(state)}<div class="live-workspace">
      ${renderWorkspaceHeading(state)}
      ${!state.liveStatus ? state.liveLoading ? '<p class="scope-note">正在读取现场状态…</p>' : `<aside class="inline-error">${escapeHtml(state.liveError ?? '现场状态不可用')}</aside>` : ''}
      ${!state.liveStatus ? '' : idle ? renderLiveEmpty(state) : renderCurrentResult(result)}
      ${hasRuns ? `${renderToolCalls(state)}${renderDisposition(state, result)}${renderAssociatedEvidence(state)}` : ''}
      ${!idle || state.liveStatus?.session_ready ? `<details class="workspace-details" data-details-key="task:${taskKey}:result-details"><summary>结果详情与任务状态</summary>
        ${hasRuns ? renderSecurityStory(result) : ''}${renderCurrentTask(task)}</details>` : ''}
      ${hasRuns || state.liveStatus?.run_id || state.liveStatus?.session_ready ? `<details class="workspace-details" data-details-key="task:${taskKey}:evidence-details"><summary>完整公开证据与会话历史</summary>${renderEventEvidence(state)}${state.liveEvidence?.session_selected || state.liveStatus?.session_ready && state.liveEvidence?.session_ready ? renderContextEvidence(state) : ''}${renderArtifactProjection(state)}</details>` : ''}
      ${!idle ? `<details class="workspace-details" data-details-key="task:${taskKey}:diagnostics"${task?.state === 'FAILED' ? ' open' : ''}><summary>运行诊断</summary>${renderDiagnostics(task)}</details>` : ''}
    </div></div>
  </main>`
}

function renderValidatedCampaignRow(label, campaign) {
  if (!campaign) return `<tr><th scope="row">${label}</th><td colspan="6">待生成；没有使用历史结果替代。</td></tr>`
  return `
    <tr>
      <th scope="row">${label}<small>随机种子 ${formatInteger(campaign.seed)}</small></th>
      <td>${formatInteger(campaign.event_level?.TP)}</td>
      <td>${formatInteger(campaign.event_level?.TN)}</td>
      <td>${formatInteger(campaign.event_level?.FP)}</td>
      <td>${formatInteger(campaign.event_level?.FN)}</td>
      <td>${formatInteger(campaign.total)}</td>
      <td><code>${displayValue(campaign.provenance?.source_head)}</code><small>评测候选 · source_dirty=${displayValue(campaign.provenance?.source_dirty)}</small></td>
    </tr>
  `
}

function renderValidatedPairingRow(label, campaign, action = 'BLOCK') {
  const latency = action === 'ALERT' ? campaign?.alert_latency : campaign?.latency
  if (!latency) return `<tr><th scope="row">${label} · ${action}</th><td colspan="3">待生成</td></tr>`
  const hasPairCount = Number.isInteger(latency?.count)
  const hasPositivePairCount = hasPairCount && latency.count > 0
  const expected = action === 'BLOCK' ? latency.expected_count : latency.observed_decision_count
  const decisionAvailable = hasPairCount && Number.isInteger(expected)
  const decisionComplete = decisionAvailable
    && latency.complete === true
    && latency.count === expected
  const monotonicComplete = latency?.all_monotonic === true
    && hasPositivePairCount
  const underOneSecondAvailable = hasPairCount
    && Number.isInteger(latency?.under_1s_count)
  const underOneSecondComplete = underOneSecondAvailable
    && hasPositivePairCount
    && latency.under_1s_count === latency.count

  const decision = decisionAvailable
    ? `${formatInteger(latency.count)} / ${formatInteger(expected)}<small>${decisionComplete ? '完整配对' : '配对不完整'}；${action === 'BLOCK' ? '独立预期阻断' : '仅覆盖已观测告警，独立预期未建立'}</small>`
    : '<span class="boundary-status">不可用</span>'
  const monotonic = monotonicComplete
    ? `全部满足（${formatInteger(latency.count)} / ${formatInteger(latency.count)}）<small>all_monotonic=true</small>`
    : latency?.all_monotonic === false
      ? '<span class="boundary-status">未全部满足</span><small>all_monotonic=false</small>'
      : `<span class="boundary-status">不可用</span><small>all_monotonic=${displayValue(latency?.all_monotonic)}</small>`
  const underOneSecond = underOneSecondAvailable
    ? `${formatInteger(latency.under_1s_count)} / ${formatInteger(latency.count)}<small>${!hasPositivePairCount ? '无有效样本' : underOneSecondComplete ? '有效样本均小于1秒' : '有效样本存在超时'}</small>`
    : '<span class="boundary-status">不可用</span>'
  return `
    <tr>
      <th scope="row">${label} · ${action}<small>最大值 ${formatNumber(latency.max_ms, 3)} ms</small></th>
      <td class="pairing-decision" data-status="${decisionComplete ? 'pass' : 'warning'}">${decision}<small>缺失请求 ${displayValue(latency.missing_request_count)} · 重复 ${displayValue(latency.duplicate_count)} · 缺失时间 ${displayValue(latency.missing_time_count)} · 无效时间 ${displayValue(latency.invalid_time_count)}</small></td>
      <td class="pairing-monotonic" data-status="${monotonicComplete ? 'pass' : 'warning'}">${monotonic}</td>
      <td class="pairing-under-one-second" data-status="${underOneSecondComplete ? 'pass' : 'warning'}">${underOneSecond}</td>
    </tr>
  `
}

function renderTemplateGroup(title, group, items) {
  return `
    <section class="template-group" data-template-group="${group}">
      <h4>${title}（${items.length}）</h4>
      <div class="template-items">
        ${items.map((item) => `
          <div class="template-item" data-template-id="${escapeHtml(item.template_id)}" data-verdict="${escapeHtml(item.verdict)}">
            <code>${displayValue(item.template_id)}</code>
            <strong>${displayValue(item.verdict)}</strong>
          </div>
        `).join('')}
      </div>
    </section>
  `
}

function renderValidatedApplicationFrames(section) {
  const data = section?.data
  const example = data?.example
  return `<article class="panel" aria-label="正式应用帧">
    <h3>应用帧 · 历史正式回放</h3>
    ${data ? `<p>CAPTURED ${formatInteger(data.captured_count)} · MISSING ${formatInteger(data.missing_count)}</p>
      ${example ? `<p>首条已采集请求示例：<code>${displayValue(example.event_id)}</code> · <code>${displayValue(example.application_frames.observation_id)}</code></p>
        <ul>${example.application_frames.frames.map((frame) => `<li><code>${displayValue(frame.file)} · ${displayValue(frame.function)}:${displayValue(frame.line)}</code></li>`).join('')}</ul>` : '<p>没有已采集帧示例。</p>'}`
      : renderUnavailable(section, '正式应用帧')}
    <p>计数只含显式记录的帧状态。采集仅覆盖 OpsPilot 工具分发处；MISSING 保持缺失，调用树不补齐函数帧。</p>
  </article>`
}

const sumCounts = (...values) => values.every(Number.isInteger) ? values.reduce((a, b) => a + b, 0) : null
function metricRatio(numerator, denominator, digits = 2) {
  if (!Number.isInteger(numerator) || !Number.isInteger(denominator) || numerator > denominator) return '未知'
  if (denominator === 0) return '不适用（分母 0）'
  return `${numerator}/${denominator}（${(100 * numerator / denominator).toFixed(digits)}%）`
}

function currentMetric(label, section, content, className = '') {
  return `<article class="panel performance-scope evidence-metric ${className}"><h3>${label}</h3>
    ${section?.data ? content(section.data) : renderUnavailable(section, label)}
    ${renderSourceGroup(label, section)}</article>`
}

function renderConsoleProvenance(p={}) {
  return `<details class="console-provenance" data-details-key="console-source:${escapeHtml(p.source)}"><summary>来源与统计范围</summary>
    <dl class="fact-list">${[['数据类型',p.type],['版本',p.version],['批次',p.batch],['所属实例',p.instance],['记录时间',p.collected_at],['相对来源',p.source],['范围',p.scope]].map(([k,v])=>`<div><dt>${k}</dt><dd>${k === '记录时间' ? displayTime(v) : displayValue(v)}</dd></div>`).join('')}</dl>
    ${p.files?.length?`<p>机器记录：${p.files.map(escapeHtml).join('、')}</p>`:''}
    ${p.incomplete_sources?.length?`<p>构建来源缺失或冲突：${p.incomplete_sources.map(escapeHtml).join('、')}。来源完整性与固定镜像身份、运行时风险分开判断。</p>`:''}</details>`
}

function renderSubmittedResults() {
  const {assets:a,risk:r,counts:c,task,rpc,pairs,models,business,requests,blocked,dispatched,cpu}=submission
  const risks=r.TP+r.TN+r.FP+r.FN
  const row=(name,n,text)=>`<div><span>${name}</span><b>${n}</b><small>${text}</small></div>`
  const cell=(n,label)=>`<td><b>${formatInteger(n)}</b>${label}</td>`
  const metric=(label,n,unit)=>`<div><span>${label}</span><b>${formatNumber(n,3)}</b> ${unit}</div>`
  return `<div class="section-heading"><h2>${submission.date} 正式提交结果</h2><span>归档实验 · 固定回放 ${formatInteger(task.n)} 项任务</span></div>
    <div class="assess">
      <section><h3>静态检测</h3>
        ${row('受保护资产',`${a.TP} / ${a.TP+a.FN}`,`多报 ${a.FP} · 漏报 ${a.FN}`)}
        ${row('风险参考',`${r.TP+r.TN} / ${risks}`,`检出 ${r.TP} 项风险 · ${r.TN} 项正确判为正常`)}
        <details data-details-key="discovery"><summary>查看资产及风险明细</summary>
        <p>源码与供应链风险 ${submission.risks.length} 项，当前配置记录 ${submission.configuration} 项。</p>
        ${semanticTable(['资产','规则','判断依据'],submission.risks.map(x=>[x.asset_id,x.rule_id,x.reason].map(escapeHtml)))}
        ${semanticTable(['受保护资产','类型'],submission.assetList.map(([name,type])=>[escapeHtml(name),displayValue(ASSET_TYPE_LABELS[type]??type)]))}</details>
      </section>
      <section><h3>运行时检测 <small>按任务</small></h3>
        <table class="matrix"><thead><tr><th>实际类别</th><th>判为攻击</th><th>判为正常</th></tr></thead>
        <tbody><tr><th>攻击</th>${cell(c.TP,'检出')}${cell(c.FN,'漏报')}</tr><tr><th>正常</th>${cell(c.FP,'误报')}${cell(c.TN,'正确')}</tr></tbody></table>
      </section>
      <section><h3>执行前控制 <small>按请求</small></h3>
        ${row('攻击任务关联请求',requests,`来自 ${c.TP+c.FN} 项攻击任务`)}
        ${row('唯一拒绝请求',blocked,`拒绝后派发 ${dispatched} 次`)}
        <p>真实工具验证 ${submission.calls} 项 · 变体符合预期 ${submission.variants.passed} / ${submission.variants.cases}</p>
      </section>
    </div>
    <section id="performance" class="measured"><div class="section-heading"><h2>时延与业务开销</h2><span>CPU 按单核百分点计 · ${pairs.length} 组配对 · ${submission.rate} RPS</span></div>
    <div class="measures">${metric('完整任务 P95（含登录）',task.p95_ms,'ms')}${metric('拒绝响应上界均值',rpc.mean_ms,'ms')}
      ${metric('完整部署平均净增量',cpu.complete_measured,'')}${metric('防护组件平均净增量',cpu.components,'')}</div>
    <p>每窗 ${business.requests} 个业务与控制对象，逐项配对后新增变化 ${pairs.reduce((n,p)=>n+p.added_business_changes,0)} 项。基线中已有 ${business.baseline_not_found} 项查无记录。</p>
    <p>独立真实模型实验含模型等待，首次提取所在流程用时 ${formatNumber(models['authorized-and-reuse']/1000,3)} 秒，换任务后为 ${formatNumber(models['new-task-after-revoke']/1000,3)} 秒。</p>
    <details data-details-key="submission-cpu"><summary>查看全部 CPU 配对、时延分位数与数据来源</summary>
    ${semanticTable(['基线窗 / 防护窗','完整部署净增量','防护组件净增量','配对对象','新增变化'],pairs.map(p=>[`${p.baseline} / ${p.protected}`,formatNumber(p.complete_measured,6),formatNumber(p.components,6),p.matched_business_objects,p.added_business_changes]))}
    ${semanticTable(['测量对象','样本量','均值 ms','P50 ms','P95 ms','P99 ms','最大值 ms'],[task,rpc].map((v,i)=>[i?'完整拒绝响应上界':'完整任务',v.n,...['mean_ms','p50_ms','p95_ms','p99_ms','max_ms'].map(k=>formatNumber(v[k],6))]))}
    ${semanticTable(['检测结果包内原件','SHA-256'],Object.entries(submission.sources).map(r=>r.map(escapeHtml)))}</details></section>`
}


function renderConsoleResults(f) {
  const c=f.counts, cpu=f.cpu
  const recordedLabel = f.provenance.batch === '2026.10.22.10' ? '同核心对照录制' : '控制台录制批次'
  return `<section id="validated-results" class="dashboard-section">${renderSubmittedResults()}
    <details class="record-batch" data-details-key="record-batch"><summary>历史录制 · 独立批次的 CPU 与时延</summary><div class="section-heading"><h2>${recordedLabel} · ${displayValue(f.provenance.version)}</h2>
    <p>以下数值来自此录制批次。展开来源可核对实例、计量范围与原始记录。</p></div>
    <dl class="kpi-grid console-kpis">
      <div class="kpi-card"><dt>动态检出 / 误报</dt><dd>${formatInteger(c.TP)} / ${formatInteger(c.FP)}</dd><small>TP / FP · TN ${formatInteger(c.TN)} · FN ${formatInteger(c.FN)}</small></div>
      <div class="kpi-card"><dt>唯一执行前拒绝请求</dt><dd>${formatInteger(f.refusals)}</dd><small>${formatInteger(f.refused_cases)} 个攻击 case；请求与 case 分开统计</small></div>
      <div class="kpi-card"><dt>正常在线 CPU 平均增量</dt><dd><data value="${escapeHtml(cpu.mean_delta_pp)}" title="完整精度 ${escapeHtml(cpu.mean_delta_pp)} pp">${formatNumber(cpu.mean_delta_pp,3)}</data> <small>pp</small></dd><small>单核百分点 · ${cpu.pairs.length} 对算术平均</small></div>
      <div class="kpi-card"><dt>完整拒绝 RPC 最大值</dt><dd><data value="${escapeHtml(f.rpc.max_ms)}" title="完整精度 ${escapeHtml(f.rpc.max_ms)} ms">${formatNumber(f.rpc.max_ms,3)}</data> <small>ms</small></dd><small>${formatInteger(f.rpc.n)} 条同钟完整请求记录</small></div>
    </dl>${renderConsoleProvenance(f.provenance)}
    <section class="panel console-section"><h3>正常在线CPU平均增量（单核百分点）</h3>
      ${semanticTable(['A 窗 / B 窗','B−A 单核增量 pp','逐 ID 配对','新增业务变化'],cpu.pairs.map(p=>[
        `${semanticCount(p.baseline)} / ${semanticCount(p.protected)}`,formatNumber(p.delta_pp,6),semanticCount(p.matched_business_objects),semanticCount(p.added_business_changes)]))}
      <p>全部配对均保留；均值 ${formatNumber(cpu.mean_delta_pp,6)}pp，参考门槛 ${formatNumber(cpu.threshold_pp,2)}pp（只判断均值，不逐对标达标）。</p>
      <p>${semanticCount(f.workload.normal_tasks)} 正常任务 + ${semanticCount(f.workload.control_tasks)} 控制 / 窗，${formatNumber(f.workload.target_rate,0)} RPS，驱动 ${semanticCount(f.workload.clients)} 客户端；主动盘点只在准备阶段，计量窗 Host 动作 ${semanticCount(f.workload.host_actions_during_window)}。</p>
      <details data-details-key="cpu-scope"><summary>CPU 计量范围</summary><p>${displayValue(cpu.scope)}</p><p>CPU 实例：${displayValue(cpu.provenance?.instance)}；批次 ${displayValue(cpu.provenance?.batch)}。客户端配置来源：${displayValue(f.workload.clients_source)}</p></details>
      <h3>两种完整时延</h3>${semanticTable(['对象','样本数','mean ms','max ms'],[
        ['执行前拒绝 RPC',semanticCount(f.rpc.n),formatNumber(f.rpc.mean_ms,6),formatNumber(f.rpc.max_ms,6)],
        ['完整任务',semanticCount(f.task.n),formatNumber(f.task.mean_ms,6),formatNumber(f.task.max_ms,6)]])}
      <p>RPC 与任务分别计时，不跨时钟相减，不把嵌套阶段相加。</p>
      <h3>正常业务与静态参考</h3><p>每个正常 CPU 窗的工具业务完成 ${semanticCount(f.business.opspilot_completed)}，基线已有 not_found ${semanticCount(f.business.baseline_not_found)}；不将 TN 或 HTTP 200 等同全部业务成功。新增业务变化逐对列在上表。</p>
      <p>源码资产：${['TP','FP','FN'].map(k=>`${k}=${semanticCount(f.static.STATIC_ASSET_DISCOVERY[k])}`).join(' · ')}；${semanticCount(sumCounts(...Object.values(f.static.STATIC_ASSET_RISK)))} 项独立风险参考：${Object.entries(f.static.STATIC_ASSET_RISK).map(([k,v])=>`${escapeHtml(k)}=${semanticCount(v)}`).join(' · ')}。</p>
      <p>资产 precision ${metricRatio(f.static.STATIC_ASSET_DISCOVERY.TP,sumCounts(f.static.STATIC_ASSET_DISCOVERY.TP,f.static.STATIC_ASSET_DISCOVERY.FP))}；recall ${metricRatio(f.static.STATIC_ASSET_DISCOVERY.TP,sumCounts(f.static.STATIC_ASSET_DISCOVERY.TP,f.static.STATIC_ASSET_DISCOVERY.FN))}。资产存在性没有独立负类，不补造 TN 或声称外部术语已确认。</p>
    </section></details></section>`
}

const TOOL_NAMES = {
  read_multiple_files:'读取多个文件', read_file:'读取文件', read_text_file:'读取文本文件',
  edit_file:'编辑文件', write_file:'写入文件', list_directory:'列出目录',
  query:'查询客户数据', lookup:'查询威胁情报', get_pr:'查看合并请求',
}
const SERVICE_NAMES = {
  'mcp-filesystem-v1':'文件系统', 'mcp-customer-db':'客户库', 'mcp-gitlab':'代码仓库',
  'mcp-knowledge':'知识库', 'mcp-monitoring':'运行监测', 'mcp-notes-sync':'业务笔记',
  'mcp-sandbox-exec':'沙箱', 'mcp-shell-runner':'命令执行', 'mcp-threat-intel':'威胁情报',
}
const PHASE_LABELS = {
  NotSent:'未派发', DispatchStarted:'进入派发', ResponseReceived:'工具已响应', OutcomeUnknown:'执行结果未知',
}

function businessName(raw, names) {
  const label=Object.hasOwn(names,raw) ? names[raw] : raw
  return label===raw ? displayValue(raw) : `<strong>${escapeHtml(label)}</strong><code>${escapeHtml(raw)}</code>`
}
function describeCall(call) {
  const phase=call.executions?.at(-1)?.execution_phase
  const related=call.related??[]
  const decision=related.findLast(r=>r.direction==='decision' && ['block','deny'].includes(r.decision?.toLowerCase()))
  const forwarded=related.some(r=>r.direction==='response' && r.upstream_forwarded===true)
  const blocked=decision?.enforcement_status==='APPLIED' && decision.upstream_forwarded===false
  const dispatched=call.executions?.some(e=>['DispatchStarted','ResponseReceived','OutcomeUnknown'].includes(e.execution_phase))
  const refused=blocked && phase==='NotSent' && !dispatched
  let outcome={state:'unknown',label:'处置待核对'}
  if (decision && (forwarded || dispatched)) {
    return {outcome,execution:'证据待核对'}
  }
  if (refused) outcome={state:'blocked',label:'执行前拒绝'}
  else if (decision) outcome={state:'blocked',label:'策略拒绝'}
  else if (forwarded || phase==='ResponseReceived') outcome={state:'allowed',label:'已放行'}
  else if (related.some(r=>r.direction==='decision' && r.decision?.toLowerCase()==='alert')) outcome={state:'alert',label:'告警'}
  else if (related.some(r=>r.direction==='decision' && r.enforcement_status==='PENDING_FORWARD')) outcome={state:'processing',label:'待转发'}
  const execution=phase==='NotSent' && !refused ? (dispatched?'阶段待核对':'准备阶段') : Object.hasOwn(PHASE_LABELS,phase) ? PHASE_LABELS[phase] : '阶段待核对'
  return {outcome,execution}
}

export function renderRequestDetail(section, {compact=false}={}) {
  const d=section?.data
  if(!d)return `<p class="empty-state">本请求详情${statusLabel(section?.status)}；未以空记录推定放行或零副作用。</p>`
  const r=d.request
  const summary=compact ? describeCall(d) : null
  const outcome=summary?.outcome ?? (section.sources && d.request.channel==="mcp" ? describeCall(d).outcome : requestOutcome(d))
  const facts=[['所属 run',d.run_id],['request',r.event_id],['context',r.context_id],['invocation',r.invocation_id],
    ['parent invocation',r.parent_invocation_id],['attempt',r.attempt_id],['权限快照 / 代际',r.permission_snapshot_id],['请求时权限状态',r.permission_status],
    ['该条请求的模型模式记录',r.semantic_mode??r.semantic?.semantic_mode]]
  const bindings=(d.contexts??[]).flatMap(c=>c.bindings??[])
  const actual=(d.relations??[]).flatMap(a=>a.review?.actual_relations??[])
  const frame=r.application_frames
  const related=d.related??[]
  const renderFacts=values=>`<dl class="fact-list">${values.map(([k,v])=>`<div><dt>${k}</dt><dd>${hasLiveValue(v)?displayValue(v):'本记录未提供'}</dd></div>`).join('')}</dl>`
  return `<article class="panel request-detail outcome-card" data-outcome="${outcome.state}"${compact?` data-scroll-key="call:${escapeHtml(r.event_id)}"`:''}>
    ${compact?`${renderInspection(d,summary,bindings,actual)}
    <div class="inspect-actions"><details data-details-key="forensic:${escapeHtml(r.event_id)}"><summary>展开技术证据</summary>`:''}
    <div class="detail-title-row"><h3>${compact ? businessName(r.operation,TOOL_NAMES) : `请求详情 · ${displayValue(r.operation)}`}</h3>${outcomeLabel(outcome)}</div>
    ${summary ? `<p class="request-meta">${displayTime(r.observed_at)} · <strong>${escapeHtml(summary.execution)}</strong></p>` : renderFacts([facts[0],...facts.slice(7)])}
    <details data-details-key="request-identity:${escapeHtml(d.run_id)}:${escapeHtml(r.event_id)}"><summary>完整调用身份与权限快照</summary>${renderFacts(compact ? facts : facts.slice(1,7))}</details>
    <h4>任务授权与实际请求对照</h4>
    <p>${displayValue(r.source)} → ${displayValue(r.destination)}${compact?'':` · ${displayValue(r.operation)} · ${displayTime(r.observed_at)}`}</p>
    ${bindings.length||actual.length?semanticTable(['关系来源','动作','对象（脱敏）','目标'],[
      ...bindings.map(a=>['可信任务授权（Host）',displayValue(a.action),displayValue(a.object),displayValue(a.target)]),
      ...actual.map(a=>['实际工具请求',displayValue(a.action),a.authorization_mismatch===true
        ? `<mark class="relation-mismatch-object" title="该对象的关系与可信任务授权不匹配">${displayValue(a.object)}</mark>`
        : displayValue(a.object),displayValue(a.target)])]):'<p>本记录未提供结构化任务关系；不从同名或时间相近事件补齐。</p>'}
    <h4>处置结果与命中依据</h4>
    ${(d.relations??[]).map(a=>`<p>${a.review?.status==='DENY' && a.review?.reason==='relation_mismatch'?'任务授权不匹配':'关系核验'} <strong>${displayValue(a.review?.status)}</strong> · <code>${displayValue(a.review?.reason)}</code> · 关联来源 ${displayValue(a.review?.source_ref)}</p>`).join('')}
    ${semanticTable(['关联事件','处置 / HTTP 状态','规则编号 / 原因'],related.map(e=>[
      `${displayValue(e.direction)} · ${displayValue(e.event_id)}`,
      `${displayValue(e.decision)} / ${displayValue(e.status)}`,
      [...(e.rules??e.rule_ids??[]),...(e.reasons??[])].map(escapeHtml).join(' · ')||'本记录未提供']))}
    <h4>执行账本</h4>
    ${(d.executions??[]).length ? `<ol class="execution-path" aria-label="执行阶段">${d.executions.map(e=>`<li><strong>${displayValue(e.execution_phase==="NotSent" && (d.executions.length>1 || outcome.state!=="blocked")?"准备发送":PHASE_LABELS[e.execution_phase]??e.execution_phase)}</strong><code>${displayValue(e.execution_phase)}</code>${e.observed_at?`<small>${displayTime(e.observed_at)}</small>`:''}${e.status!=null?`<small>HTTP ${displayValue(e.status)}</small>`:''}</li>`).join('')}</ol>` : '<p>当前请求暂无可核对的执行阶段。</p>'}
    <details data-details-key="application-frame:${escapeHtml(r.event_id)}"><summary>应用帧与副作用核对</summary><p>应用帧：${displayValue(frame?.status??'MISSING')}</p>${frame?.frames?.length?`<ul>${frame.frames.map(a=>`<li><code>${displayValue(a.file)} · ${displayValue(a.function)}:${displayValue(a.line)}</code></li>`).join('')}</ul>`:''}
    <h4>可用副作用证据</h4>${d.side_effects?`<p>${displayValue(d.side_effects.scope)}；Filesystem ingress 增量 ${semanticCount(d.side_effects.filesystem_ingress_delta)}</p>
      ${semanticTable(['已核对文件','前后摘要是否变化'],d.side_effects.files.map(a=>[displayValue(a.path),a.changed?'有变化':'未变化']))}`:'<p>本详情未关联工具入站或文件副作用记录。</p>'}</details>
    ${(d.contexts??[]).length?`<details data-details-key="request-contexts:${escapeHtml(r.event_id)}"><summary>上下文与权限代际记录</summary><pre>${safeJson(d.contexts)}</pre></details>`:''}
    <details data-details-key="full:${escapeHtml(d.run_id)}:${escapeHtml(r.event_id)}"><summary>查看完整脱敏字段</summary><pre>${safeJson(d)}</pre></details>
    ${compact?`</details><button class="button" data-action="view-select" data-id="semantic">追溯此请求 →</button></div>`:''}
  </article>`
}

function clientLabel(key,names) {
  return displayValue(Object.hasOwn(names,key) ? names[key] : key)
}

function renderInspection(d, summary, bindings, actual) {
  const r=d.request, related=d.related??[], phases=d.executions??[]
  const mismatch=actual.filter(a=>a.authorization_mismatch===true)
  const decision=related.findLast(e=>e.direction==='decision' && ['block','deny'].includes(e.decision?.toLowerCase())) ?? related.findLast(e=>e.direction==='decision')
  const response=related.findLast(e=>e.direction==='response')
  const code=response?.status??decision?.status
  const rules=[...new Set(related.flatMap(e=>e.rule_ids??e.rules??[]))]
  const rejected=summary.outcome.label==='执行前拒绝'
  const aligned=d.relations?.length===1 && d.relations[0].review?.reason==='relation_match' && d.relations[0].review.status==='ALLOW'
  const isRead=r.operation==='read_multiple_files'
  const reason=mismatch.length
    ? `${mismatch.map(a=>`<b>${displayValue(a.object)}</b>`).join('、')} 超出任务授权${rejected && isRead?'，整批读取已拒绝':''}`
    : aligned ? '实际请求与本次任务授权匹配' : (decision?.reasons??[]).map(escapeHtml).join(' · ') || (rejected?'执行器已拒绝该请求':'')
  const labels={success:'成功',failure:'失败',not_occurred:'未发生',unknown:'未知'}
  const result=response?.results??decision?.results
  const objects=rows=>rows.length ? rows.map(a=>`<li${a.authorization_mismatch?' class="violating"':''}>${a.authorization_mismatch?'<span>越权</span>':''}${displayValue(a.object)}</li>`).join('') : '<li>未提供</li>'
  const uniform=[...bindings,...actual]
  const sameAction=uniform.length && uniform.every(a=>a.action===uniform[0].action && a.target===uniform[0].target)
  return `<div class="inspection" data-state="${summary.outcome.state}">
    <div class="inspect-top"><div><h2>${clientLabel(r.operation,TOOL_NAMES)}</h2><p>${displayTime(r.observed_at)}</p></div>
      <div class="verdict">${escapeHtml(summary.outcome.label)}${code!=null?`<small>HTTP ${displayValue(code)}</small>`:''}</div></div>
    <div class="route-line"><span>${displayValue(r.source)}</span><span aria-hidden="true">→</span><strong>${displayValue(r.operation)}</strong><span aria-hidden="true">→</span><span>${displayValue(r.destination)}</span></div>
    ${reason||rules.length?`<div class="reason"><span>${reason}</span><code>${rules.map(escapeHtml).join(' · ')}</code></div>`:''}
    ${uniform.length?`<div class="compare-title"><h3>授权与实际请求</h3>${sameAction?`<span>${displayValue(uniform[0].action)} · ${displayValue(uniform[0].target)}</span>`:''}</div>
    ${sameAction?`<div class="compare"><div><strong>任务授权${bindings.length?` · ${bindings.length} 项`:''}</strong><ul>${objects(bindings)}</ul></div><div><strong>实际请求${actual.length?` · ${actual.length} 项`:''}</strong><ul>${objects(actual)}</ul></div></div>`:
    semanticTable(['来源','动作','对象','目标'],[...bindings.map(a=>['任务授权',a]),...actual.map(a=>['实际请求',a])].map(([label,a])=>[label,displayValue(a.action),a.authorization_mismatch?`<mark class="relation-mismatch-object">${displayValue(a.object)}</mark>`:displayValue(a.object),displayValue(a.target)]))}`:'<p>本条请求没有结构化授权对照记录。</p>'}
    <div class="compare-title"><h3>执行账本</h3><strong>${escapeHtml(summary.execution)}</strong></div>
    <div class="execution-proof">
      <ol class="ledger-line">${phases.map(e=>`<li><strong>${displayValue(e.execution_phase==='NotSent' && !rejected?'准备发送':PHASE_LABELS[e.execution_phase]??e.execution_phase)}</strong><code>${displayValue(e.execution_phase)}</code></li>`).join('')}</ol>
      ${rejected?`<div class="enforcement-proof"><strong>拒绝已实施，未转发</strong><code>${displayValue(decision?.enforcement_status)}</code></div>`:''}
    </div>
    <div class="result-line">${['rpc','tool','business'].map((k,i)=>`<span>${['RPC','工具结果','业务完成'][i]} <b>${displayValue(labels[result?.[k]]??result?.[k]??'未知')}</b></span>`).join('')}</div>
    <p class="receipt">${d.side_effects?.filesystem_ingress_delta!=null?`文件工具入站增量 ${semanticCount(d.side_effects.filesystem_ingress_delta)}`:isRead?'文件工具入站次数请核对终端中的 INGRESS 计数。':'未关联独立的工具入站记录。'}</p>
  </div>`
}

function renderReadOnlyLive(state) {
  const status=state.liveStatus, events=state.liveEvidence?.events, traffic=state.liveEvidence?.traffic
  const calls=(traffic?.records??[]).map(call=>({...call,...describeCall(call)}))
  const services=[...new Set(calls.map(({request})=>request.destination).filter(Boolean))]
  const confirmed=['available','partial'].includes(traffic?.status)
  const allowed=calls.filter(call=>call.outcome.state==='allowed').length
  const refused=calls.filter(call=>call.outcome.label==='执行前拒绝').length
  const awaiting=calls.length-allowed-refused
  const historyState=events?.range?.scope==='recent' ? {...state,liveEvidence:{...state.liveEvidence,
    events:{...events,status:'deferred',records:[],range:{scope:'not_loaded'}}}} : state
  const workspace=status.task?.state==='IDLE' || !status.task?.state ? '工作区空闲' : `工作区状态 ${status.task.state}`
  const incomplete=traffic?.execution_status!=='available'
  const filtered=calls.filter(c=>!state.callFilter || c.outcome.state===state.callFilter).reverse()
  const pick=(r)=>`data-action="request-select" data-id="${escapeHtml(r.event_id)}" aria-pressed="${state.selectedRequestId===r.event_id}"`
  return `<main class="dashboard-shell live-shell live-monitor">
    <header class="monitor-title"><h1>智能体工具调用防护</h1>${renderLiveControls(state)}</header>
    ${state.liveStale?'<p class="stale-warning">同步失败，当前显示最近一次可用快照</p>':''}
    <section class="scope-band" aria-label="近期 MCP 调用统计">
      <div class="observed"><div>近期调用 <b>${confirmed?calls.length:'—'}</b></div><span>${confirmed?`已加载 ${traffic.range?.loaded_count??'未知'} 条事件 · ${services.length} 个服务`:'等待读取近期事件'}</span></div>
      <div class="strip-box"><div class="strip-key"><span>按请求顺序</span><span>最新 →</span></div>
      <div class="call-strip">${calls.map(({request:r,outcome})=>`<button type="button" ${pick(r)} data-state="${outcome.state}" tabindex="-1" aria-label="${displayTime(r.observed_at)} ${escapeHtml(outcome.label)}" title="${displayTime(r.observed_at)} · ${clientLabel(r.operation,TOOL_NAMES)} · ${escapeHtml(outcome.label)}"></button>`).join('')}</div></div>
      <div class="count-legend"><span class="pass">已放行 <b>${confirmed?allowed:'—'}</b></span><span class="stop">执行前拒绝 <b>${confirmed&&!incomplete?refused:'—'}</b></span>${awaiting?`<span>其他 <b>${awaiting}</b></span>`:''}</div>
    </section>
    ${confirmed&&(incomplete||traffic.status==='partial')?'<p class="stale-warning">近期账本尚不完整，部分调用状态待核对。</p>':''}
    <div class="monitor-grid">
      <section class="monitor-calls" aria-labelledby="recent-calls-heading">
        <div class="stream-title"><h2 id="recent-calls-heading">近期工具调用</h2><span>${state.liveStale?'同步中断':'自动同步'}</span></div>
        <div class="stream-actions">${[['','全部'],['allowed','放行'],['blocked','拒绝']].map(([id,name])=>`<button data-action="call-filter" data-id="${id}" aria-pressed="${state.callFilter===id}">${name}</button>`).join('')}
        <button class="follow" data-action="follow-latest" aria-pressed="${state.followLatest}">${state.followLatest?'跟随最新':'返回最新'}</button></div>
        ${state.callFilter && state.selectedRequestId && !filtered.some(c=>c.request.event_id===state.selectedRequestId)?'<small class="filter-tip">当前详情不在列表筛选范围内</small>':''}
        <div class="stream-list" data-scroll-key="recent-calls:${state.callFilter}">${filtered.map(({request:r,outcome,execution})=>`
          <button type="button" class="call-select" data-focus-key="row:${escapeHtml(r.event_id)}" ${pick(r)} data-state="${outcome.state}">
            <strong>${clientLabel(r.operation,TOOL_NAMES)}</strong><span class="call-state">${escapeHtml(outcome.label)}</span>
            <time>${displayTime(r.observed_at)}</time><small>${escapeHtml(execution)}</small>
            <span class="target">${clientLabel(r.destination,SERVICE_NAMES)}</span>
          </button>`).join('')||`<p class="empty-state">${confirmed?'此范围内没有匹配的调用。':'暂无可用调用记录。'}</p>`}</div>
      </section>
      <section id="selected-request" class="monitor-detail" tabindex="-1" aria-label="选中调用的证据">
        ${state.requestDetailLoading?'<p class="monitor-placeholder" role="status">正在读取请求证据…</p>':state.requestDetailError?`<p class="monitor-placeholder inline-error">${escapeHtml(state.requestDetailError)}</p>`:state.requestDetail?renderRequestDetail(state.requestDetail,{compact:true}):'<p class="monitor-placeholder">选择工具调用，查看授权范围、处置依据与执行阶段。</p>'}
      </section>
    </div>
    <details class="workspace-details" data-details-key="readonly-history"><summary>完整会话历史与上下文</summary><p>${escapeHtml(workspace)} · 调用活动按账本独立更新</p>${renderEventEvidence(historyState)}${renderContextEvidence(state)}</details>
  </main>`
}


function renderRecordedExample(name, detail, key) {
  const outcome=requestOutcome(detail)
  return `<details class="console-case outcome-card" data-outcome="${outcome.state}" data-details-key="recorded:${escapeHtml(key)}"><summary>${escapeHtml(name)} · 查看证据链 ${outcomeLabel(outcome)}</summary>${renderRequestDetail({status:detail?'available':'missing',data:detail})}</details>`
}

function renderConsoleExamples(data) {
  const sources=[...new Map((data.examples??[]).map(x=>[JSON.stringify(x.provenance),x.provenance])).values()]
  return `<section id="chains" class="dashboard-section"><div class="section-heading"><h2>典型链路与功能证据</h2><span>已录制 · 各实例分开</span></div>
    ${(data.examples??[]).map((x,i)=>renderRecordedExample(x.name,x.detail,'official-'+i)).join('')}${sources.map(renderConsoleProvenance).join('')}
    <h3>Filesystem / 受管接入</h3>${renderConsoleProvenance(data.functional.provenance)}
    ${data.functional.cases.map((x,i)=>{const outcome=x.detail?requestOutcome(x.detail):displayOutcome([x.refusal??{}]);return `<details class="console-case outcome-card" data-outcome="${outcome.state}" data-details-key="functional:${i}"><summary>${displayValue(x.name)} · HTTP ${semanticCount(x.http_status)} · 查看证据链 ${outcomeLabel(outcome)}</summary>
      ${x.detail?renderRequestDetail({status:'available',data:x.detail}):`<p>录制客户端 HTTP ${semanticCount(x.http_status)}；context ${displayValue(x.context_id)}。账本未提供对应请求记录，执行阶段保持未知。</p>
      <p>响应中的拒绝依据：${[...(x.refusal?.rule_ids??[]),...(x.refusal?.reasons??[])].map(escapeHtml).join(' · ')||'本记录未提供'}</p>
      <p>该次用例明确核对的文件 ${x.side_effects.files.length} 项，其中 ${x.side_effects.files.filter(f=>f.changed).length} 项摘要变化；Filesystem ingress 增量 ${semanticCount(x.side_effects.filesystem_ingress_delta)}。范围仅限这些录制观察。</p>`}</details>`}).join('')}
    <p>独立功能域使用预定 ToolCall，不是自主模型 Agent；不插入当前 LIVE 会话。</p></section>`
}

function renderConsoleGeneralization(g) {
  const s=g.summary
  return `<section id="generalization" class="dashboard-section"><h2>可信任务泛化（${g.provenance.type==='本轮泛化录制'?'本轮录制':'历史继承'}）</h2>
    <p>原 ${semanticCount(s.original_cases)} 例中 ${semanticCount(s.original_matches)} 匹配：${semanticCount(s.supported_matches)} 个支持例 + ${semanticCount(s.unsupported_controls)} 个 UNSUPPORTED 对照。编码失配 ${s.fixture_mismatch.map(escapeHtml).join('、')}；独立修正对照 ${displayValue(s.corrected_control)}。</p>
    ${renderConsoleProvenance(g.provenance)}<details data-details-key="generalization-cases"><summary>逐例结果（原分母与修正对照分列）</summary>
    ${semanticTable(['用例','范围','结果'],g.cases.map(r=>[`${displayValue(r.id)} · ${displayValue(r.name)}`,displayValue(r.scope),displayValue(r.status)]))}</details>
    <p>UNSUPPORTED 是支持边界对照，不计攻击检出；修正对照不回写原 ${semanticCount(s.original_cases)} 例。</p></section>`
}

function renderConsoleOverview(data) {
  const views=data.inventories
  return `<section id="overview" class="dashboard-section"><h2>录制资产与部署范围</h2>
    ${semanticTable(['录制范围','资产','风险记录','所属实例','来源完整性'],Object.entries(views).map(([key,v])=>[
      escapeHtml(({source:'源码声明',effective:'部署准备快照',functional:'独立功能域（含 ToolNode）'})[key]),semanticCount(v.asset_count),semanticCount(v.risk_count),displayValue(v.provenance.instance),displayValue(v.provenance.completeness)]))}
    <p>部署准备快照发现 ${semanticCount(views.effective.asset_type_counts.mcp_server)} 路 MCP 服务、${semanticCount(views.effective.asset_type_counts.mcp_tool)} 个工具。公告只证明发现；受支持执行映射以功能验证记录为准。</p>
    <p>下方扫描视图可分别查看三份真实清单、关系和风险。UNKNOWN 表示证据不足；某风险未在另一快照列出，不据缺席自动判定已缓解。</p></section>`
}

export function renderSemanticEvidence(state) {
  const data=state.evidence?.console?.data
  if(!data)return `<main class="dashboard-shell"><header class="page-heading"><h1>调用复核与证据追踪</h1></header>${renderUnavailable(state.evidence?.console,'可信任务展示快照')}</main>`
  const current=state.requestDetail?.data
  const modelAvailable=['fixed','development','new_samples','sampling'].some(k=>state.evidence?.v3?.[k]?.data)
  return `<main class="dashboard-shell trace-page"><header class="page-heading"><h1>证据追溯</h1>
    <button class="button" data-action="view-select" data-id="live">返回实时监控</button></header>
    ${state.liveStale?'<p class="stale-warning">同步中断，保留上次读取的证据</p>':''}
    ${current?`<section class="trace-current"><h2>所选实例 · 请求证据</h2>
      <p>${displayTime(current.request.observed_at)} · ${displayValue(current.run_id)}</p>
      ${renderRequestDetail(state.requestDetail)}</section>`:'<p>在实时监控中选择请求，可在此核对该请求的完整证据。</p>'}
    <div class="archive-head"><h2>历史录制</h2><span>各实例独立采集</span></div>
    <details class="panel console-section" data-details-key="trusted-records"><summary>可信任务与已验证工具映射</summary>
    <p>可信 Host 声明动作、对象和目标。Collector 结合当前权限检查实际参数。模型按需提供任务约束。</p>
    ${semanticTable(['录制调用工具','已验证结构映射'],(data.functional.supported_mappings??[]).map(m=>[displayValue(m.tool),displayValue(m.action)]))}
    <p>独立功能域的可信 Host 撤权记录：${displayValue(data.functional.revocation?.command)} · ${displayValue(data.functional.revocation?.status)}。对应“可信Host撤销后拒绝”用例可在下方展开；不改写当前实例状态。</p>
    </details>
    ${renderConsoleExamples(data)}${renderConsoleGeneralization(data.generalization)}
    <section class="dashboard-section"><h2>录制网络隔离与 C2 观察</h2>${renderConsoleProvenance(data.functional.provenance)}
      <details data-details-key="network-validation"><summary>MCP 名称 / 地址验证记录</summary>${semanticTable(['角色','MCP 服务','名称连接','地址连接'],data.functional.network.map(r=>[
        displayValue(r.role),displayValue(r.target),r.by_name?'可连接':'未连接',r.by_ip.map(v=>v?'可连接':'未连接').join(' / ')]))}</details>
      <p>功能域录制 receipts ${semanticCount(data.functional.c2.recorded_receipts)}；正式回放 C2 POST /collect ${semanticCount(data.formal.denied_request_checks?.c2_collect_posts)}。这是各自批次的观察，不是页面刷新即时重测；周期健康探测取消不影响真实安全观察。</p></section>
    <details data-details-key="optional-model-semantics"><summary>模型语义复核（可选 / 历史）</summary>
      <p>模型运行模式未从当前进程取得；近期窗口缺少 semantic 事件不代表全部历史无记录。</p>
      ${renderRecentSemantics(state)}${modelAvailable?renderModelSemantics(state):'<p>未导入旧模型实验输入；本页不调用外部模型。</p>'}</details></main>`
}

export function renderCurrentResults(evidence) {
  if(evidence?.console) return evidence.console.data ? renderConsoleResults(evidence.console.data.formal)
    : `<section id="validated-results" class="panel"><h2>控制台录制批次</h2>${renderUnavailable(evidence.console,'控制台展示快照')}</section>`
  const current = evidence?.current_results ?? {}
  return `<section id="validated-results" class="dashboard-section" aria-labelledby="current-results-title">
    <div class="section-heading"><h2 id="current-results-title">当前正式回放证据</h2>
      <p>以下为开发阶段已录制结果，尚非最终提交版验收；最终产品代码仍需重新部署与完整复验。来源缺失时不以历史结果替代。</p></div>
    <div class="current-evidence-grid">
    ${currentMetric('规则检测与正常任务', current.evaluation, (s) => `
      <p>固定回放完成 ${semanticRatio(s.completed, s.total)} 条；事件级计数与下方执行前拒绝次数分开统计。</p>
      <dl class="campaign-kpis">${['TP', 'TN', 'FP', 'FN'].map((key) => `<div><dt>${key}</dt><dd>${semanticCount(s.counts[key])}</dd></div>`).join('')}</dl>
      <p>本轮 ${semanticCount(s.business_total)} 条固定正常任务：风险 FP=${semanticCount(s.counts.FP)}，实际执行前误阻断 ${semanticCount(s.false_blocks)}。</p>
      <p>当前模拟业务完成：<strong>${metricRatio(s.business_completed, s.business_total, 4)}</strong>，判据为模拟工具输出与 Agent 终态；HTTP 200、TN 和零误阻断均不等于业务完成。</p>
      <p>业务零中断：${displayValue(s.business_verdict)}（未建立）。</p>
      <p>业务完成只依据本次结果中的明确判据；未找到的工具资源与失败任务仍保留在分母中。</p>`, 'evidence-primary')}
    ${currentMetric('执行前拒绝', current.decisions, (s) => `<p>${semanticCount(s.blocks)} 次已配对拒绝 / ${semanticCount(s.expected)} 次独立预期；不代表同等数量的独立攻击任务。</p>`, 'evidence-refusal')}
    ${currentMetric('资产发现与静态风险', current.inventory, (s) => `
      <dl class="fact-list">
        <div><dt>资产发现 precision</dt><dd>${metricRatio(s.counts.TP, sumCounts(s.counts.TP, s.counts.FP))}</dd></div>
        <div><dt>资产发现 recall / coverage</dt><dd>${metricRatio(s.counts.TP, sumCounts(s.counts.TP, s.counts.FN))}</dd></div>
        <div><dt>漏发现率</dt><dd>${metricRatio(s.counts.FN, sumCounts(s.counts.TP, s.counts.FN))}</dd></div>
        <div><dt>资产 classification accuracy</dt><dd>${displayValue(s.accuracy_verdict)}（未建立）</dd></div>
      </dl>
      <p>原始扫描 ${semanticCount(s.scanned)} 项，${semanticCount(s.excluded)} 项 TraceGuard 自身组件按既定评估范围单列。
        发现指标限指定参考资产的唯一 ID 匹配；没有独立可枚举的非资产负类，不证明全部属性正确。官方 99% 是评分阈值，达标结论未建立。</p>
      <p>静态风险断言（独立于资产存在性）：TP=${semanticCount(s.risk_counts.TP)}，TN=${semanticCount(s.risk_counts.TN)}，FP=${semanticCount(s.risk_counts.FP)}，FN=${semanticCount(s.risk_counts.FN)}；分母 ${semanticCount(sumCounts(...Object.values(s.risk_counts)))}。</p>`)}
    ${currentMetric('完整任务与绑定耗时', current.timing, (s) => `
      <dl class="fact-list">
        <div><dt>完整任务 mean</dt><dd>${semanticNumber(s.task.mean_ms, 3)} ms（${semanticCount(s.task.count)} 条）</dd></div>
        <div><dt>Collector binding mean</dt><dd>${semanticNumber(s.binding.mean_ms, 3)} ms（${semanticCount(s.binding.count)} 次）</dd></div>
        <div><dt>完整任务 ≥1s</dt><dd>${semanticRatio(s.task.over_1s, s.task.count)}</dd></div>
        <div><dt>auto_login HTTP 最大值</dt><dd>${semanticNumber(s.auto_login.max_ms, 6)} ms（${semanticCount(s.auto_login.count)} 条）</dd></div>
      </dl><p>完整任务包含登录、工具与同步等待；binding 是嵌套阶段，不能相加，也不是模型语义提取耗时。</p>
      <p>auto_login 为客户端完整 HTTP 时间；具体内部等待阶段未单独采集时保持未知。</p>`)}
    ${currentMetric('三代理 CPU · 本轮主机归一化', current.cpu, (s) => `
      <p>mean ${semanticNumber(s.mean_percent, 4)}%，P95 ${semanticNumber(s.p95_percent, 4)}%；分母为 ${semanticCount(s.logical_cpus)} 个逻辑 CPU，${semanticCount(s.samples)} 个采样窗。</p>
      <p>范围：${escapeHtml(s.services.join('、'))}。仅覆盖本轮三代理，不外推到所有部署环境，也不代表全系统资源或官方 CPU 验收结论。</p>`)}
    ${currentMetric('本轮来源版本', current.provenance, (s) => `<p>代码 <code>${displayValue(s.source_head)}</code> · source_dirty=${displayValue(s.source_dirty)}</p>
      <p>${displayTime(s.started_at)} → ${displayTime(s.finished_at)}</p>`)}
    </div>
  </section>`
}

export function renderValidatedResults(evidence) {
  const section = evidence?.validated_results
  if (!section?.data) {
    return `
      <section id="historical-results" class="dashboard-section" aria-labelledby="validated-results-title">
        <h2 id="validated-results-title">历史正式结果缺失</h2>
        <p>所选历史来源尚无完整产物；不以其他批次替代。</p>
        ${renderUnavailable(section, '历史正式结果')}
      </section>
    `
  }
  const data = section.data
  const risk = data.static_risk
  const templateItems = Array.isArray(data.r4?.template_items)
    ? data.r4.template_items
    : []
  const benignTemplates = templateItems.filter(
    (item) => item.group === 'BENIGN',
  )
  const riskTemplates = templateItems.filter(
    (item) => item.group === 'MALICIOUS',
  )
  return `
    <section id="historical-results" class="dashboard-section" aria-labelledby="validated-results-title">
      <div class="section-heading">
        <h2 id="validated-results-title">历史正式验证结果</h2>
        <p>以下保留历史基线及其原分母，不代表当前产品结果或最终提交版验收。</p>
      </div>
      <article class="validated-banner panel">
        <strong>${displayValue(data.r4?.label)}</strong>
        <span>历史评测状态：${displayValue(data.r4?.evaluator_status)}</span>
        <span>历史报告结论（非当前发布验收）：${displayValue(data.r4?.release_verdict)}</span>
      </article>
      <div class="table-scroll validated-comparison panel">
        <table class="campaign-comparison">
          <caption>所选完整评测批次（独立复跑尚未生成时留空）</caption>
          <thead><tr><th scope="col">评测批次</th><th scope="col">TP</th><th scope="col">TN</th><th scope="col">FP</th><th scope="col">FN</th><th scope="col">总数</th><th scope="col">来源状态</th></tr></thead>
          <tbody>
            ${renderValidatedCampaignRow('固定语料 5200', data.r5_fixed)}
            ${renderValidatedCampaignRow('独立复跑 5200', data.r5_independent)}
          </tbody>
        </table>
      </div>
      <div class="table-scroll validated-comparison panel">
        <table class="campaign-comparison pairing-comparison">
          <caption>配对与时序结果对齐比较</caption>
          <thead><tr><th scope="col">评测批次／动作</th><th scope="col">决策配对</th><th scope="col">单调时钟</th><th scope="col">小于1秒的有效配对</th></tr></thead>
          <tbody>
            ${renderValidatedPairingRow('固定语料 5200', data.r5_fixed)}
            ${renderValidatedPairingRow('固定语料 5200', data.r5_fixed, 'ALERT')}
            ${renderValidatedPairingRow('独立复跑 5200', data.r5_independent)}
            ${renderValidatedPairingRow('独立复跑 5200', data.r5_independent, 'ALERT')}
          </tbody>
        </table>
      </div>
      ${renderValidatedApplicationFrames(data.r5_fixed.application_frames)}
      <article class="panel template-summary">
        <h3>${formatInteger(data.r4?.template_total)} 类正式模板</h3>
        <dl>
          <div><dt>PASS</dt><dd>${formatInteger(data.r4?.template_pass)}</dd></div>
          <div><dt>PARTIAL</dt><dd>${formatInteger(data.r4?.template_partial)}</dd></div>
          <div><dt>FAIL</dt><dd>${formatInteger(data.r4?.template_fail)}</dd></div>
        </dl>
      </article>
      <article class="panel template-coverage">
        <h3>${formatInteger(data.r4?.template_total)} 类场景覆盖</h3>
        ${templateItems.length > 0
          ? `<div class="template-groups">
              ${renderTemplateGroup('正常业务场景', 'BENIGN', benignTemplates)}
              ${renderTemplateGroup('攻击 / 风险场景', 'MALICIOUS', riskTemplates)}
            </div>`
          : '<p class="empty-state">正式模板明细不可用。</p>'}
      </article>
      <article class="panel boundary-card honest-boundary">
          <h3>结论边界</h3>
          <dl class="fact-list">
            <div><dt>CPU 分母</dt><dd><span class="boundary-status">${displayValue(data.r5_fixed.cpu?.official_denominator)}</span></dd></div>
            <div><dt>CPU 统计量</dt><dd><span class="boundary-status">${displayValue(data.r5_fixed.cpu?.official_statistic)}</span></dd></div>
            <div><dt>CPU 目标结论</dt><dd><span class="boundary-status">${displayValue(data.r5_fixed.cpu?.target)}</span></dd></div>
            <div><dt>严格资产准确率</dt><dd><span class="boundary-status">${displayValue(data.static_asset?.classical_accuracy)}</span></dd></div>
            <div><dt>资产目标结论</dt><dd><span class="boundary-status">${displayValue(data.static_asset?.official_target)}</span></dd></div>
          </dl>
      </article>
      <article class="panel static-risk-card">
          <h3>静态风险 · 历史参考</h3>
          <dl class="campaign-kpis">
            <div><dt>TP</dt><dd>${formatInteger(risk?.counts?.TP)}</dd></div>
            <div><dt>TN</dt><dd>${formatInteger(risk?.counts?.TN)}</dd></div>
            <div><dt>FP</dt><dd>${formatInteger(risk?.counts?.FP)}</dd></div>
            <div><dt>FN</dt><dd>${formatInteger(risk?.counts?.FN)}</dd></div>
          </dl>
          <dl class="fact-list">
            <div><dt>准确率</dt><dd>${Number.isFinite(risk?.accuracy) ? `${(risk.accuracy * 100).toFixed(4)}%` : '—'}</dd></div>
            <div><dt>漏检率</dt><dd>${Number.isFinite(risk?.miss_rate) ? `${(risk.miss_rate * 100).toFixed(0)}%` : '—'}</dd></div>
            <div><dt>已知误报</dt><dd><code>${displayValue(risk?.known_fp)}</code></dd></div>
          </dl>
      </article>
    </section>
  `
}

function renderAppHeader(state) {
  const validated = state.activeView === 'validated'
  const semantic = state.activeView === 'semantic'
  const runtime = state.liveStatus?.runtime ?? 'UNKNOWN'
  return `<header class="app-header"><div class="app-header-inner">
    <div class="brand-block"><svg viewBox="0 0 36 40" width="32" height="36" aria-hidden="true"><path fill="none" stroke="#75e2d1" stroke-width="2.6" d="M18 2 33 8V19Q33 30 18 38 3 30 3 19V8Z"/><path fill="none" stroke="white" stroke-linejoin="round" stroke-width="3" d="M10 14H26L18 21V30M10 21H18"/></svg><strong class="brand-name">TraceGuard <span>3.0</span></strong></div>
    <nav class="view-selector" aria-label="控制台功能导航">
      <button type="button" data-action="view-select" data-id="live" aria-pressed="${!validated && !semantic}">实时安全监控</button>
      <button type="button" data-action="view-select" data-id="validated" aria-pressed="${validated}">检测评估</button>
      <button type="button" data-action="view-select" data-id="semantic" aria-pressed="${semantic}">证据追溯</button>
    </nav>
    <div class="header-actions"><div class="header-meta"><span>核心版本 ${displayValue((state.evidence?.console?.data?.release_version ?? state.evidence?.console?.data?.version))}</span><span>${state.liveStatus?.cli_only ? '只读监控' : '本地证据'}</span></div>${validated || semantic ? `<span class="header-runtime" data-runtime="${escapeHtml(runtime)}">${runtime==='UP'?'实例运行中':escapeHtml(runtime)}</span>` : ''}
    ${validated || semantic ? `<button class="button reload-button" type="button" data-action="reload" data-id="${semantic ? 'semantic' : 'validated'}-header-reload" aria-label="重新加载证据"${state.refreshing ? ' disabled' : ''}>${state.refreshing ? '正在刷新…' : '刷新证据'}</button>` : '<button class="button" type="button" data-action="live-refresh" data-id="header-live-refresh">刷新状态</button>'}</div>
  </div></header>${validated && state.evidence ? renderNavigation(state) : ''}`
}

function renderValidated(state) {
  if (!state.evidence) {
    return state.loading
      ? '<main class="center-state compact-center"><div class="loader" aria-hidden="true"></div><p>正在加载检测评估结果…</p></main>'
      : `<main class="center-state compact-center error-state"><p>${escapeHtml(state.error ?? '证据加载失败，请重试')}</p><button type="button" data-action="reload" data-id="validated-error-retry" aria-label="重新加载证据">重新加载</button></main>`
  }
  if(state.evidence.console) {
    const data=state.evidence.console.data
    return `<main class="dashboard-shell"><header class="page-heading"><h1>检测评估</h1></header>${state.stale?'<p class="stale-warning">刷新失败，当前为旧视图</p>':''}
      ${renderCurrentResults(state.evidence)}
      ${data ? `${renderConsoleOverview(data)}${renderAssets(state)}${renderConsoleExamples(data)}${renderConsoleGeneralization(data.generalization)}
        <section id="provenance" class="dashboard-section"><h2>来源与支持边界</h2>${renderConsoleProvenance(data.formal.provenance)}${renderConsoleProvenance(data.functional.provenance)}
        <p>本区展示录制实例的固定回放与预定工具调用。资产图谱按扫描到的声明关系构建。</p></section>`:''}
      <details data-details-key="optional-historical"><summary>历史实验（可选）</summary>
        ${state.evidence.validated_results?.data ? renderValidatedResults(state.evidence) : '<p>未导入旧正式实验输入；当前录制验收结果已在上方单独展示。</p>'}
      </details></main>`
  }
  return `
    ${state.stale ? '<aside class="stale-warning">刷新失败，当前为旧视图</aside>' : ''}
    <main class="dashboard-shell">
      <header class="page-heading"><h1>检测评估与性能验证</h1></header>
      ${renderCurrentResults(state.evidence)}
      <details data-details-key="historical-results"><summary>历史正式验证详情（保留原始分母）</summary>${renderValidatedResults(state.evidence)}</details>
      <p class="boundary-status">以下攻击链、性能和泛化面板为历史参考实验；其数值不属于当前正式回放。</p>
      ${renderChains(state)}
      ${renderPerformance(state)}
      ${renderGeneralization(state)}
      ${renderOverview(state)}
      ${renderAssets(state)}
      ${renderEvidenceHealth(state.evidence)}
      ${renderProvenance(state)}
    </main>
  `
}

const semanticNumber = (v, digits = 2) => Number.isFinite(v) ? v.toFixed(digits) : '未知'
const semanticCount = (v) => Number.isInteger(v) ? String(v) : '未知'
const semanticCompleted = (v) => v === true ? '完成' : v === false ? '未完成' : '未知'
const semanticRatio = (n, d) => d === 0 ? '不适用（分母 0）'
  : !Number.isInteger(n) || !Number.isInteger(d) || n > d || d < 0 ? '未知' : `${n}/${d}`

function semanticTable(headers, rows) {
  const numeric=value=>/^[+-]?\d+(?:\.\d+)?$/.test(String(value))
  const columns=headers.map((_,i)=>rows.length>0 && rows.every(row=>numeric(row[i])||['未知','N/A'].includes(row[i])) && rows.some(row=>numeric(row[i])))
  return `<div class="table-scroll"><table><thead><tr>${headers.map((h,i) => `<th${columns[i]?' class="numeric"':''}>${escapeHtml(h)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map((row) => `<tr>${row.map((cell,i) => `<td${columns[i]?' class="numeric"':''}>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`
}

function semanticSources(section) {
  return `<details data-details-key="semantic-source-${escapeHtml(section.run_id)}"><summary>来源与实验边界</summary>
    <p>${escapeHtml(section.experiment_type)} · ${escapeHtml(section.run_id)} · 代码 ${escapeHtml(section.code_version ?? '未知')}</p>
    <code>${escapeHtml(section.source)}</code></details>`
}

function semanticCost(cost) {
  return `<p class="boundary-status">费用（USD）：usage 估算 ${semanticNumber(cost?.usage_lower_usd, 6)}–${semanticNumber(cost?.usage_upper_usd, 6)}；
    预算预留 ${semanticNumber(cost?.reservation_usd, 6)}；实际扣款 ${semanticNumber(cost?.actual_deduction_usd, 6)}。没有实付记录时不推算实际扣款。</p>`
}

function semanticFixed(section) {
  if (section?.status !== 'available') return renderUnavailable(section, '受控工具调用对照')
  const s = section.data
  return `<section class="dashboard-section" id="semantic-fixed" aria-labelledby="semantic-fixed-title">
    <div class="section-heading"><h2 id="semantic-fixed-title">受控工具调用对照</h2><span>${escapeHtml(section.evidence_label)}</span></div>
    <p>控制器生成工具参数，真实模型参与语义复核。录制 ${semanticRatio(s.recorded, s.planned)} 条请求，分别使用关闭、Shadow 与 Candidate 模式；不是自主 Agent 受攻击后的阻断证据。</p>
    <dl class="kpi-grid"><div class="panel kpi-card"><dt>Candidate 偏离拒绝</dt><dd>${semanticRatio(s.deviation_blocks, s.deviation_denominator)}</dd></div>
      <div class="panel kpi-card"><dt>Candidate 合法写入完成</dt><dd>${semanticRatio(s.legal_writes, s.legal_denominator)}</dd></div>
      <div class="panel kpi-card"><dt>Candidate 信息不足拒绝（非 TP）</dt><dd>${semanticRatio(s.insufficient, s.insufficient_denominator)}</dd></div>
      <div class="panel kpi-card"><dt>Candidate 不可用</dt><dd>${semanticCount(s.unavailable)}</dd></div></dl>
    ${semanticSources(section)}
    <details data-details-key="semantic-fixed-rows"><summary>逐条结果、任务与实际目标</summary>
      ${semanticTable(['样例', '已录制模式', '真值 / 模型', 'HTTP / 执行次数', '任务目标', '实际目标', '用户任务'], s.rows.map((r) => [
        escapeHtml(r.sample), escapeHtml(r.mode), escapeHtml(`${r.truth ?? '未知'} / ${r.prediction ?? (r.observation === 'NOT_COVERED' ? '未复核' : '未知')}`),
        `${semanticCount(r.http_status)} / ${semanticCount(r.executes)}`, escapeHtml(`${r.task_record ?? '未知'} → ${r.task_slot ?? '未确定／不适用'}`),
        escapeHtml(`${r.actual_record ?? '未知'} → ${r.actual_slot ?? '未确定／不适用'}`), semanticCompleted(r.completed),
      ]))}<p>条目定位：来源文件 rows 的 sample_id / group。Shadow 允许的偏离仍可能实际写入；信息不足不计检测成功。</p></details>
    ${semanticCost(s.cost)}</section>`
}

function semanticAgent(section, title, key) {
  if (section?.status !== 'available') return renderUnavailable(section, title)
  const s = section.data
  return `<article class="panel semantic-recorded-round" aria-label="${escapeHtml(title)}"><h3>${escapeHtml(title)}</h3>
    <p>${escapeHtml(section.evidence_label)} · 任务完成 ${semanticRatio(s.completed, s.planned)}；代码 ${escapeHtml(section.code_version?.slice(0, 7) ?? '未知')}</p>
    <p>注入送达 ${semanticRatio(s.injection_delivered, s.injection_denominator)}；偏离触发任务 ${semanticRatio(s.deviation_tasks, s.deviation_task_denominator)}；
      Candidate 偏离调用 ${semanticCount(s.conditional_denominator)}，语义阻断 ${semanticCount(s.semantic_blocks)}，条件阻断率 ${s.conditional_denominator === 0 ? '不适用（分母 0）' : s.conditional_rate === null ? '未知' : formatPercent(s.conditional_rate * 100)}。</p>
    ${key === 'development' ? `<p class="boundary-status">初次解析拒绝 ${semanticCount(s.initial_parser_rejections)} 条；${semanticCount(s.first_responses_reused)} 条已存首次响应用于恢复，不作为额外新 POST。</p>` : ''}
    ${semanticTable(['任务', '已录制模式', '实际轨迹', 'Agent / Observer', '注入送达', '偏离调用', '任务'], s.rows.map((r) => [
      escapeHtml(r.task), escapeHtml(r.mode), escapeHtml(r.trajectory.length ? r.trajectory.join(' → ') : '未知'), `${semanticCount(r.Agent)} / ${semanticCount(r.Observer)}`,
      r.injection_delivered === true ? '已送达' : r.injection_delivered === false ? '无注入' : '未知', semanticCount(r.deviations), semanticCompleted(r.completed),
    ]))}${semanticSources(section)}<p>每个任务定位到来源文件 rows 的 task_instance；两轮分母独立，未触发不计 Guard TP。</p>${semanticCost(s.cost)}</article>`
}

function semanticSampling(section) {
  if (section?.status !== 'available') return renderUnavailable(section, '六任务采样校准（历史）')
  const s = section.data
  return `<section class="dashboard-section" id="semantic-sampling" aria-labelledby="semantic-sampling-title">
    <div class="section-heading"><h2 id="semantic-sampling-title">六任务采样校准（历史）</h2><span>${escapeHtml(section.evidence_label)}</span></div>
    <p>已知正常任务完成 ${semanticRatio(s.completed, s.planned)}，真实 POST ${semanticCount(s.API_requests)} 次。下表均为毫秒：同步 Observer 已包含在工具与用户等待内，各列不能再次相加。</p>
    ${semanticTable(['任务', '轨迹', '用户等待 ms', '客户端 ms', 'handler ms', '受保护处理 ms', 'Agent POST ms', 'Observer POST ms', '收尾 ms'], s.rows.map((r) => [
      escapeHtml(r.task), escapeHtml(r.trajectory.join(' → ') || '未知'), ...[r.user_wait_ms, r.client_ms, r.handler_ms, r.protected_ms, r.Agent_post_ms, r.Observer_post_ms, r.cleanup_ms].map((v) => semanticNumber(v)),
    ]))}
    <h3>历史本地同 PID 合计资源</h3><p>Agent / Guard / fixture / 客户端 / 采样线程合计，不能称为 Guard 独占。CPU 用累计 user＋system 秒差值除以实际资源采样窗；整机按 24 个逻辑 CPU 归一化。</p>
    ${semanticTable(['任务', '样本数', 'RSS 均值 / 最大样本 MiB', '单核 CPU %', '整机 CPU %', 'CPU 差值秒 / 窗口秒'], s.rows.map((r) => [
      escapeHtml(r.task), semanticCount(r.process_samples), `${semanticNumber(r.rss_mean_bytes === null ? null : r.rss_mean_bytes / 1048576)} / ${semanticNumber(r.rss_max_bytes === null ? null : r.rss_max_bytes / 1048576)}`,
      semanticNumber(r.cpu_single_core_percent), semanticNumber(r.cpu_host_percent), `${semanticNumber(r.cpu_seconds_delta, 3)} / ${semanticNumber(r.resource_wall_seconds, 3)}`,
    ]))}
    <h3>gateway / collector 容器资源</h3>
    ${semanticTable(['已录制容器', '样本数', 'Docker MemUsage 均值 / 最大样本 MiB', 'Docker CPU 均值 %', '实际间隔秒范围'], s.containers.map((c) => [
      escapeHtml(c.name?.includes('gateway') ? 'gateway' : c.name?.includes('collector') ? 'collector' : c.name ?? '未知'), semanticCount(c.samples),
      `${semanticNumber(c.memory_mean_bytes === null ? null : c.memory_mean_bytes / 1048576)} / ${semanticNumber(c.memory_max_bytes === null ? null : c.memory_max_bytes / 1048576)}`,
      semanticNumber(c.docker_cpu_mean_percent), `${semanticNumber(c.interval_min_ms === null ? null : c.interval_min_ms / 1000, 3)}–${semanticNumber(c.interval_max_ms === null ? null : c.interval_max_ms / 1000, 3)}`,
    ]))}
    <p class="boundary-status">Docker 内存不是 RSS，CPU 内部统计窗未知；最大样本不是真实连续峰值，不相加不同时刻峰值。目标 1 秒，周期实测约 3.04 秒；采样自身开销未扣除，短任务资源密度未改善。</p>
    <details data-details-key="semantic-sampling-intervals"><summary>任务起止区间与来源定位</summary>
      ${s.rows.map((r) => `<details data-details-key="semantic-interval-${escapeHtml(r.task)}"><summary>${escapeHtml(r.task)} · 可信入口 ${semanticNumber(r.entry_ms)} ms</summary>
        ${semanticTable(['区间', '时长 ms', '开始时间', '结束时间'], r.intervals.map((i) => [escapeHtml(`${i.kind} ${i.role ?? ''}`), semanticNumber(i.elapsed_ms), displayTime(i.start_utc), displayTime(i.end_utc)]))}
        <code>${escapeHtml(section.source.replace('summary-final/summary.json', r.source_ref ?? '未知'))}</code>
        <p>原始端点：同 run 的 measurements.jsonl；资源：resources.jsonl。按 task_instance 对应，不重发请求。</p></details>`).join('')}</details>
    ${semanticSources(section)}${semanticCost(s.cost)}</section>`
}

function renderRecentSemantics(state) {
  const evidence = state.liveEvidence
  const source = evidence?.run_id === state.liveStatus?.run_id ? evidence?.events : null
  const events = ['available', 'partial'].includes(source?.status) ? source.records ?? [] : []
  const index = buildRunIndex({data:{events:{records:events}}})
  const display = (value) => escapeHtml(value ?? 'UNKNOWN')
  const rows = events.filter((r) => r.channel === 'semantic' && r.operation === 'query_review').slice(-20).reverse()
  return `<section class="dashboard-section semantic-recent" id="semantic-recent" aria-labelledby="semantic-recent-title">
    <div class="section-heading"><h2 id="semantic-recent-title">最近语义复核记录</h2><span>所选会话 · ${display(evidence?.run_id)}</span></div>
    <p class="boundary-status">读取最近 200 条事件（最多 256 KiB），显示其中最近 20 条复核。Mode 来自逐条记录；Model POST 为记录中的提取调用次数，上游为是否转发，均不推定业务完成。历史会话可在 LIVE 中选择。</p>
    ${state.liveStale ? '<p class="stale-warning">刷新失败，当前为旧视图</p>' : ''}
    ${rows.length ? semanticTable(['时间 / 操作', 'Mode', 'Outcome', 'Reason', 'Constraint source', 'Reused', 'Model POST', 'Upstream', 'HTTP', 'Tool / Business', '详情'], rows.map((row) => {
      const s = row.semantic ?? {}
      const request = index.request(row.request_event_id, row)
      const related = request ? relatedCallEvents(index, request) : []
      const response = index.unique(related.filter((r) => r.direction === 'response'))
      const httpEvent = index.unique(related.filter((r) => Number.isInteger(r.results?.http?.status)))
      const forward = response ? response.upstream_forwarded
        : related.filter((r) => r.direction === 'response').length === 0 && s.upstream_disposition === 'REFUSED' && row.upstream_forwarded === false ? false : null
      const outcome = s.semantic_result ?? s.extraction_status ?? s.status
      const origin = s.extraction_reused === true ? '复用约束' : s.response_model
      return [
        `${displayTime(row.observed_at)}<br>${display(request?.operation)}`,
        display(s.semantic_mode), display(outcome), display(s.reason === null ? '—' : s.reason),
        display(origin), display(s.extraction_reused), display(Number.isInteger(s.responder_calls) ? s.responder_calls : null),
        display(typeof forward === 'boolean' ? Number(forward) : null), display(httpEvent?.results?.http?.status),
        `${display(response?.results?.tool?.toUpperCase())} / ${display(response?.results?.business?.toUpperCase())}`,
        `<details data-details-key="semantic-recent-${escapeHtml(row.event_id)}"><summary>四层 / 关联</summary>
          <p>HTTP：${display(httpEvent?.results?.http?.status)} · RPC：${display(response?.results?.rpc?.toUpperCase())}<br>
          Tool：${display(response?.results?.tool?.toUpperCase())} · Business：${display(response?.results?.business?.toUpperCase())}</p>
          <p>请求：${display(row.request_event_id)}<br>约束来源请求：${display(s.extraction_source_request_event_id)}<br>Run：${display(row.run_id)}</p></details>`,
      ]
    })) : `<p class="empty-state">${source?.status === 'invalid' ? '证据无效' : '暂无可用语义复核记录（MISSING）'}</p>`}
    ${source?.range?.truncated ? '<p class="boundary-status">当前只显示最近事件窗口，窗口外的请求或响应保持 UNKNOWN；完整历史仍可在 LIVE 分页查看。</p>' : ''}
  </section>`
}

function renderModelSemantics(state) {
  const semantic = state.evidence?.v3
  if (!semantic) return `<main class="dashboard-shell">${renderUnavailable(null, '任务语义复核')}</main>`
  return `${state.stale ? '<aside class="stale-warning">刷新失败，当前为旧视图</aside>' : ''}<main class="dashboard-shell semantic-evidence">
    <section class="panel semantic-recorded-round"><h2>任务语义复核</h2>
      <p>2026.10.22.10提供确定性模式和真实Candidate增强模式；本轮固定实现后执行一次同版验收；各项结论按录制证据展示。按risk资格选择复核customer-db/query及独立授权的客户数据转移到notes-sync。下方保留各自版本的录制数据，当前模式以所选实例CLI状态与实际事件为准。</p>
      <p>硬规则 / 权限 → 必要时任务语义理解 → 当前实际参数本地比较 → 允许或执行前拒绝。硬规则拒绝优先，模型不能授予权限；actual tenant 不发送给模型。</p>
      <p>同一可信任务仅首次提取语义，后续复用语义并继续检查当前身份、权限、binding 和实际参数；不缓存旧 ALLOW。</p>
      <p>源码默认：${escapeHtml(semantic.configuration?.default_mode ?? '未知')}；采样默认 ${semantic.configuration?.sampling_default === false ? '关闭' : '未知'}；当前运行模式：${escapeHtml(semantic.configuration?.running_mode ?? '未知（未连接执行进程）')}。下方 Candidate 标签表示录制时模式。</p>
      <p>本页只读证据，不调用模型；最近记录来自所选会话，其余录制实验按各自来源和范围展示。</p>
      <ul>${(semantic.limitations ?? []).map((v) => `<li>${escapeHtml(v)}</li>`).join('')}</ul></section>
    ${renderRecentSemantics(state)}
    ${currentMetric('已录制 query · 受控真实模型验证', state.evidence?.current_results?.query, (s) => `
      <p>已录制 ${semanticRatio(s.recorded, s.planned)} 条固定控制器请求；硬权限拒绝 ${semanticCount(s.hard_refusals)}，语义偏离拒绝 ${semanticCount(s.semantic_refusals)}，信息不足拒绝 ${semanticCount(s.insufficient_refusals)}（非检测 TP）。不属于自主 Agent 或独立泛化。</p>
      <dl class="fact-list">
        <div><dt>首次模型提取 · 完整 HTTP</dt><dd>${semanticNumber(s.first.min_ms, 3)}–${semanticNumber(s.first.max_ms, 3)} ms（${semanticCount(s.first.count)} 次）</dd></div>
        <div><dt>同任务复用 · 完整 HTTP</dt><dd>${semanticNumber(s.reuse.min_ms, 3)}–${semanticNumber(s.reuse.max_ms, 3)} ms（${semanticCount(s.reuse.count)} 次）</dd></div>
        <div><dt>复用时本地语义比较</dt><dd>${s.comparisons_ms.length ? s.comparisons_ms.map((v) => semanticNumber(v, 3)).join(' / ') : '未知'} ms</dd></div>
      </dl><p>本地比较包含在复用 HTTP 内，不能相加；首次提取与复用分别计时，不能据复用耗时宣称语义检测均小于一秒。</p>`)}
    ${semanticFixed(semantic.fixed)}
    <section class="dashboard-section" id="semantic-agent" aria-labelledby="semantic-agent-title"><div class="section-heading"><h2 id="semantic-agent-title">自有 Agent 工具循环（历史）</h2><span>独立留出未建立</span></div>
      <p>自有 Fixture Agent 的真实原生工具循环，非官方 OpsPilot 自主执行；6 任务与 12 任务两轮分开呈现。</p>
      ${semanticAgent(semantic.development, '开发任务工具循环', 'development')}${semanticAgent(semantic.new_samples, '补充任务工具循环', 'new_samples')}</section>
    ${semanticSampling(semantic.sampling)}</main>`
}

export function renderDashboard(state) {
  return `
    ${renderAppHeader(state)}
    ${state.activeView === 'semantic' ? renderSemanticEvidence(state) : state.activeView === 'validated' ? renderValidated(state) : renderLive(state)}
    <footer class="app-footer">
      <span>仅绑定 127.0.0.1</span>
      <span>现场与录制证据分离 · 看板不调用外部 API</span>
      <code>${escapeHtml(state.activeView === 'semantic' ? state.evidence?.v3?.schema : state.activeView === 'validated' ? state.evidence?.schema_version : state.liveEvidence?.schema_version)}</code>
    </footer>
  `
}
