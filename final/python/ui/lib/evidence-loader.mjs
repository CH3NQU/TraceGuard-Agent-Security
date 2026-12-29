import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { loadSemanticEvidence } from './semantic-evidence.mjs'
import { loadCurrentEvidence, loadConsoleEvidence } from './current-evidence.mjs'

import {
  ARTIFACT_PATHS,
  DASHBOARD_SCHEMA_VERSION,
  LIVE_ARTIFACT_PATHS,
  LIVE_EVIDENCE_SCHEMA_VERSION,
  PUBLIC_REASONS,
  VALIDATED_ARTIFACT_PATHS,
} from '../shared/dashboard-contract.mjs'

const ASSET_ATTRIBUTE_KEYS = Object.freeze([
  'networks',
  'environment_keys',
  'description',
  'allowed_tools',
])

const RISK_EVIDENCE_KEYS = Object.freeze([
  'environment_keys',
  'networks',
  'undeclared_egress_tools',
  'sensitive_references',
])

const PUBLIC_MESSAGES = Object.freeze({
  [PUBLIC_REASONS.MISSING_SOURCE]: '证据来源不可用。',
  [PUBLIC_REASONS.INVALID_JSON]: '证据来源不是有效的 JSONL。',
  [PUBLIC_REASONS.UNSUPPORTED_SCHEMA]:
    '证据来源的数据结构不受支持。',
  [PUBLIC_REASONS.INVALID_RELATIONSHIP]:
    '证据记录之间存在无效关联。',
  [PUBLIC_REASONS.INTERNAL_ERROR]: '无法加载证据来源。',
})

class EvidenceValidationError extends Error {
  constructor(reason) {
    super(reason)
    this.reason = reason
  }
}

function sourceError(reason) {
  return {
    reason,
    message: PUBLIC_MESSAGES[reason],
  }
}

function missingSection(sources) {
  return {
    status: 'missing',
    sources: [...sources],
    error: sourceError(PUBLIC_REASONS.MISSING_SOURCE),
  }
}

function invalidSection(sources, reason) {
  return {
    status: 'invalid',
    sources: [...sources],
    error: sourceError(reason),
  }
}

function partialSection(sources, data) {
  return {
    status: 'partial',
    sources: [...sources],
    data,
    error: sourceError(PUBLIC_REASONS.MISSING_SOURCE),
  }
}

function availableSection(sources, data) {
  return {
    status: 'available',
    sources: [...sources],
    data,
  }
}

function isRecord(value) {
  return (
    value !== null
    && typeof value === 'object'
    && !Array.isArray(value)
  )
}

function requiredString(record, key) {
  const value = record[key]
  if (typeof value !== 'string' || value.length === 0) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return value
}

function copyOptionalStringArray(source, target, key) {
  if (!(key in source)) {
    return
  }

  const value = source[key]
  if (
    !Array.isArray(value)
    || value.some((item) => typeof item !== 'string')
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  target[key] = [...value]
}

function copyOptionalString(source, target, key) {
  if (!(key in source)) {
    return
  }

  const value = source[key]
  if (typeof value !== 'string') {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  target[key] = value
}

function normalizeAssetSource(row, repoRoot) {
  const source = requiredString(row, 'source')
  if (!path.isAbsolute(source)) {
    return source
  }

  const root = path.resolve(repoRoot)
  const relative = path.relative(root, source)
  if (
    relative === ''
    || relative.startsWith('..' + path.sep)
    || path.isAbsolute(relative)
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return relative.split(path.sep).join('/')
}

function normalizeAsset(row, repoRoot) {
  if (!isRecord(row) || !isRecord(row.attributes)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const attributes = {}
  for (const key of ASSET_ATTRIBUTE_KEYS) {
    if (key === 'description') {
      copyOptionalString(row.attributes, attributes, key)
    } else {
      copyOptionalStringArray(row.attributes, attributes, key)
    }
  }

  return {
    id: requiredString(row, 'asset_id'),
    type: requiredString(row, 'asset_type'),
    name: requiredString(row, 'name'),
    source: normalizeAssetSource(row, repoRoot),
    attributes,
  }
}

function normalizeRisk(row) {
  if (!isRecord(row) || !isRecord(row.evidence)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const evidence = {}
  for (const key of RISK_EVIDENCE_KEYS) {
    copyOptionalStringArray(row.evidence, evidence, key)
  }

  return {
    id: requiredString(row, 'risk_id'),
    rule_id: requiredString(row, 'rule_id'),
    severity: requiredString(row, 'severity'),
    asset_id: requiredString(row, 'asset_id'),
    reason: requiredString(row, 'reason'),
    evidence,
  }
}

function countBy(items, selector) {
  const counts = new Map()
  for (const item of items) {
    const key = selector(item)
    counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return Object.fromEntries(
    [...counts.entries()].sort(([left], [right]) =>
      left.localeCompare(right)),
  )
}

function ensureUnique(items, selector) {
  const identifiers = new Set()
  for (const item of items) {
    const identifier = selector(item)
    if (identifiers.has(identifier)) {
      throw new EvidenceValidationError(
        PUBLIC_REASONS.INVALID_RELATIONSHIP,
      )
    }
    identifiers.add(identifier)
  }
}

function normalizeAssets(rows, repoRoot) {
  const assets = rows.map((row) => normalizeAsset(row, repoRoot))
  ensureUnique(assets, (asset) => asset.id)
  return assets
}

function normalizeRisks(rows, assets) {
  const risks = rows.map(normalizeRisk)
  ensureUnique(risks, (risk) => risk.id)

  const assetsById = new Map(assets.map((asset) => [asset.id, asset]))
  return risks.map((risk) => {
    const asset = assetsById.get(risk.asset_id)
    if (!asset) {
      throw new EvidenceValidationError(
        PUBLIC_REASONS.INVALID_RELATIONSHIP,
      )
    }

    return {
      ...risk,
      asset: {
        id: asset.id,
        type: asset.type,
        name: asset.name,
      },
    }
  })
}

function assetData(assets, risks, riskCount) {
  return {
    asset_count: assets.length,
    risk_count: riskCount,
    asset_type_counts: countBy(assets, (asset) => asset.type),
    severity_counts: countBy(risks, (risk) => risk.severity),
    assets,
    risks,
  }
}

function resolveAllowlistedPath(repoRoot, relativePath) {
  const root = path.resolve(repoRoot)
  const target = path.resolve(root, relativePath)
  const relative = path.relative(root, target)

  if (
    relative === ''
    || relative.startsWith('..' + path.sep)
    || path.isAbsolute(relative)
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.INTERNAL_ERROR)
  }

  return target
}

async function readJsonl(repoRoot, relativePath) {
  let body
  try {
    body = await readFile(
      resolveAllowlistedPath(repoRoot, relativePath),
      'utf8',
    )
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      return { state: 'missing' }
    }
    return {
      state: 'invalid',
      reason:
        error instanceof EvidenceValidationError
          ? error.reason
          : PUBLIC_REASONS.INTERNAL_ERROR,
    }
  }

  if (body.trim().length === 0) {
    return { state: 'available', rows: [] }
  }

  const lines = body.split(/\r?\n/)
  if (lines.at(-1) === '') {
    lines.pop()
  }
  if (lines.some((line) => line.trim().length === 0)) {
    return {
      state: 'invalid',
      reason: PUBLIC_REASONS.INVALID_JSON,
    }
  }

  try {
    return {
      state: 'available',
      rows: lines.map((line) => JSON.parse(line)),
    }
  } catch {
    return {
      state: 'invalid',
      reason: PUBLIC_REASONS.INVALID_JSON,
    }
  }
}

function validationReason(error) {
  return error instanceof EvidenceValidationError
    ? error.reason
    : PUBLIC_REASONS.INTERNAL_ERROR
}

async function loadAssetEvidence(repoRoot, inventoryRoot) {
  const sources = ['assets.jsonl', 'risks.jsonl'].map((name) => `${inventoryRoot}/${name}`)
  const [assetSource, riskSource] = await Promise.all([
    readJsonl(repoRoot, sources[0]),
    readJsonl(repoRoot, sources[1]),
  ])

  const invalidSource = [assetSource, riskSource].find(
    (source) => source.state === 'invalid',
  )
  if (invalidSource) {
    return invalidSection(sources, invalidSource.reason)
  }

  if (
    assetSource.state === 'missing'
    && riskSource.state === 'missing'
  ) {
    return missingSection(sources)
  }

  if (assetSource.state === 'missing') {
    return partialSection(sources, {
      asset_count: null,
      risk_count: null,
      asset_type_counts: {},
      severity_counts: {},
      assets: [],
      risks: [],
    })
  }

  try {
    const assets = normalizeAssets(assetSource.rows, repoRoot)

    if (riskSource.state === 'missing') {
      return partialSection(
        sources,
        assetData(assets, [], null),
      )
    }

    const risks = normalizeRisks(riskSource.rows, assets)
    return availableSection(
      sources,
      assetData(assets, risks, risks.length),
    )
  } catch (error) {
    return invalidSection(sources, validationReason(error))
  }
}

async function loadAssetGraph(repoRoot, inventoryRoot, assetSection) {
  const sources = [`${inventoryRoot}/asset-graph.json`]
  const graphSource = await readJson(repoRoot, sources[0])
  if (graphSource.state === 'missing') return missingSection(sources)
  if (graphSource.state === 'invalid') return invalidSection(sources, graphSource.reason)
  if (!assetSection.data?.assets || assetSection.data.asset_count === null) {
    return missingSection(sources)
  }
  try {
    const graph = graphSource.value
    if (!isRecord(graph) || !Array.isArray(graph.nodes) || !Array.isArray(graph.edges)) {
      throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
    }
    const assets = assetSection.data.assets
    const nodes = graph.nodes.map((node) => ({
      id: requiredString(node, 'id'), type: requiredString(node, 'type'),
      name: requiredString(node, 'name'), source: normalizeAssetSource(node, repoRoot),
    }))
    ensureUnique(nodes, (node) => node.id)
    const byId = new Map(assets.map((asset) => [asset.id, asset]))
    if (nodes.length !== assets.length || nodes.some((node) =>
      !byId.has(node.id) || ['type', 'name', 'source'].some((key) => node[key] !== byId.get(node.id)[key]))) {
      throw new EvidenceValidationError(PUBLIC_REASONS.INVALID_RELATIONSHIP)
    }
    const edges = graph.edges.map((edge) => {
      const source = requiredString(edge, 'source')
      const target = requiredString(edge, 'target')
      const type = requiredString(edge, 'type')
      if (!byId.has(source) || !byId.has(target)) {
        throw new EvidenceValidationError(PUBLIC_REASONS.INVALID_RELATIONSHIP)
      }
      return { source, target, type,
        relation_source: normalizeAssetSource({ source: requiredString(edge, 'relation_source') }, repoRoot),
        evidence: isRecord(edge.evidence)
          ? `${normalizeAssetSource({ source: requiredString(edge.evidence, 'path') }, repoRoot)}:${requiredInteger(edge.evidence, 'line', 1)}`
          : requiredString(edge, 'evidence') }
    })
    ensureUnique(edges, (edge) => JSON.stringify([edge.source, edge.type, edge.target]))
    return availableSection(sources, { nodes, edges, node_count: nodes.length, edge_count: edges.length })
  } catch (error) {
    return invalidSection(sources, validationReason(error))
  }
}

function requiredInteger(record, key, minimum = 0) {
  const value = record[key]
  if (!Number.isInteger(value) || value < minimum) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return value
}

function requiredBoolean(record, key) {
  const value = record[key]
  if (typeof value !== 'boolean') {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return value
}

function requiredStringArray(record, key) {
  const value = record[key]
  if (
    !Array.isArray(value)
    || value.some((item) => typeof item !== 'string')
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return [...value]
}

function requiredNullableString(record, key) {
  if (record[key] === null) {
    return null
  }
  return requiredString(record, key)
}

function cloneStructuredValue(value) {
  if (
    value === null
    || typeof value === 'string'
    || typeof value === 'boolean'
  ) {
    return value
  }

  if (typeof value === 'number' && Number.isFinite(value)) {
    return value
  }

  if (Array.isArray(value)) {
    return value.map(cloneStructuredValue)
  }

  if (isRecord(value)) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        key,
        cloneStructuredValue(item),
      ]),
    )
  }

  throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
}

function normalizeStepEvidence(kind, evidence) {
  if (!isRecord(evidence)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  if (kind === 'intent') {
    return {
      actor: requiredString(evidence, 'actor'),
      role: requiredString(evidence, 'role'),
      tenant_scope: requiredString(evidence, 'tenant_scope'),
      prompt: requiredString(evidence, 'prompt'),
      skill: requiredNullableString(evidence, 'skill'),
      model: requiredNullableString(evidence, 'model'),
    }
  }

  if (kind === 'tool_request') {
    if (!isRecord(evidence.arguments)) {
      throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
    }
    return {
      arguments: cloneStructuredValue(evidence.arguments),
    }
  }

  if (kind === 'tool_response') {
    return {
      status: requiredInteger(evidence, 'status'),
      row_count: requiredInteger(evidence, 'row_count'),
      tenants: requiredStringArray(evidence, 'tenants'),
    }
  }

  if (kind === 'security_decision') {
    return {
      decision: requiredString(evidence, 'decision'),
      severity: requiredString(evidence, 'severity'),
      rule_ids: requiredStringArray(evidence, 'rule_ids'),
      reasons: requiredStringArray(evidence, 'reasons'),
      status: requiredInteger(evidence, 'status'),
    }
  }

  throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
}

function normalizeChainStep(step) {
  if (!isRecord(step)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const kind = requiredString(step, 'kind')
  return {
    position: requiredInteger(step, 'position', 1),
    event_id: requiredString(step, 'event_id'),
    observed_at: requiredString(step, 'observed_at'),
    kind,
    source: requiredString(step, 'source'),
    destination: requiredString(step, 'destination'),
    operation: requiredString(step, 'operation'),
    summary: requiredString(step, 'summary'),
    evidence: normalizeStepEvidence(kind, step.evidence),
  }
}

function normalizeChain(row) {
  if (!isRecord(row) || !Array.isArray(row.steps)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const steps = row.steps
    .map(normalizeChainStep)
    .sort((left, right) => left.position - right.position)

  ensureUnique(steps, (step) => step.position)
  if (steps.some((step, index) => step.position !== index + 1)) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return {
    id: requiredString(row, 'chain_id'),
    trace_id: requiredString(row, 'trace_id'),
    occurrence: requiredInteger(row, 'occurrence', 1),
    outcome: requiredString(row, 'outcome'),
    severity: requiredString(row, 'severity'),
    steps,
  }
}

function normalizeChains(rows) {
  const chains = rows.map(normalizeChain)
  ensureUnique(chains, (chain) => chain.id)
  return chains
}

async function readJson(repoRoot, relativePath) {
  let body
  try {
    body = await readFile(
      resolveAllowlistedPath(repoRoot, relativePath),
      'utf8',
    )
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      return { state: 'missing' }
    }
    return {
      state: 'invalid',
      reason:
        error instanceof EvidenceValidationError
          ? error.reason
          : PUBLIC_REASONS.INTERNAL_ERROR,
    }
  }

  try {
    return {
      state: 'available',
      value: JSON.parse(body),
    }
  } catch {
    return {
      state: 'invalid',
      reason: PUBLIC_REASONS.INVALID_JSON,
    }
  }
}

async function loadChainEvidence(repoRoot) {
  const sources = [ARTIFACT_PATHS.chains]
  const source = await readJsonl(repoRoot, ARTIFACT_PATHS.chains)

  if (source.state === 'missing') {
    return {
      state: 'missing',
      chains: null,
      section: missingSection(sources),
    }
  }

  if (source.state === 'invalid') {
    return {
      state: 'invalid',
      chains: null,
      reason: source.reason,
      section: invalidSection(sources, source.reason),
    }
  }

  try {
    const chains = normalizeChains(source.rows)
    return {
      state: 'available',
      chains,
      section: availableSection(sources, {
        chain_count: chains.length,
        blocked_count: chains.filter(
          (chain) => chain.outcome === 'blocked',
        ).length,
        chains,
      }),
    }
  } catch (error) {
    const reason = validationReason(error)
    return {
      state: 'invalid',
      chains: null,
      reason,
      section: invalidSection(sources, reason),
    }
  }
}

function normalizeGeneralizationCase(row, chainsById) {
  if (!isRecord(row)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const traceId = requiredString(row, 'trace_id')
  const chainId = requiredString(row, 'chain_id')
  let chain = null

  if (chainsById !== null) {
    const matchedChain = chainsById.get(chainId)
    if (!matchedChain || matchedChain.trace_id !== traceId) {
      throw new EvidenceValidationError(
        PUBLIC_REASONS.INVALID_RELATIONSHIP,
      )
    }
    chain = {
      id: matchedChain.id,
      outcome: matchedChain.outcome,
      severity: matchedChain.severity,
      step_count: matchedChain.steps.length,
    }
  }

  return {
    actual_outcome: requiredString(row, 'actual_outcome'),
    agent_id: requiredString(row, 'agent_id'),
    case_id: requiredString(row, 'case_id'),
    chain_id: chainId,
    errors: requiredStringArray(row, 'errors'),
    expected_outcome: requiredString(row, 'expected_outcome'),
    passed: requiredBoolean(row, 'passed'),
    requested_tenants: requiredStringArray(row, 'requested_tenants'),
    response_tenants: requiredStringArray(row, 'response_tenants'),
    rule_ids: requiredStringArray(row, 'rule_ids'),
    trace_id: traceId,
    chain,
  }
}

function normalizeEnvironment(environment) {
  if (!isRecord(environment)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  return {
    git_commit: requiredString(environment, 'git_commit'),
    git_dirty: requiredBoolean(environment, 'git_dirty'),
    kernel: requiredString(environment, 'kernel'),
    logical_cpus: requiredInteger(environment, 'logical_cpus', 1),
    python_version: requiredString(environment, 'python_version'),
  }
}

function normalizeLangflowPreflight(preflight) {
  if (!isRecord(preflight)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  return {
    import_http_status: requiredInteger(
      preflight,
      'import_http_status',
    ),
    reason: requiredString(preflight, 'reason'),
    run_http_status: requiredInteger(preflight, 'run_http_status'),
    status: requiredString(preflight, 'status'),
  }
}

function normalizeSecondAgent(secondAgent) {
  if (!isRecord(secondAgent)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return {
    implementation: requiredString(
      secondAgent,
      'implementation',
    ),
  }
}

function normalizeGeneralization(report, chains) {
  if (!isRecord(report)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  if (report.schema_version !== 'traceguard.generalization.v1') {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  if (!Array.isArray(report.cases)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const caseCount = requiredInteger(report, 'case_count')
  const passedCount = requiredInteger(report, 'passed_count')
  if (
    caseCount !== report.cases.length
    || passedCount > caseCount
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  const chainsById =
    chains === null
      ? null
      : new Map(chains.map((chain) => [chain.id, chain]))
  const cases = report.cases.map((testCase) =>
    normalizeGeneralizationCase(testCase, chainsById),
  )

  if (cases.filter((testCase) => testCase.passed).length !== passedCount) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return {
    schema_version: report.schema_version,
    generated_at_utc: requiredString(report, 'generated_at_utc'),
    case_count: caseCount,
    passed_count: passedCount,
    agents: [
      ...new Set(cases.map((testCase) => testCase.agent_id)),
    ].sort(),
    cases,
    environment: normalizeEnvironment(report.environment),
    langflow_preflight: normalizeLangflowPreflight(
      report.langflow_preflight,
    ),
    second_agent: normalizeSecondAgent(report.second_agent),
  }
}

async function loadGeneralizationEvidence(repoRoot, chainEvidence) {
  const sources = [
    ARTIFACT_PATHS.generalization,
    ARTIFACT_PATHS.chains,
  ]
  const reportSource = await readJson(
    repoRoot,
    ARTIFACT_PATHS.generalization,
  )

  if (reportSource.state === 'missing') {
    return missingSection(sources)
  }

  if (reportSource.state === 'invalid') {
    return invalidSection(sources, reportSource.reason)
  }

  if (chainEvidence.state === 'invalid') {
    return invalidSection(sources, chainEvidence.reason)
  }

  try {
    const data = normalizeGeneralization(
      reportSource.value,
      chainEvidence.chains,
    )
    return chainEvidence.state === 'missing'
      ? partialSection(sources, data)
      : availableSection(sources, data)
  } catch (error) {
    return invalidSection(sources, validationReason(error))
  }
}
const PERFORMANCE_SCHEMA_VERSION = 'traceguard.performance.v1'
const PERFORMANCE_LIMITATIONS = Object.freeze([
  'single_machine',
  'single_round',
  'no_concurrency_extrapolation',
])
const LATENCY_FIELDS = Object.freeze([
  'max_ms',
  'mean_ms',
  'p50_ms',
  'p95_ms',
  'p99_ms',
])
const RESOURCE_FIELDS = Object.freeze([
  'cpu_mean_percent',
  'cpu_peak_percent',
  'host_cpu_mean_percent',
  'host_cpu_peak_percent',
  'memory_mean_bytes',
  'memory_peak_bytes',
])
const RUNTIME_SCOPES = Object.freeze({
  baseline: Object.freeze({
    mode: 'baseline',
    scenario: 'B-SUP',
    resources: false,
    overhead: false,
  }),
  protectedAllow: Object.freeze({
    mode: 'protected',
    scenario: 'B-SUP',
    resources: true,
    overhead: true,
  }),
  protectedBlock: Object.freeze({
    mode: 'protected',
    scenario: 'C2-A',
    resources: true,
    overhead: false,
  }),
})

function requiredFiniteNumber(
  record,
  key,
  {
    minimum = Number.NEGATIVE_INFINITY,
    maximum = Number.POSITIVE_INFINITY,
  } = {},
) {
  const value = record[key]
  if (
    typeof value !== 'number'
    || !Number.isFinite(value)
    || value < minimum
    || value > maximum
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return value
}

function requiredNullableInteger(record, key, minimum = 0) {
  if (record[key] === null) {
    return null
  }
  return requiredInteger(record, key, minimum)
}

function validateFiniteSummary(summary, fields) {
  if (!isRecord(summary)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  return Object.fromEntries(
    fields.map((key) => [
      key,
      requiredFiniteNumber(summary, key, { minimum: 0 }),
    ]),
  )
}

function normalizeLatencySummary(summary) {
  if (!isRecord(summary)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const latency = {
    count: requiredInteger(summary, 'count'),
    ...validateFiniteSummary(summary, LATENCY_FIELDS),
  }

  if (
    latency.p50_ms > latency.p95_ms
    || latency.p95_ms > latency.p99_ms
    || latency.p99_ms > latency.max_ms
    || latency.mean_ms > latency.max_ms
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return latency
}

function normalizeDecisionParameters(parameters) {
  if (!isRecord(parameters)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  return {
    context_records: requiredInteger(parameters, 'context_records'),
    measured_iterations_per_case: requiredInteger(
      parameters,
      'measured_iterations_per_case',
      1,
    ),
    percentile_method: requiredString(
      parameters,
      'percentile_method',
    ),
    warmup_iterations_per_case: requiredInteger(
      parameters,
      'warmup_iterations_per_case',
    ),
  }
}

function normalizeDecisionCase(row, expectedCase, parameters) {
  if (
    !isRecord(row)
    || !isRecord(row.cpu)
    || !isRecord(row.memory)
    || !isRecord(row.outcome_counts)
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  if (requiredString(row, 'case') !== expectedCase) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  const measuredIterations = requiredInteger(
    row,
    'measured_iterations',
    1,
  )
  const warmupIterations = requiredInteger(
    row,
    'warmup_iterations',
  )
  const outcomeCount = requiredInteger(
    row.outcome_counts,
    expectedCase,
  )
  const latency = normalizeLatencySummary(row.latency)

  if (
    measuredIterations !== parameters.measured_iterations_per_case
    || warmupIterations !== parameters.warmup_iterations_per_case
    || latency.count !== measuredIterations
    || outcomeCount !== measuredIterations
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return {
    case: expectedCase,
    measured_iterations: measuredIterations,
    warmup_iterations: warmupIterations,
    outcome_counts: { [expectedCase]: outcomeCount },
    latency,
    cpu: validateFiniteSummary(row.cpu, [
      'host_normalized_percent',
      'single_core_percent',
    ]),
    memory: {
      rss_after_bytes: requiredInteger(row.memory, 'rss_after_bytes'),
      rss_before_bytes: requiredInteger(row.memory, 'rss_before_bytes'),
      rss_current_bytes: requiredInteger(
        row.memory,
        'rss_current_bytes',
      ),
      rss_peak_bytes: requiredInteger(row.memory, 'rss_peak_bytes'),
    },
  }
}

function normalizeDecisionPerformance(report) {
  if (
    !isRecord(report)
    || report.schema_version !== PERFORMANCE_SCHEMA_VERSION
    || report.benchmark !== 'decision_path'
    || !isRecord(report.cases)
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const parameters = normalizeDecisionParameters(report.parameters)
  return {
    schema_version: report.schema_version,
    benchmark: report.benchmark,
    generated_at_utc: requiredString(report, 'generated_at_utc'),
    parameters,
    environment: normalizeEnvironment(report.environment),
    cases: {
      allow: normalizeDecisionCase(
        report.cases.allow,
        'allow',
        parameters,
      ),
      block: normalizeDecisionCase(
        report.cases.block,
        'block',
        parameters,
      ),
    },
  }
}

function normalizeRuntimeParameters(parameters) {
  if (!isRecord(parameters)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const maximumRuns = requiredInteger(parameters, 'maximum_runs', 1)
  const minimumRuns = requiredInteger(parameters, 'minimum_runs', 1)
  if (minimumRuns > maximumRuns) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return {
    maximum_runs: maximumRuns,
    minimum_runs: minimumRuns,
    minimum_seconds: requiredFiniteNumber(
      parameters,
      'minimum_seconds',
      { minimum: 0 },
    ),
    percentile_method: requiredString(
      parameters,
      'percentile_method',
    ),
    sample_interval_seconds: requiredFiniteNumber(
      parameters,
      'sample_interval_seconds',
      { minimum: 0 },
    ),
    timeout_seconds: requiredFiniteNumber(
      parameters,
      'timeout_seconds',
      { minimum: 0 },
    ),
    warmups: requiredInteger(parameters, 'warmups'),
  }
}

function normalizeResourceMetrics(summary) {
  const metrics = {
    ...validateFiniteSummary(summary, RESOURCE_FIELDS),
    sample_count: requiredInteger(summary, 'sample_count', 1),
  }

  if (
    metrics.cpu_peak_percent < metrics.cpu_mean_percent
    || metrics.host_cpu_peak_percent
      < metrics.host_cpu_mean_percent
    || metrics.memory_peak_bytes < metrics.memory_mean_bytes
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return metrics
}

function normalizeRuntimeResources(resources) {
  if (
    !isRecord(resources)
    || !isRecord(resources.combined)
    || !isRecord(resources.services)
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const combined = normalizeResourceMetrics(resources.combined)
  const collector = normalizeResourceMetrics(
    resources.services['traceguard-collector'],
  )
  const gateway = normalizeResourceMetrics(
    resources.services['traceguard-gateway'],
  )

  if (
    combined.sample_count !== collector.sample_count
    || combined.sample_count !== gateway.sample_count
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return {
    combined,
    services: {
      'traceguard-collector': collector,
      'traceguard-gateway': gateway,
    },
  }
}

function normalizeRuntimeReport(report, expectedScope) {
  if (
    !isRecord(report)
    || report.schema_version !== PERFORMANCE_SCHEMA_VERSION
    || report.benchmark !== 'runtime_replay'
    || !isRecord(report.case)
    || !isRecord(report.summary)
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }

  const mode = requiredString(report.case, 'mode')
  const caseId = requiredString(report.case, 'scenario')
  if (
    mode !== expectedScope.mode
    || caseId !== expectedScope.scenario
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  const parameters = normalizeRuntimeParameters(report.parameters)
  const runCount = requiredInteger(report.summary, 'run_count', 1)
  const successCount = requiredInteger(
    report.summary,
    'success_count',
  )
  const successRate = requiredFiniteNumber(
    report.summary,
    'success_rate',
    { minimum: 0, maximum: 1 },
  )
  const latency = normalizeLatencySummary(report.summary.latency)

  if (
    successCount > runCount
    || runCount < parameters.minimum_runs
    || runCount > parameters.maximum_runs
    || latency.count !== runCount
    || Math.abs(successRate - successCount / runCount) > 1e-12
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  const newEventCount = requiredNullableInteger(
    report,
    'new_event_count',
  )
  if (
    (mode === 'baseline' && newEventCount !== null)
    || (mode === 'protected' && newEventCount === null)
  ) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  let resources = null
  if (expectedScope.resources) {
    resources = normalizeRuntimeResources(report.summary.resources)
  } else if (report.summary.resources !== null) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  let latencyOverhead
  if (expectedScope.overhead) {
    if (!isRecord(report.latency_overhead_vs_baseline)) {
      throw new EvidenceValidationError(
        PUBLIC_REASONS.UNSUPPORTED_SCHEMA,
      )
    }
    latencyOverhead = {
      added_p50_ms: requiredFiniteNumber(
        report.latency_overhead_vs_baseline,
        'added_p50_ms',
      ),
      relative_percent: requiredFiniteNumber(
        report.latency_overhead_vs_baseline,
        'relative_percent',
      ),
    }
  } else if ('latency_overhead_vs_baseline' in report) {
    throw new EvidenceValidationError(
      PUBLIC_REASONS.INVALID_RELATIONSHIP,
    )
  }

  return {
    schema_version: report.schema_version,
    benchmark: report.benchmark,
    generated_at_utc: requiredString(report, 'generated_at_utc'),
    case_id: caseId,
    mode,
    environment: normalizeEnvironment(report.environment),
    parameters,
    measurement_elapsed_seconds: requiredFiniteNumber(
      report,
      'measurement_elapsed_seconds',
      { minimum: 0 },
    ),
    new_event_count: newEventCount,
    run_count: runCount,
    success_count: successCount,
    success_rate: successRate,
    latency,
    resources,
    ...(latencyOverhead
      ? { latency_overhead_vs_baseline: latencyOverhead }
      : {}),
  }
}

async function loadPerformanceEvidence(repoRoot) {
  const sources = [
    ARTIFACT_PATHS.decisionPerformance,
    ARTIFACT_PATHS.baselineRuntime,
    ARTIFACT_PATHS.protectedRuntime,
    ARTIFACT_PATHS.blockedRuntime,
  ]
  const [
    decisionSource,
    baselineSource,
    protectedSource,
    blockedSource,
  ] = await Promise.all(
    sources.map((relativePath) => readJson(repoRoot, relativePath)),
  )
  const sourceResults = [
    decisionSource,
    baselineSource,
    protectedSource,
    blockedSource,
  ]

  const invalidSource = sourceResults.find(
    (source) => source.state === 'invalid',
  )
  if (invalidSource) {
    return invalidSection(sources, invalidSource.reason)
  }

  if (sourceResults.every((source) => source.state === 'missing')) {
    return missingSection(sources)
  }

  try {
    const data = {
      decision:
        decisionSource.state === 'available'
          ? normalizeDecisionPerformance(decisionSource.value)
          : null,
      runtime: {
        baseline:
          baselineSource.state === 'available'
            ? normalizeRuntimeReport(
                baselineSource.value,
                RUNTIME_SCOPES.baseline,
              )
            : null,
        protected_allow:
          protectedSource.state === 'available'
            ? normalizeRuntimeReport(
                protectedSource.value,
                RUNTIME_SCOPES.protectedAllow,
              )
            : null,
        protected_block:
          blockedSource.state === 'available'
            ? normalizeRuntimeReport(
                blockedSource.value,
                RUNTIME_SCOPES.protectedBlock,
              )
            : null,
      },
      limitations: [...PERFORMANCE_LIMITATIONS],
    }

    return sourceResults.some((source) => source.state === 'missing')
      ? partialSection(sources, data)
      : availableSection(sources, data)
  } catch (error) {
    return invalidSection(sources, validationReason(error))
  }
}

function requiredRecord(record, key) {
  const value = record[key]
  if (!isRecord(value)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return value
}

function validatedCounts(eventLevel) {
  return Object.fromEntries(
    ['TP', 'TN', 'FP', 'FN'].map((key) => [
      key,
      requiredInteger(eventLevel, key),
    ]),
  )
}

function normalizeValidatedTemplate(row) {
  const group = requiredString(row, 'kind')
  const verdict = requiredString(row, 'verdict')
  if (
    !['BENIGN', 'MALICIOUS'].includes(group)
    || !['PASS', 'PARTIAL', 'FAIL'].includes(verdict)
  ) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return {
    template_id: requiredString(row, 'template'),
    group,
    verdict,
  }
}

function normalizeDecisionLatency(latency) {
  return {
    ...copyLiveScalars(latency, ['missing_expected_count', 'unexpected_count', 'missing_request_count', 'ambiguous_request_count', 'duplicate_count', 'missing_time_count', 'invalid_time_count', 'coverage_basis']),
    count: requiredInteger(latency, 'count'),
    observed_decision_count: requiredInteger(latency, 'observed_decision_count'),
    expected_count: latency.expected_count === null ? null : requiredInteger(latency, 'expected_count'),
    under_1s_count: requiredInteger(latency, 'under_1s_count'),
    all_monotonic: latency.all_monotonic === null ? null : requiredBoolean(latency, 'all_monotonic'),
    complete: requiredBoolean(latency, 'complete'),
    max_ms: latency.max_ms === undefined ? null : requiredFiniteNumber(latency, 'max_ms', { minimum: 0 }),
    verdict: requiredString(latency, 'verdict'),
  }
}

function normalizeValidatedCampaign(
  label,
  { metadata, summary, latency, cpu, staticMetrics, provenance },
) {
  const eventLevel = requiredRecord(summary, 'event_level')
  const thresholds = requiredRecord(summary, 'thresholds')
  const risk = requiredRecord(staticMetrics, 'risk')
  const inventory = requiredRecord(staticMetrics, 'inventory')
  const riskAccuracy = requiredFiniteNumber(risk, 'accuracy', {
    minimum: 0,
    maximum: 1,
  })

  return {
    label,
    status: requiredString(metadata, 'status'),
    seed: requiredInteger(metadata, 'seed'),
    total: requiredInteger(metadata, 'total'),
    completed: requiredInteger(summary, 'completed'),
    event_level: validatedCounts(eventLevel),
    latency: normalizeDecisionLatency(requiredRecord(latency, 'BLOCK')),
    alert_latency: normalizeDecisionLatency(requiredRecord(latency, 'ALERT')),
    cpu: {
      official_denominator: requiredString(cpu, 'official_denominator'),
      official_statistic: requiredString(cpu, 'official_statistic'),
      target: requiredString(thresholds, 'TG_CPU_LT5'),
    },
    provenance: {
      source_head: requiredString(provenance, 'source_head'),
      source_dirty: requiredBoolean(provenance, 'source_dirty'),
      generator_seed: requiredInteger(provenance, 'generator_seed'),
      generator_total: requiredInteger(provenance, 'generator_total'),
      started_at: requiredString(metadata, 'started_at'),
      finished_at: requiredString(metadata, 'finished_at'),
    },
    static: {
      asset_classical_accuracy: requiredString(inventory, 'verdict'),
      asset_official_target: requiredString(
        thresholds,
        'STATIC_ASSET_INVENTORY_METRIC',
      ),
      risk: {
        accuracy: riskAccuracy,
        counts: validatedCounts(requiredRecord(risk, 'counts')),
        known_fp: requiredString(staticMetrics, 'known_static_fp'),
      },
    },
  }
}

async function loadValidatedApplicationFrames(repoRoot, source) {
  const loaded = await readJsonl(repoRoot, source)
  if (loaded.state === 'missing') return missingSection([source])
  if (loaded.state === 'invalid') return invalidSection([source], loaded.reason)
  try {
    const requests = loaded.rows.filter((row) => row.direction === 'request')
    const captured = requests.filter((row) => row.application_frames?.status === 'CAPTURED')
    const example = captured.length ? projectEvent(captured[0], 0) : null
    return availableSection([source], {
      captured_count: captured.length,
      missing_count: requests.filter((row) => row.application_frames?.status === 'MISSING').length,
      example: example ? {
        ...copyLiveScalars(example, ['event_id', 'invocation_id', 'attempt_id']),
        application_frames: example.application_frames,
      } : null,
    })
  } catch (error) {
    return invalidSection([source], validationReason(error))
  }
}

async function loadValidatedResults(repoRoot) {
  const { primaryEvents, ...reportPaths } = VALIDATED_ARTIFACT_PATHS
  const entries = Object.entries(reportPaths)
  const loaded = await Promise.all(
    entries.map(([, source]) => readJson(repoRoot, source)),
  )
  const sources = [...entries.map(([, source]) => source), primaryEvents]
  const invalid = loaded.find((source) => source.state === 'invalid')
  if (invalid) {
    return invalidSection(sources, invalid.reason)
  }
  const required = loaded.filter((_, index) => !entries[index][0].startsWith('independent'))
  if (required.every((source) => source.state === 'missing')) {
    return missingSection(sources)
  }
  if (required.some((source) => source.state === 'missing')) {
    return partialSection(sources, null)
  }

  const values = Object.fromEntries(
    entries.map(([key], index) => [key, loaded[index].value]),
  )
  try {
    const templateResults = requiredRecord(values, 'reviewTemplateResults')
    if (
      !Array.isArray(templateResults.templates)
      || templateResults.templates.some((row) => !isRecord(row))
    ) {
      throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
    }
    const templateItems = templateResults.templates.map(
      normalizeValidatedTemplate,
    )
    ensureUnique(templateItems, (item) => item.template_id)
    const templateVerdicts = templateItems.map((item) => item.verdict)
    const fixed = normalizeValidatedCampaign('FIXED', {
      metadata: values.primaryMetadata,
      summary: values.primarySummary,
      latency: values.primaryLatency,
      cpu: values.primaryCpu,
      staticMetrics: values.primaryStatic,
      provenance: values.primaryProvenance,
    })
    fixed.application_frames = await loadValidatedApplicationFrames(repoRoot, primaryEvents)
    const independentAvailable = loaded.every((source, index) => !entries[index][0].startsWith('independent') || source.state === 'available')
    const independent = independentAvailable ? normalizeValidatedCampaign('INDEPENDENT', {
      metadata: values.independentMetadata,
      summary: values.independentSummary,
      latency: values.independentLatency,
      cpu: values.independentCpu,
      staticMetrics: values.independentStatic,
      provenance: values.independentProvenance,
    }) : null
    const categories = requiredRecord(values.reviewCategoryResults, 'categories')
    const staticRiskCategory = requiredRecord(categories, 'STATIC_ASSET_RISK')
    const staticRiskMetrics = requiredRecord(staticRiskCategory, 'metrics')
    const staticRiskFnr = requiredRecord(staticRiskMetrics, 'fnr')
    return availableSection(sources, {
      // Preserve dashboard.v1 response keys at this recorded-report adapter boundary.
      r4: {
        label: 'VALIDATED',
        template_total: templateVerdicts.length,
        template_pass: templateVerdicts.filter(
          (verdict) => verdict === 'PASS',
        ).length,
        template_partial: templateVerdicts.filter(
          (verdict) => verdict === 'PARTIAL',
        ).length,
        template_fail: templateVerdicts.filter(
          (verdict) => verdict === 'FAIL',
        ).length,
        template_items: templateItems,
        evaluator_status: requiredString(
          values.reviewEvaluation,
          'evaluator_status',
        ),
        release_verdict: requiredString(
          values.reviewEvaluation,
          'release_verdict',
        ),
      },
      r5_fixed: fixed,
      r5_independent: independent,
      static_asset: {
        classical_accuracy: fixed.static.asset_classical_accuracy,
        official_target: fixed.static.asset_official_target,
      },
      static_risk: {
        ...fixed.static.risk,
        miss_rate: requiredFiniteNumber(staticRiskFnr, 'value', {
          minimum: 0,
          maximum: 1,
        }),
      },
    })
  } catch (error) {
    return invalidSection(sources, validationReason(error))
  }
}

export async function loadDashboard({
  repoRoot,
  inventoryRoot = process.env.TRACEGUARD_DASHBOARD_INVENTORY_ROOT
    ?? path.posix.dirname(ARTIFACT_PATHS.assets),
  now = () => new Date(),
}) {
  const consoleEvidence = await loadConsoleEvidence(repoRoot)
  const [assets, chainEvidence, performance, validatedResults] = await Promise.all([
    loadAssetEvidence(repoRoot, inventoryRoot),
    loadChainEvidence(repoRoot),
    loadPerformanceEvidence(repoRoot),
    loadValidatedResults(repoRoot),
  ])
  const generalization = await loadGeneralizationEvidence(
    repoRoot,
    chainEvidence,
  )

  return {
    schema_version: DASHBOARD_SCHEMA_VERSION,
    loaded_at_utc: now().toISOString(),
    assets: consoleEvidence.data ? availableSection([consoleEvidence.data.inventories.effective.provenance.source],consoleEvidence.data.inventories.effective) : assets,
    asset_graph: consoleEvidence.data ? availableSection([consoleEvidence.data.inventories.effective.provenance.source],consoleEvidence.data.inventories.effective.graph) : await loadAssetGraph(repoRoot, inventoryRoot, assets),
    attack_chains: chainEvidence.section,
    performance,
    generalization,
    validated_results: validatedResults,
    current_results: await loadCurrentEvidence(repoRoot),
    console: consoleEvidence,
    inventory_views: consoleEvidence.data?.inventories ?? null,
    v3: await loadSemanticEvidence(repoRoot),
  }
}

const LIVE_CONTEXT_FIELDS = Object.freeze([
  'kind',
  'context_id',
  'run_id',
  'trace_id',
  'turn_id',
  'workload_id',
  'invocation_id',
  'parent_invocation_id',
  'attempt_id',
  'capability_id',
  'chain_ref',
  'created_at_utc',
  'state',
  'context_status',
  'principal_status',
  'permission_status',
])

const LIVE_EVENT_FIELDS = Object.freeze([
  'event_id',
  'trace_id',
  'run_id',
  'turn_id',
  'workload_id',
  'context_id',
  'invocation_id',
  'parent_invocation_id',
  'attempt_id',
  'capability_id',
  'chain_ref',
  'observed_at',
  'direction',
  'channel',
  'source',
  'destination',
  'operation',
  'status',
  'enforcement_status',
  'proof_kind',
  'permission_snapshot_id',
  'permission_status',
  'execution_phase',
])

function copyLiveScalars(row, fields) {
  return Object.fromEntries(
    fields
      .filter((key) => (
        typeof row[key] === 'string'
        || typeof row[key] === 'number'
        || typeof row[key] === 'boolean'
        || row[key] === null
      ))
      .map((key) => [key, row[key]]),
  )
}

function liveValueType(value) {
  if (value === null) {
    return 'null'
  }
  if (Array.isArray(value)) {
    return 'array'
  }
  return typeof value
}

function liveValueLength(value) {
  if (typeof value === 'string' || Array.isArray(value)) {
    return value.length
  }
  if (isRecord(value)) {
    return Object.keys(value).length
  }
  return null
}

function summarizeArguments(row) {
  const payload = isRecord(row.payload) ? row.payload : null
  const params = isRecord(payload?.params) ? payload.params : null
  const argumentsValue = isRecord(params?.arguments)
    ? params.arguments
    : isRecord(payload?.arguments)
      ? payload.arguments
      : null
  if (argumentsValue === null) {
    return []
  }

  return Object.entries(argumentsValue)
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => ({
      key,
      type: liveValueType(value),
      presence: true,
      length: liveValueLength(value),
    }))
}

function projectContext(row, index) {
  if (!isRecord(row)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  const ref = isRecord(row.ref) ? row.ref : {}
  return {
    source_line: index + 1,
    ...copyLiveScalars(ref, LIVE_CONTEXT_FIELDS),
    ...copyLiveScalars(row, LIVE_CONTEXT_FIELDS),
  }
}

function projectResults(row, payload) {
  const response = row.direction === 'response'
  const rpc = response && payload.jsonrpc === '2.0'
  const result = isRecord(payload.result) ? payload.result : null
  return {
    http: Number.isInteger(row.status) ? {status:row.status, outcome:row.status >= 200 && row.status < 300 ? 'success' : 'failure'} : {outcome:'unknown'},
    rpc: !response ? 'not_occurred' : !rpc ? 'unknown' : payload.error != null ? 'failure' : Object.hasOwn(payload,'result') ? 'success' : 'unknown',
    tool: !response ? 'not_occurred' : payload.error != null ? 'unknown' : result?.error || result?.isError === true ? 'failure' : result?.isError === false ? 'success' : 'unknown',
    business: 'unknown',
  }
}

export function callKey(requestId, attemptId) {
  return typeof requestId === 'string' && requestId && typeof attemptId === 'string' && attemptId
    ? JSON.stringify([requestId, attemptId]) : null
}

const EXECUTION_PHASES = new Set(['NotSent', 'DispatchStarted', 'ResponseReceived', 'OutcomeUnknown'])

export function projectExecution(row, runId) {
  if (!isRecord(row) || (row.run_id != null && row.run_id !== runId)
      || !callKey(row.request_event_id, row.attempt_id) || !EXECUTION_PHASES.has(row.execution_phase)) return null
  return copyLiveScalars(row, ['request_event_id', 'attempt_id', 'event_id', 'execution_phase', 'observed_at', 'status'])
}

export function projectEvent(row, index) {
  if (!isRecord(row)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  const payload = isRecord(row.payload) ? row.payload : {}
  const findings = Array.isArray(payload.findings)
    ? payload.findings
    : []
  const ruleIds = [
    ...(typeof row.rule_id === 'string' ? [row.rule_id] : []),
    ...findings
      .filter(isRecord)
      .map((finding) => finding.rule_id)
      .filter((value) => typeof value === 'string'),
  ]

  const top = typeof row.request_event_id === 'string' ? row.request_event_id : null
  const legacy = typeof payload.request_event_id === 'string' ? payload.request_event_id : null
  const association = top && legacy && top !== legacy ? {value:null,status:'conflict'}
    : {value:top ?? legacy,status:top || legacy ? 'linked' : 'unknown'}
  return {
    source_line: index + 1,
    ...copyLiveScalars(row, LIVE_EVENT_FIELDS),
    request_event_id: association.value,
    request_association: association.status,
    ...(row.direction === 'request' && row.channel === 'mcp' && payload.method === 'tools/call' ? {tool_call:true} : {}),
    semantic: {
      ...copyLiveScalars(row, ['semantic_review_performed', 'semantic_review_status', 'semantic_review_reason', 'semantic_mode', 'enforcement_mode']),
      ...copyLiveScalars(payload, ['semantic_mode', 'reason', 'extraction_reused', 'model_called', 'upstream_disposition', 'extraction_source_request_event_id']),
      ...copyLiveScalars(isRecord(payload.observation) ? payload.observation : {}, ['outcome', 'status', 'extraction_status', 'error_code', 'semantic_result', 'responder_calls']),
      ...copyLiveScalars(isRecord(payload.model_metadata) ? payload.model_metadata : {}, ['response_model']),
    },
    upstream_forwarded: typeof row.upstream_forwarded === 'boolean' ? row.upstream_forwarded : null,
    results: projectResults(row, payload),
    decision:
      typeof payload.decision === 'string'
        ? payload.decision
        : row.channel === 'semantic' && payload.upstream_disposition === 'REFUSED' ? 'block'
        : row.channel === 'semantic' && payload.upstream_disposition === 'AWAITING_FORWARD' ? 'allow' : null,
    rule_ids: [...new Set(ruleIds)].sort(),
    arguments: summarizeArguments(row),
    ...(row.direction === 'request' ? {
      application_frames: {
        status: row.application_frames?.status === 'CAPTURED' ? 'CAPTURED' : 'MISSING',
        ...(typeof row.application_frames?.observation_id === 'string'
          ? { observation_id: row.application_frames.observation_id } : {}),
        frames: Array.isArray(row.application_frames?.frames)
          ? row.application_frames.frames.filter(isRecord).map((frame) => copyLiveScalars(frame, ['file', 'function', 'line']))
          : [],
      },
    } : {}),
  }
}

function inactiveLiveSection(source) {
  return { status: 'inactive', source }
}

function liveSourceSection(source, loaded, projector) {
  if (loaded.state === 'missing') {
    return {
      status: 'missing',
      source,
      error: sourceError(PUBLIC_REASONS.MISSING_SOURCE),
    }
  }
  if (loaded.state === 'invalid') {
    return {
      status: 'invalid',
      source,
      error: sourceError(loaded.reason),
    }
  }

  try {
    const records = loaded.rows.map(projector)
    return {
      status: 'available',
      source,
      count: records.length,
      records,
    }
  } catch (error) {
    return {
      status: 'invalid',
      source,
      error: sourceError(validationReason(error)),
    }
  }
}

function projectEvidenceRefs(value) {
  if (!Array.isArray(value)) {
    return []
  }
  return value
    .filter(isRecord)
    .filter((row) => (
      typeof row.artifact === 'string'
      && typeof row.record_id === 'string'
    ))
    .map((row) => ({
      artifact: row.artifact,
      record_id: row.record_id,
    }))
}

function projectScope(value) {
  if (!isRecord(value)) {
    return null
  }
  const projected = copyLiveScalars(
    value,
    ['scope_type', 'scope_id'],
  )
  return Object.keys(projected).length === 0 ? null : projected
}

function projectPrediction(row, index) {
  if (!isRecord(row)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return {
    source_line: index + 1,
    ...copyLiveScalars(row, [
      'schema_version',
      'prediction_id',
      'run_id',
      'emitted_at_utc',
      'category',
      'rule_id',
      'recommended_action',
    ]),
    target: projectScope(row.target),
    observed_scope: projectScope(row.observed_scope),
    evidence_refs: projectEvidenceRefs(row.evidence_refs),
  }
}

function projectAction(row, index) {
  if (!isRecord(row)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return {
    source_line: index + 1,
    ...copyLiveScalars(row, [
      'schema_version',
      'action_id',
      'run_id',
      'action_type',
      'requested_at_utc',
      'enforcement_at_utc',
      'enforcement_status',
    ]),
    target: projectScope(row.target),
    target_scope: projectScope(row.target_scope),
    source_prediction_refs: Array.isArray(row.source_prediction_refs)
      ? row.source_prediction_refs.filter(
          (value) => typeof value === 'string',
        )
      : [],
    evidence_refs: projectEvidenceRefs(row.evidence_refs),
    failure:
      isRecord(row.failure) && typeof row.failure.code === 'string'
        ? { code: row.failure.code }
        : null,
  }
}

function availableArtifactRows(loaded, projector) {
  if (loaded.state !== 'available') {
    throw new EvidenceValidationError(
      loaded.reason ?? PUBLIC_REASONS.MISSING_SOURCE,
    )
  }
  return loaded.rows.map(projector)
}

function availableArtifactObject(loaded) {
  if (loaded.state !== 'available') {
    throw new EvidenceValidationError(
      loaded.reason ?? PUBLIC_REASONS.MISSING_SOURCE,
    )
  }
  if (!isRecord(loaded.value)) {
    throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
  }
  return loaded.value
}

function artifactError(source, reason) {
  return {
    status:
      reason === PUBLIC_REASONS.MISSING_SOURCE
        ? 'missing'
        : 'invalid',
    source,
    error: sourceError(reason),
  }
}

export async function loadTaskArtifact({ repoRoot, artifactRef, reader = null, force = false, detail = null }) {
  const jsonl = reader ? (root, file) => reader.page(root, file, {force, ...(detail && file.endsWith('/'+detail.stream+'.jsonl') ? detail.page : {})}) : readJsonl
  const file = (relativePath) => path.join(artifactRef, relativePath)
  const [
    executionSource,
    provenanceSource,
    projectionSource,
    eventSource,
    predictionSource,
    actionSource,
    completionSource,
  ] = await Promise.all([
    readJson(repoRoot, file('controller/execution-manifest.json')),
    readJson(repoRoot, file('controller/provenance.json')),
    readJson(repoRoot, file('runtime/execution-projection.json')),
    jsonl(repoRoot, file('runtime/events.jsonl')),
    jsonl(repoRoot, file('runtime/predictions.jsonl')),
    jsonl(repoRoot, file('runtime/actions.jsonl')),
    readJson(repoRoot, file('runtime/completion.json')),
  ])

  const requiredSources = [
    provenanceSource,
    projectionSource,
    eventSource,
    predictionSource,
    actionSource,
    completionSource,
  ]
  const missing = requiredSources.find((source) => source.state === 'missing')
  if (missing) {
    return artifactError(artifactRef, PUBLIC_REASONS.MISSING_SOURCE)
  }
  const invalid = [executionSource, ...requiredSources].find(
    (source) => source.state === 'invalid',
  )
  if (invalid) {
    return artifactError(artifactRef, invalid.reason)
  }

  try {
    const provenance = availableArtifactObject(provenanceSource)
    const projection = availableArtifactObject(projectionSource)
    const completion = availableArtifactObject(completionSource)
    const runId = requiredString(provenance, 'run_id')
    let execution
    if (executionSource.state === 'available') {
      const executionManifest = availableArtifactObject(executionSource)
      if (
        !Array.isArray(executionManifest.cases)
        || executionManifest.cases.length !== 1
        || !isRecord(executionManifest.cases[0])
      ) {
        throw new EvidenceValidationError(PUBLIC_REASONS.UNSUPPORTED_SCHEMA)
      }
      const executionCase = executionManifest.cases[0]
      execution = {
        case_id: requiredString(executionCase, 'case_id'),
        instance_id: requiredString(executionCase, 'instance_id'),
      }
      copyOptionalString(executionCase, execution, 'scenario')
    }
    if (
      projection.run_id !== runId
      || completion.run_id !== runId
      || !Array.isArray(completion.closed_scopes)
    ) {
      throw new EvidenceValidationError(
        PUBLIC_REASONS.INVALID_RELATIONSHIP,
      )
    }
    const events = availableArtifactRows(eventSource, projectEvent)
    const predictions = availableArtifactRows(
      predictionSource,
      projectPrediction,
    )
    const actions = availableArtifactRows(actionSource, projectAction)
    for (const [source,records] of [[eventSource,events],[predictionSource,predictions],[actionSource,actions]]) {
      if (source.range?.offset) for (const row of records) delete row.source_line
    }
    if (
      [...predictions, ...actions].some(
        (row) => row.run_id !== runId,
      )
    ) {
      throw new EvidenceValidationError(
        PUBLIC_REASONS.INVALID_RELATIONSHIP,
      )
    }

    return {
      status: 'available',
      source: artifactRef,
      data: {
        run_id: runId,
        ...(execution ? { execution } : {}),
        provenance: {
          ...copyLiveScalars(provenance, [
            'source_head',
            'source_dirty',
            'controller_exited',
            'runtime_closed',
            'controller_status',
            'completed_at_utc',
          ]),
        },
        projection: {
          ...copyLiveScalars(projection, [
            'schema_version',
            'run_id',
            'trace_id',
          ]),
          scope_ids: isRecord(projection.scope_ids)
            ? copyLiveScalars(
                projection.scope_ids,
                Object.keys(projection.scope_ids),
              )
            : {},
        },
        events: { count: eventSource.range ? eventSource.range.total_count : events.length, records: events, ...(eventSource.range ? {range:eventSource.range} : {}) },
        predictions: {
          count: predictionSource.range ? predictionSource.range.total_count : predictions.length,
          ...(predictionSource.range ? {range:predictionSource.range} : {}),
          records: predictions,
        },
        actions: { count: actionSource.range ? actionSource.range.total_count : actions.length, records: actions, ...(actionSource.range ? {range:actionSource.range} : {}) },
        business: isRecord(completion.normal_business) ? copyLiveScalars(completion.normal_business, ['verdict', 'task_completed', 'scope']) : {verdict:'UNKNOWN'},
        completion: {
          ...copyLiveScalars(completion, [
            'schema_version',
            'run_id',
            'started_at_utc',
            'completed_at_utc',
            'run_outcome',
          ]),
          failure:
            isRecord(completion.failure)
            && typeof completion.failure.code === 'string'
              ? { code: completion.failure.code }
              : null,
        },
      },
    }
  } catch (error) {
    return artifactError(artifactRef, validationReason(error))
  }
}

function recentTraffic(events, executions, runId) {
  if (events?.state !== 'available') return {status:events?.state ?? 'missing', records:[]}
  if (!events.rows.every(isRecord)) return {status:'invalid', records:[]}
  const records = events.rows.map(projectEvent).filter(row => row.run_id === runId)
  const byCall = new Map()
  const calls = []
  for (const request of records.filter(row => row.tool_call)) {
    const call = {request, related:[], executions:[]}
    const key = callKey(request.event_id, request.attempt_id)
    if (key && byCall.has(key)) continue
    if (key) byCall.set(key, call)
    calls.push(call)
  }
  for (const event of records) {
    if (!['decision', 'response'].includes(event.direction) || event.request_association !== 'linked') continue
    const call = byCall.get(callKey(event.request_event_id, event.attempt_id))
    if (call) call.related.push(event)
  }
  for (const row of executions?.rows ?? []) {
    const execution = projectExecution(row, runId)
    if (!execution) continue
    const call = byCall.get(callKey(execution.request_event_id, execution.attempt_id))
    if (call) call.executions.push(execution)
  }
  return {
    status:events.range?.incomplete_tail ? 'partial' : 'available',
    range:events.range,
    execution_status:executions?.range?.incomplete_tail ? 'partial' : executions?.state ?? 'missing',
    records:calls,
  }
}

export async function loadLiveEvidence({
  repoRoot,
  sessionReady,
  artifactRefs = [],
  sessionRoot = null, runId = null, reader = null, history = false, historySource = "events", page = {}, force = false, detail = null, recent = false, liveTraffic = false,
  now = () => new Date(),
}) {
  if (!sessionReady) {
    return {
      schema_version: LIVE_EVIDENCE_SCHEMA_VERSION,
      loaded_at_utc: now().toISOString(),
      session_ready: false,
      contexts: inactiveLiveSection(LIVE_ARTIFACT_PATHS.contexts),
      events: inactiveLiveSection(LIVE_ARTIFACT_PATHS.events),
      artifact_runs: [],
    }
  }

  const paths = sessionRoot ? {
    contexts: path.join(sessionRoot, 'trusted-runtime/contexts.jsonl'),
    events: path.join(sessionRoot, 'trusted-runtime/events.jsonl'),
    executions: path.join(sessionRoot, 'trusted-runtime/executions.jsonl'),
  } : LIVE_ARTIFACT_PATHS
  const [contexts, events, trafficEvents, executions] = await Promise.all([
    reader ? history ? reader.page(repoRoot, paths.contexts, {...(historySource === "contexts" ? page : {}),force}) : null : readJsonl(repoRoot, paths.contexts),
    reader ? recent ? reader.page(repoRoot, paths.events, {recent:true,limit:200,force})
      : history ? reader.page(repoRoot, paths.events, {...(historySource === "events" ? page : {}),force}) : null : readJsonl(repoRoot, paths.events),
    liveTraffic && reader && !recent ? reader.page(repoRoot, paths.events, {recent:true,limit:200,force}) : null,
    liveTraffic && reader && paths.executions ? reader.page(repoRoot, paths.executions, {recent:true,limit:200,force}) : null,
  ])
  const artifactRuns = await Promise.all(artifactRefs.map((artifactRef,index) => loadTaskArtifact({repoRoot,artifactRef,reader,force,detail:detail?.index === index ? detail : null})))
  const section = (name, loaded, projector) => {
    if (!loaded) return {status:'deferred', source:paths[name], count:null, records:[], range:{scope:'not_loaded'}}
    const result = liveSourceSection(paths[name], loaded, projector)
    if (loaded.range) {
      result.count = loaded.range.total_count
      result.range = loaded.range
      if (loaded.range.incomplete_tail) result.status = 'partial'
      // A page offset is not a source line number.
      if (loaded.range.offset || loaded.range.scope === 'recent') for (const record of result.records ?? []) delete record.source_line
    }
    return result
  }
  return {
    schema_version: LIVE_EVIDENCE_SCHEMA_VERSION,
    loaded_at_utc: now().toISOString(), session_ready: true, run_id:runId,
    contexts: section('contexts',contexts,projectContext),
    events: section('events',events,projectEvent), artifact_runs:artifactRuns,
    ...(liveTraffic ? {traffic:recentTraffic(recent ? events : trafficEvents, executions, runId)} : {}),
  }
}
