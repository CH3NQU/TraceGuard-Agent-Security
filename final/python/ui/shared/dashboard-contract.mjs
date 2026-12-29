export const DASHBOARD_SCHEMA_VERSION = 'traceguard.dashboard.v1'
export const CONSOLE_EVIDENCE_PATH = 'artifacts/console/evidence.json'
// Live sources are selected by runtime.env. Recorded examples are optional.
// Page counts may be null (unknown total).
export const LIVE_RUNTIME_ROOT = 'artifacts/runtime'
export const LIVE_EVIDENCE_SCHEMA_VERSION =
  'traceguard.live.evidence.v1'

export const EVIDENCE_STATUSES = Object.freeze([
  'available',
  'partial',
  'missing',
  'invalid',
])

export const PUBLIC_REASONS = Object.freeze({
  MISSING_SOURCE: 'missing_source',
  INVALID_JSON: 'invalid_json',
  UNSUPPORTED_SCHEMA: 'unsupported_schema',
  INVALID_RELATIONSHIP: 'invalid_relationship',
  INTERNAL_ERROR: 'internal_error',
})

export const CURRENT_CAMPAIGN_ROOT = 'artifacts/evaluation'
const HISTORICAL_CAMPAIGN_ROOT = 'examples/recorded/evaluation'

export const ARTIFACT_PATHS = Object.freeze({
  assets: `${CURRENT_CAMPAIGN_ROOT}/inventory/assets.jsonl`,
  risks: `${CURRENT_CAMPAIGN_ROOT}/inventory/risks.jsonl`,
  assetGraph: `${CURRENT_CAMPAIGN_ROOT}/inventory/asset-graph.json`,
  chains: 'artifacts/generalization/chains.jsonl',
  decisionPerformance: 'artifacts/performance/decision.json',
  baselineRuntime:
    'artifacts/performance/runtime-baseline-b-sup.json',
  protectedRuntime:
    'artifacts/performance/runtime-protected-b-sup.json',
  blockedRuntime:
    'artifacts/performance/runtime-protected-c2-a.json',
  generalization: 'artifacts/generalization/report.json',
})

export const LIVE_ARTIFACT_PATHS = Object.freeze({
  contexts: 'artifacts/trusted-runtime/contexts.jsonl',
  events: 'artifacts/trusted-runtime/events.jsonl',
})

export const VALIDATED_ARTIFACT_PATHS = Object.freeze({
  primaryEvents: `${HISTORICAL_CAMPAIGN_ROOT}/primary/raw/runtime-events.jsonl`,
  reviewEvaluation:
    `${HISTORICAL_CAMPAIGN_ROOT}/review/evaluation/report/evaluation.json`,
  reviewTemplateResults:
    `${HISTORICAL_CAMPAIGN_ROOT}/review/evaluation/report/template-results.json`,
  reviewCategoryResults:
    `${HISTORICAL_CAMPAIGN_ROOT}/review/evaluation/report/category-results.json`,
  primaryMetadata:
    `${HISTORICAL_CAMPAIGN_ROOT}/primary/campaign-metadata.json`,
  primarySummary:
    `${HISTORICAL_CAMPAIGN_ROOT}/primary/evaluator-summary.json`,
  primaryLatency:
    `${HISTORICAL_CAMPAIGN_ROOT}/primary/latency-metrics.json`,
  primaryCpu:
    `${HISTORICAL_CAMPAIGN_ROOT}/primary/cpu-metrics.json`,
  primaryStatic:
    `${HISTORICAL_CAMPAIGN_ROOT}/primary/static-metrics.json`,
  primaryProvenance:
    `${HISTORICAL_CAMPAIGN_ROOT}/primary/provenance.json`,
  independentMetadata:
    `${HISTORICAL_CAMPAIGN_ROOT}/independent/campaign-metadata.json`,
  independentSummary:
    `${HISTORICAL_CAMPAIGN_ROOT}/independent/evaluator-summary.json`,
  independentLatency:
    `${HISTORICAL_CAMPAIGN_ROOT}/independent/latency-metrics.json`,
  independentCpu:
    `${HISTORICAL_CAMPAIGN_ROOT}/independent/cpu-metrics.json`,
  independentStatic:
    `${HISTORICAL_CAMPAIGN_ROOT}/independent/static-metrics.json`,
  independentProvenance:
    `${HISTORICAL_CAMPAIGN_ROOT}/independent/provenance.json`,
})
