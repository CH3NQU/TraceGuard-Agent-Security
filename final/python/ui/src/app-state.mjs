const FIRST_LOAD_ERROR = '证据加载失败，请重试'
const REFRESH_ERROR = '刷新失败，当前为旧视图'
const LIVE_REFRESH_ERROR = '实时状态刷新失败，当前数据已标记为旧快照'

export const LIVE_SCENARIOS = Object.freeze([
  ['demo_b_sup', 'B-SUP', '正常业务'],
  ['demo_c1_b', 'C1-B', '框架文件路径'],
  ['demo_c2_a', 'C2-A', '跨租户访问'],
  ['demo_c2_c', 'C2-C', '危险命令执行'],
  ['demo_c2_d', 'C2-D', 'Skill / credential sink'],
  ['demo_m1', 'M-1', 'MCP supply-chain'],
].map(Object.freeze))

const CONTROL_ERRORS = Object.freeze({
  task_busy: '已有任务正在执行，请等待完成',
  invalid_request: '控制请求无效',
  invalid_runtime_state: '当前运行时状态不允许此操作',
})

function sectionRows(evidence, sectionName, rowName) {
  const rows = evidence?.[sectionName]?.data?.[rowName]
  return Array.isArray(rows) ? rows : []
}

function assetsFrom(evidence) {
  return sectionRows(evidence, 'assets', 'assets')
}

function risksFrom(evidence) {
  return sectionRows(evidence, 'assets', 'risks')
}

function chainsFrom(evidence) {
  return sectionRows(evidence, 'attack_chains', 'chains')
}

function firstChain(evidence) {
  const chains = chainsFrom(evidence)
  return chains.find((chain) => chain.outcome === 'blocked') ?? chains[0] ?? null
}

function firstStepId(chain) {
  return chain?.steps?.[0]?.event_id ?? null
}

export function createInitialState() {
  return {
    activeView: 'live',
    evidence: null,
    loading: true,
    refreshing: false,
    stale: false,
    error: null,
    filters: { assetType: 'all', severity: 'all' },
    selectedAssetId: null,
    selectedRiskId: null,
    selectedChainId: null,
    selectedStepId: null,
    selectedLiveScenario: 'demo_b_sup',
    inventoryView: 'effective',
    followLatest: true,
    callFilter: '',
    selectedRequestId: null,
    requestDetail: null,
    requestDetailLoading: false,
    requestDetailError: null,
    liveStatus: null,
    liveEvidence: null,
    liveLoading: true,
    liveRefreshing: false,
    liveStale: false,
    liveError: null,
    controlPending: false,
    controlError: null,
  }
}

export function selectVisibleAssets(state) {
  const assets = assetsFrom(state.evidence)
  if (state.filters.assetType === 'all') {
    return assets
  }

  return assets.filter((asset) => asset.type === state.filters.assetType)
}

export function selectVisibleRisks(state) {
  return risksFrom(state.evidence).filter((risk) => {
    const typeMatches = state.filters.assetType === 'all'
      || risk.asset?.type === state.filters.assetType
    const severityMatches = state.filters.severity === 'all'
      || risk.severity === state.filters.severity
    return typeMatches && severityMatches
  })
}

export function selectActiveChain(state) {
  if (state.selectedChainId === null) {
    return null
  }

  return chainsFrom(state.evidence).find(
    (chain) => chain.id === state.selectedChainId,
  ) ?? null
}

export function selectActiveStep(state) {
  if (state.selectedStepId === null) {
    return null
  }

  const chain = selectActiveChain(state)
  return chain?.steps?.find(
    (step) => step.event_id === state.selectedStepId,
  ) ?? null
}

export function reduceState(state, action) {
  if (!action || typeof action.type !== 'string') {
    return state
  }

  switch (action.type) {
    case 'inventory-view-selected': {
      const view=state.evidence?.inventory_views?.[action.view]
      if(!view)return state
      const sources=[view.provenance.source]
      return {...state,inventoryView:action.view,selectedAssetId:null,selectedRiskId:null,
        filters:{assetType:'all',severity:'all'},
        evidence:{...state.evidence,assets:{status:'available',sources,data:view},
          asset_graph:{status:'available',sources,data:view.graph}}}
    }
    case 'call-filter':
      return {...state,callFilter:action.filter}
    case 'follow-latest':
      return {...state,callFilter:'',followLatest:true}
    case 'request-detail-started':
      return {...state,followLatest:!!action.follow,selectedRequestId:action.id,requestDetail:null,requestDetailLoading:true,requestDetailError:null}
    case 'request-detail-loaded':
      if(state.liveStatus?.run_id!==action.runId || state.selectedRequestId!==action.id)return state
      return {...state,requestDetail:action.detail,requestDetailLoading:false}
    case 'request-detail-failed':
      return {...state,requestDetail:null,requestDetailLoading:false,requestDetailError:'本请求详情不可用，请重新选择或刷新后重试'}
    case 'live-scenario-selected':
      return LIVE_SCENARIOS.some(([id]) => id === action.scenarioId)
        ? { ...state, selectedLiveScenario: action.scenarioId }
        : state

    case 'view-selected':
      if (!['live', 'validated', 'semantic'].includes(action.view)) {
        return state
      }
      return { ...state, activeView: action.view }

    case 'live-status-succeeded': {
      const changed = state.liveStatus?.run_id !== action.status?.run_id || state.liveStatus?.task?.task_id !== action.status?.task?.task_id
      return {...state,liveStatus:action.status,liveEvidence:changed ? null : state.liveEvidence,liveLoading:false,liveRefreshing:false,
        ...(changed?{followLatest:true,callFilter:'',selectedRequestId:null,requestDetail:null,requestDetailLoading:false,requestDetailError:null}:{}),
        selectedLiveScenario: changed && LIVE_SCENARIOS.some(([id]) => id === action.status?.task?.action)
          ? action.status.task.action : state.selectedLiveScenario}
    }
    case 'live-load-started':
      return {
        ...state,
        liveLoading: state.liveStatus === null,
        liveRefreshing: state.liveStatus !== null,
        liveError: null,
      }

    case 'live-load-succeeded':
      if (action.evidence?.run_id && action.evidence.run_id !== action.status?.run_id
          || action.evidence?.task_id && action.evidence.task_id !== action.status?.task?.task_id) return state
      if (
        !action.status || typeof action.status !== 'object'
        || !action.evidence || typeof action.evidence !== 'object'
      ) {
        return state
      }
      return {
        ...state,
        liveStatus: action.status,
        liveEvidence: action.evidence,
        selectedLiveScenario:
          action.status.task?.task_id !== state.liveStatus?.task?.task_id
          && LIVE_SCENARIOS.some(([id]) => id === action.status.task?.action)
            ? action.status.task.action
            : state.selectedLiveScenario,
        liveLoading: false,
        liveRefreshing: false,
        liveStale: false,
        liveError: null,
      }

    case 'live-load-failed':
      return {
        ...state,
        liveLoading: false,
        liveRefreshing: false,
        liveStale: state.liveStatus !== null,
        liveError: LIVE_REFRESH_ERROR,
      }

    case 'control-started':
      return {
        ...state,
        controlPending: true,
        controlError: null,
      }

    case 'control-succeeded':
      return {
        ...state,
        controlPending: false,
        controlError: null,
      }

    case 'control-failed':
      return {
        ...state,
        controlPending: false,
        controlError:
          CONTROL_ERRORS[action.reason]
          ?? (typeof action.message === 'string'
            ? action.message
            : '现场控制请求失败'),
      }

    case 'load-started': {
      const hasEvidence = state.evidence !== null
      return {
        ...state,
        loading: !hasEvidence,
        refreshing: hasEvidence,
        error: null,
      }
    }

    case 'load-succeeded': {
      if (!action.evidence || typeof action.evidence !== 'object') {
        return state
      }

      const view=action.evidence.inventory_views?.[state.inventoryView]
      const evidence=view ? {...action.evidence,assets:{status:'available',sources:[view.provenance.source],data:view},
        asset_graph:{status:'available',sources:[view.provenance.source],data:view.graph}} : action.evidence
      const chain = firstChain(evidence)
      return {
        ...state,
        evidence,
        loading: false,
        refreshing: false,
        stale: false,
        error: null,
        selectedChainId: chain?.id ?? null,
        selectedStepId: firstStepId(chain),
      }
    }

    case 'load-failed': {
      const hasEvidence = state.evidence !== null
      return {
        ...state,
        loading: false,
        refreshing: false,
        stale: hasEvidence,
        error: hasEvidence ? REFRESH_ERROR : FIRST_LOAD_ERROR,
      }
    }

    case 'asset-type-selected':
      if (typeof action.assetType !== 'string') {
        return state
      }
      return {
        ...state,
        selectedAssetId:null, selectedRiskId:null,
        filters: {
          ...state.filters,
          assetType: action.assetType,
        },
      }

    case 'severity-selected':
      if (typeof action.severity !== 'string') {
        return state
      }
      return {
        ...state,
        selectedAssetId:null, selectedRiskId:null,
        filters: {
          ...state.filters,
          severity: action.severity,
        },
      }

    case 'asset-selected':
      if (!assetsFrom(state.evidence).some(
        (asset) => asset.id === action.assetId,
      )) {
        return state
      }
      return {
        ...state,
        selectedAssetId: action.assetId,
        selectedRiskId: selectVisibleRisks(state).find(r=>r.asset_id===action.assetId)?.id??null,
      }

    case 'risk-selected':
      if (!risksFrom(state.evidence).some(
        (risk) => risk.id === action.riskId,
      )) {
        return state
      }
      return {
        ...state,
        selectedRiskId: action.riskId,
        selectedAssetId: risksFrom(state.evidence).find(r=>r.id===action.riskId).asset_id,
      }

    case 'chain-selected': {
      const chain = chainsFrom(state.evidence).find(
        (candidate) => candidate.id === action.chainId,
      )
      if (!chain) {
        return state
      }
      return {
        ...state,
        selectedChainId: chain.id,
        selectedStepId: firstStepId(chain),
      }
    }

    case 'step-selected': {
      const chain = selectActiveChain(state)
      const step = chain?.steps?.find(
        (candidate) => candidate.event_id === action.stepId,
      )
      if (!step) {
        return state
      }
      return {
        ...state,
        selectedStepId: step.event_id,
      }
    }

    default:
      return state
  }
}
