import {
  fetchDashboard,
  fetchLiveEvidence,
  fetchLiveStatus,
  fetchRequestDetail,
  resetLiveSession,
  runLiveAction,
  startRuntime,
  stopRuntime,
  selectLiveSession,
} from './api.mjs'
import { createInitialState, reduceState } from './app-state.mjs'
import { renderDashboard } from './render.mjs'

function focusKey(element) {
  if (element?.tagName === 'SUMMARY') {
    const detail = element.closest?.('details[data-details-key]')
    return detail?.dataset.detailsKey
      ? `details:${detail.dataset.detailsKey}`
      : null
  }
  if (element?.dataset?.focusKey) {
    return `focus:${element.dataset.focusKey}`
  }
  if (element?.dataset?.action) {
    const identity = element.dataset.id ?? element.name ?? ''
    return `action:${element.dataset.action}:${identity}`
  }
  return null
}

function activeFocusKey(root) {
  const active = root.ownerDocument?.activeElement
  return active && active !== root && root.contains(active)
    ? focusKey(active)
    : null
}

function restoreFocus(root, key) {
  if (!key) {
    return
  }
  let candidate = null
  if (key.startsWith('details:')) {
    const detailsKey = key.slice('details:'.length)
    const detail = [...root.querySelectorAll('details[data-details-key]')]
      .find((item) => item.dataset.detailsKey === detailsKey)
    candidate = detail?.querySelector('summary') ?? null
  } else {
    candidate = [...root.querySelectorAll('[data-action], [data-focus-key]')]
      .find((element) => focusKey(element) === key) ?? null
  }
  if (
    !candidate
    || candidate.disabled
    || candidate.hidden
    || candidate.closest?.('[hidden]')
    || candidate.tabIndex < 0
    || typeof candidate.focus !== 'function'
  ) {
    return
  }
  try {
    candidate.focus({ preventScroll: true })
  } catch {
    candidate.focus()
  }
}

export function installPageNavigation(root) {
  const win=root.ownerDocument?.defaultView
  const nav=root.querySelector('[data-section-nav]')
  if(!win || !nav)return ()=>{}
  const links=[...nav.querySelectorAll('a[href^="#"]')]
  const sections=links.map(a=>root.querySelector(a.getAttribute('href')))
  const back=nav.querySelector('[data-action="back-to-top"]')
  const visible=new Set()
  let observer
  const activate=index=>links.forEach((a,i)=>i===index?a.setAttribute('aria-current','location'):a.removeAttribute('aria-current'))
  const updateBack=()=>{if(back)back.hidden=win.scrollY<win.innerHeight}
  const observe=()=>{
    observer?.disconnect();visible.clear()
    const css=win.getComputedStyle(nav)
    const offset=parseFloat(css.getPropertyValue('--header-height'))+parseFloat(css.getPropertyValue('--section-nav-height'))
    let initial=0
    sections.forEach((section,i)=>{if(section && section.getBoundingClientRect().top<=offset+20)initial=i})
    activate(initial)
    if(win.IntersectionObserver) {
      observer=new win.IntersectionObserver(entries=>{
        for(const entry of entries) entry.isIntersecting?visible.add(entry.target):visible.delete(entry.target)
        const candidates=sections.map((s,i)=>visible.has(s)?i:-1).filter(i=>i>=0)
        if(candidates.length)activate(candidates.at(-1))
      },{rootMargin:`-${offset}px 0px -${Math.max(0,win.innerHeight-offset-180)}px 0px`})
      sections.filter(Boolean).forEach(section=>observer.observe(section))
    }
    updateBack()
  }
  observe()
  win.addEventListener('scroll',updateBack,{passive:true})
  win.addEventListener('resize',observe)
  return ()=>{observer?.disconnect();win.removeEventListener('scroll',updateBack);win.removeEventListener('resize',observe)}
}

function scrollRegions(root) {
  return [...root.querySelectorAll('[data-scroll-key], .table-scroll')]
    .map((element,index)=>[element,element.dataset.scrollKey??`table:${index}`])
}

function announcementState(state) {
  const status = state.liveStatus
  return {
    runtime: status?.runtime ?? null,
    session: status?.cli_only ? status.run_id ? '已选择只读会话' : '未选择会话' : typeof status?.session_ready === 'boolean'
      ? status.session_ready ? '会话就绪' : '会话未就绪'
      : null,
    task: status?.task?.state ?? null,
    error: state.controlError ?? state.liveError ?? state.error ?? null,
  }
}

function actionElement(root, event) {
  const element = event.target?.closest?.('[data-action]')
  if (!element || !root.contains(element)) {
    return null
  }
  return element
}

export function installController(root, { dispatch, reload, refreshLive, control }) {
  const handleClick = (event) => {
    const element = actionElement(root, event)
    if (!element || element.disabled) {
      return
    }

    const id = String(element.dataset.id ?? '')
    switch (element.dataset.action) {
      case 'back-to-top': {
        const win=root.ownerDocument?.defaultView
        win?.scrollTo({top:0,left:0,behavior:win.matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'})
        const title=root.querySelector('main h1')
        if(title){title.tabIndex=-1;title.focus({preventScroll:true})}
        break
      }
      case 'call-filter':
        dispatch({type:'call-filter',filter:id})
        break
      case 'follow-latest':
        dispatch({type:'follow-latest'})
        void control('latest')
        break
      case 'request-select':
        if(element.closest('.call-strip'))dispatch({type:'call-filter',filter:''})
        void control('request:'+id)
        break
      case 'history-first':
        void control('history-first')
        break
      case 'artifact-next':
        void control('artifact-next:' + id)
        break
      case 'contexts-next':
        void control('contexts-next')
        break
      case 'history-next':
        void control('history-next')
        break
      case 'reload':
        void reload()
        break
      case 'live-refresh':
        void refreshLive()
        break
      case 'live-scenario-select':
        dispatch({ type: 'live-scenario-selected', scenarioId: id })
        break
      case 'view-select':
        dispatch({ type: 'view-selected', view: id })
        break
      case 'live-control':
        void control(id)
        break
      case 'asset-select':
        dispatch({ type: 'asset-selected', assetId: id })
        break
      case 'risk-select':
        dispatch({ type: 'risk-selected', riskId: id })
        break
      case 'chain-select':
        dispatch({ type: 'chain-selected', chainId: id })
        break
      case 'step-select':
        dispatch({ type: 'step-selected', stepId: id })
        break
      default:
        break
    }
  }

  const handleChange = (event) => {
    const element = actionElement(root, event)
    if (!element) {
      return
    }

    const value = String(element.value ?? '')
    switch (element.dataset.action) {
      case 'inventory-view-select':
        dispatch({type:'inventory-view-selected',view:value})
        break
      case 'session-select':
        void control('session:' + value)
        break
      case 'asset-type-select':
        dispatch({ type: 'asset-type-selected', assetType: value })
        break
      case 'severity-select':
        dispatch({ type: 'severity-selected', severity: value })
        break
      default:
        break
    }
  }

  root.addEventListener('click', handleClick)
  root.addEventListener('change', handleChange)

  return () => {
    root.removeEventListener('click', handleClick)
    root.removeEventListener('change', handleChange)
  }
}

export async function bootstrap({
  root = document.querySelector('#app'),
  loader = fetchDashboard,
  liveStatusLoader = fetchLiveStatus,
  liveEvidenceLoader = fetchLiveEvidence,
  requestDetailLoader = fetchRequestDetail,
  startRuntimeAction = startRuntime,
  stopRuntimeAction = stopRuntime,
  selectSessionAction = selectLiveSession,
  resetLiveSessionAction = resetLiveSession,
  runLiveActionImpl = runLiveAction,
  setIntervalImpl = globalThis.setInterval,
  clearIntervalImpl = globalThis.clearInterval,
  announcer = null,
} = {}) {
  if (!root) {
    throw new Error('Dashboard root is required')
  }

  let state = createInitialState()
  if (['#v3', '#semantic'].includes(globalThis.location?.hash)) state.activeView = 'semantic'
  const detailsState = new Map()
  const scrollState = new Map()
  let lastRenderedMarkup = null
  let renderedIdentity = null
  let renderedView = null
  let removePageNavigation=()=>{}
  const statusAnnouncer = announcer
    ?? root.ownerDocument?.querySelector?.('#status-announcer')
    ?? null
  const announced = {
    runtime: null,
    session: null,
    task: null,
    error: null,
  }
  const announceChanges = () => {
    if (!statusAnnouncer) {
      return
    }
    const current = announcementState(state)
    const messages = []
    if (current.runtime !== null && current.runtime !== announced.runtime) {
      messages.push(`运行环境 ${current.runtime}`)
      announced.runtime = current.runtime
    }
    if (current.session !== null && current.session !== announced.session) {
      messages.push(current.session)
      announced.session = current.session
    }
    if (current.task !== null && current.task !== announced.task) {
      messages.push(`Task ${current.task}`)
      announced.task = current.task
    }
    if (current.error !== null && current.error !== announced.error) {
      messages.push(`错误：${current.error}`)
      announced.error = current.error
    } else if (
      current.error === null
      && !state.loading
      && !state.refreshing
      && !state.liveLoading
      && !state.liveRefreshing
      && !state.controlPending
    ) {
      announced.error = null
    }
    if (messages.length > 0) {
      statusAnnouncer.textContent = messages.join('；')
    }
  }
  const render = () => {
    const nextMarkup = renderDashboard(state)
    if (nextMarkup !== lastRenderedMarkup) {
      const nextIdentity = identity(state.liveStatus)
      if (nextIdentity !== renderedIdentity) {detailsState.clear();scrollState.clear()}
      else {
        for (const detail of root.querySelectorAll('details[data-details-key]')) {
          detailsState.set(`${renderedView}:${detail.dataset.detailsKey}`, detail.open)
        }
        for(const [element,key] of scrollRegions(root))scrollState.set(`${renderedView}:${key}`,{top:element.scrollTop,left:element.scrollLeft})
      }
      const win=root.ownerDocument?.defaultView
      const pagePosition={top:win?.scrollY??0,left:win?.scrollX??0}
      const viewChanged=renderedView!==null && renderedView!==state.activeView
      renderedIdentity = nextIdentity
      const activeKey = activeFocusKey(root)
      removePageNavigation()
      root.innerHTML = nextMarkup
      root.dataset.activeView=state.activeView
      lastRenderedMarkup = nextMarkup
      for (const detail of root.querySelectorAll('details[data-details-key]')) {
        const key=`${state.activeView}:${detail.dataset.detailsKey}`
        if (detailsState.has(key)) {
          detail.open = detailsState.get(key)
        }
      }
      for(const [element,key] of scrollRegions(root)) {
        const point=scrollState.get(`${state.activeView}:${key}`)
        if(point){element.scrollTop=point.top;element.scrollLeft=point.left}
      }
      restoreFocus(root, activeKey)
      win?.scrollTo({...(viewChanged?{top:0,left:0}:pagePosition),behavior:'instant'})
      renderedView=state.activeView
      removePageNavigation=installPageNavigation(root)
    }
    announceChanges()
  }
  const dispatch = (action) => {
    if (action.type === 'view-selected') { requestVersion++; liveRequestActive = false }
    state = reduceState(state, action)
    render()
    if (action.type === 'view-selected' && ['live', 'semantic'].includes(action.view)) void refreshLive()
  }
  const load = async () => {
    dispatch({ type: 'load-started' })
    try {
      const evidence = await loader()
      dispatch({ type: 'load-succeeded', evidence })
    } catch {
      dispatch({ type: 'load-failed' })
    }
  }

  let liveRequestActive = false
  let requestVersion = 0
  let disposed = false
  let historyOpen = false
  let historySource = "events"
  let pageOffset = 0
  let pageGeneration = null
  let artifactDetail = null
  let detailVersion = 0
  const identity = (status) => `${status?.run_id ?? ''}:${status?.task?.task_id ?? ''}`
  const refreshLive = async ({force = false} = {}) => {
    if (disposed || liveRequestActive && !force) return
    liveRequestActive = true
    const version = ++requestVersion
    dispatch({type:'live-load-started'})
    try {
      const status = await liveStatusLoader()
      if (version !== requestVersion || disposed) return
      if (identity(status) !== identity(state.liveStatus)) { detailVersion++; detailsState.clear(); pageOffset = 0; pageGeneration = null; artifactDetail = null; historyOpen = false }
      dispatch({type:'live-status-succeeded', status})
      if (!['live', 'semantic'].includes(state.activeView)) return
      const recent = state.activeView === 'semantic' || status.cli_only && !historyOpen && !artifactDetail
      const evidence = await liveEvidenceLoader({runId:status.run_id,taskId:status.task?.task_id,
        ...(recent ? {recent:true} : {history:historyOpen,historySource,offset:artifactDetail?.offset ?? pageOffset,generation:artifactDetail?.generation ?? pageGeneration,artifactIndex:artifactDetail?.index,stream:artifactDetail?.stream}),refresh:force})
      if (version !== requestVersion || disposed || identity(status) !== identity(state.liveStatus)) return
      if (evidence.run_id && evidence.run_id !== status.run_id || evidence.task_id && evidence.task_id !== status.task?.task_id) return
      const calls=evidence.traffic?.records??[]
      const target=state.followLatest ? calls.at(-1) : calls.find(c=>c.request.event_id===state.selectedRequestId)
      const id=target?.request.event_id
      const prior=state.liveEvidence?.traffic?.records?.find(c=>c.request.event_id===id)
      dispatch({type:'live-load-succeeded',status,evidence})
      // Read full records only on selection or when this call's evidence changes.
      if(status.cli_only && state.activeView==='live' && id && (id!==state.selectedRequestId ||
          JSON.stringify(prior)!==JSON.stringify(target) || force)) {
        void runControl('request:'+id,state.followLatest,true)
      }
    } catch {
      if (version === requestVersion && !disposed) dispatch({type:'live-load-failed'})
    } finally { if (version === requestVersion) liveRequestActive = false }
  }
  const historyToggle = (event) => {
    const detail = event.target
    if (!detail?.dataset?.history || !root.contains(detail) || historyOpen === detail.open) return
    historyOpen = detail.open
    historySource = "events"
    pageOffset = 0; pageGeneration = null
    void refreshLive({force:true})
  }
  root.addEventListener('toggle', historyToggle, true)

  const runControl = async (id,follow=false,automatic=false) => {
    if(id==='latest'){
      const latest=state.liveEvidence?.traffic?.records?.at(-1)?.request.event_id
      if(latest)return runControl('request:'+latest,true)
      return
    }
    if(id.startsWith('request:')) {
      const requestId=id.slice(8), runId=state.liveStatus?.run_id
      if(!runId)return
      const version=++detailVersion
      dispatch({type:'request-detail-started',id:requestId,follow})
      if(follow)root.querySelector('.stream-list')?.scrollTo(0,0)
      try {
        const detail=await requestDetailLoader(runId,requestId)
        if(version===detailVersion) {
          dispatch({type:'request-detail-loaded',id:requestId,runId,detail})
          const detailPanel=root.querySelector('.monitor-detail')
          const singleColumn=root.ownerDocument?.defaultView?.matchMedia('(max-width: 739px)').matches
          if(!automatic && state.liveStatus?.run_id===runId) {
            if(singleColumn) detailPanel?.focus()
            else root.querySelector('.call-select[aria-pressed="true"]')?.scrollIntoView({block:'nearest'})
          }
        }
      } catch {if(version===detailVersion && state.liveStatus?.run_id===runId)dispatch({type:'request-detail-failed'})}
      return
    }
    if(id==='history-first') {
      historyOpen=true;historySource='events';pageOffset=0;pageGeneration=null;artifactDetail=null
      await refreshLive({force:true});return
    }
    if (id.startsWith('artifact-next:')) {
      const [,number,stream] = id.split(':')
      const index = Number(number)
      const range = state.liveEvidence?.artifact_runs?.[index]?.data?.[stream]?.range
      if (range?.next_offset == null) return
      artifactDetail = {index,stream,offset:range.next_offset,generation:range.generation}
      await refreshLive({force:true}); return
    }
    if (id === 'history-next' || id === 'contexts-next') {
      artifactDetail = null
      historySource = id === 'contexts-next' ? 'contexts' : 'events'
      const range = state.liveEvidence?.[historySource]?.range
      if (range?.next_offset == null && id !== 'contexts-next') return
      historyOpen = true
      pageOffset = range?.next_offset ?? 0; pageGeneration = range?.generation ?? null
      await refreshLive({force:true}); return
    }
    requestVersion++; liveRequestActive = false
    dispatch({ type: 'control-started' })
    try {
      if (id.startsWith('session:')) await selectSessionAction(id.slice(8))
      else switch (id) {
        case 'runtime-start':
          await startRuntimeAction()
          break
        case 'runtime-stop':
          await stopRuntimeAction()
          break
        case 'session-reset':
          await resetLiveSessionAction()
          break
        case 'demo_b_sup':
        case 'demo_c1_b':
        case 'demo_c2_a':
        case 'demo_c2_c':
        case 'demo_c2_d':
        case 'demo_m1':
        case 'suite_11':
          await runLiveActionImpl(id)
          break
        default:
          throw new Error('不支持的现场动作')
      }
      dispatch({ type: 'control-succeeded' })
      await refreshLive()
    } catch (error) {
      dispatch({
        type: 'control-failed',
        message: error instanceof Error ? error.message : '现场控制请求失败',
      })
    }
  }

  const removeController = installController(root, {
    dispatch,
    reload: async () => { artifactDetail = null; pageOffset = 0; pageGeneration = null; await Promise.all([load(),refreshLive({force:true})]) },
    refreshLive: () => refreshLive({force:true}),
    control: runControl,
  })
  await Promise.all([load(), refreshLive()])
  const intervalId = setIntervalImpl(refreshLive, 1000)
  return () => {
    disposed = true; requestVersion++
    root.removeEventListener('toggle',historyToggle,true)
    clearIntervalImpl(intervalId)
    removeController()
    removePageNavigation()
  }
}

if (typeof document !== 'undefined') {
  const root = document.querySelector('#app')
  if (root) {
    void bootstrap({ root })
  }
}
