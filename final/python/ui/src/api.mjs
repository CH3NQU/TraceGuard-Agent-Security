const PUBLIC_LOAD_ERROR = '无法加载本地证据，请稍后重试'
const PUBLIC_LIVE_ERROR = '无法刷新实时证据，请稍后重试'
const RUN_ACTIONS = new Set([
  'demo_b_sup',
  'demo_c1_b',
  'demo_c2_a',
  'demo_c2_c',
  'demo_c2_d',
  'demo_m1',
  'suite_11',
])

export async function fetchDashboard({ fetchImpl = globalThis.fetch } = {}) {
  try {
    const response = await fetchImpl('/api/dashboard', {
      headers: { Accept: 'application/json' },
      cache: 'no-store',
    })

    if (!response.ok) {
      throw new Error(PUBLIC_LOAD_ERROR)
    }

    return await response.json()
  } catch {
    throw new Error(PUBLIC_LOAD_ERROR)
  }
}

async function fetchLive(path, fetchImpl) {
  try {
    const response = await fetchImpl(path, {
      headers: { Accept: 'application/json' },
      cache: 'no-store',
    })
    if (!response.ok) {
      throw new Error(PUBLIC_LIVE_ERROR)
    }
    return await response.json()
  } catch {
    throw new Error(PUBLIC_LIVE_ERROR)
  }
}

export function fetchLiveStatus({ fetchImpl = globalThis.fetch } = {}) {
  return fetchLive('/api/live/status', fetchImpl)
}

export function fetchRequestDetail(runId, requestId, {fetchImpl=globalThis.fetch}={}) {
  return fetchLive('/api/live/request?'+new URLSearchParams({run_id:runId,request_id:requestId}),fetchImpl)
}

export function fetchLiveEvidence({ fetchImpl = globalThis.fetch, runId, taskId, history = false, historySource, offset = 0, generation, artifactIndex, stream, refresh = false, recent = false } = {}) {
  const query = new URLSearchParams()
  for (const [key,value] of Object.entries({run_id:runId,task_id:taskId,recent:recent ? '1' : null,artifact_index:artifactIndex == null ? null : String(artifactIndex),stream,history_source:historySource,history:history ? '1' : null,offset:offset || null,generation,refresh:refresh ? '1' : null})) if (value) query.set(key,String(value))
  return fetchLive('/api/live/evidence' + (query.size ? '?' + query : ''), fetchImpl)
}

async function postControl(path, body, fetchImpl) {
  let response
  try {
    response = await fetchImpl(path, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      cache: 'no-store',
      body: JSON.stringify(body),
    })
  } catch {
    throw new Error('现场控制请求失败')
  }

  if (response.status === 409) {
    throw new Error('已有任务正在执行，请等待完成')
  }
  if (response.status === 422) {
    throw new Error('控制请求无效')
  }
  if (!response.ok) {
    throw new Error('现场控制请求失败')
  }
  return response.json()
}

export function startRuntime({ fetchImpl = globalThis.fetch } = {}) {
  return postControl('/api/live/runtime/start', {}, fetchImpl)
}

export function stopRuntime({ fetchImpl = globalThis.fetch } = {}) {
  return postControl('/api/live/runtime/stop', {}, fetchImpl)
}

export function resetLiveSession({ fetchImpl = globalThis.fetch } = {}) {
  return postControl('/api/live/reset', {}, fetchImpl)
}

export function runLiveAction(
  action,
  { fetchImpl = globalThis.fetch } = {},
) {
  if (!RUN_ACTIONS.has(action)) {
    return Promise.reject(new Error('不支持的现场动作'))
  }
  return postControl('/api/live/run', { action }, fetchImpl)
}

export function selectLiveSession(runId, {fetchImpl = globalThis.fetch} = {}) {
  return postControl('/api/live/session', {run_id:runId}, fetchImpl)
}
