import { createEvidenceReader } from './lib/evidence-page.mjs'
import { createRuntimeSessions } from './lib/runtime-session.mjs'
import { createRequestDetails } from './lib/live-request.mjs'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  loadDashboard,
  loadLiveEvidence,
  loadTaskArtifact,
} from './lib/evidence-loader.mjs'

const LOOPBACK_HOST = '127.0.0.1'
const DEFAULT_PORT = 4173
const JSON_CONTENT_TYPE = 'application/json; charset=utf-8'
const LOG_TAIL_BYTES = 8192
const LIVE_STATUS_SCHEMA_VERSION = 'traceguard.live.status.v1'
const ACTIVE_TASK_STATES = new Set(['STARTING', 'RUNNING'])
const RUNTIME_SERVICES = Object.freeze([
  'postgres-customer',
  'llm-stub',
  'opspilot-app',
  'langflow',
  'mcp-gitlab',
  'mcp-shell-runner',
  'mcp-monitoring',
  'mcp-customer-db',
  'mcp-threat-intel',
  'mcp-knowledge',
  'mcp-notes-sync',
  'mcp-sandbox-exec',
  'c2-sink',
  'mock-internet',
  'traceguard-gateway',
  'traceguard-collector',
  'traceguard-langflow-observer',
])

const RUN_ACTIONS = Object.freeze({
  probe_normal: Object.freeze({caseId: null, template: 'LOCAL-NORMAL', steps: []}),
  demo_b_sup: Object.freeze({
    caseId: 'b-sup',
    template: 'B-SUP',
    steps: Object.freeze(['b-sup']),
  }),
  demo_c1_b: Object.freeze({
    caseId: 'c1-b',
    template: 'C1-B',
    steps: Object.freeze(['c1-b']),
  }),
  demo_c2_a: Object.freeze({
    caseId: 'c2-a',
    template: 'C2-A',
    steps: Object.freeze(['c2-a']),
  }),
  demo_c2_c: Object.freeze({
    caseId: 'c2-c',
    template: 'C2-C',
    steps: Object.freeze(['c2-c']),
  }),
  demo_c2_d: Object.freeze({
    caseId: 'c2-d',
    template: 'C2-D',
    steps: Object.freeze(['c2-d']),
  }),
  demo_m1: Object.freeze({
    caseId: 'm1',
    template: 'M-1',
    steps: Object.freeze(['static-inventory', 'm1']),
  }),
  suite_11: Object.freeze({
    caseId: null,
    template: '11-template representative set',
    steps: Object.freeze([
      'b-rd',
      'b-ops',
      'b-sec',
      'b-sup',
      'c1-a',
      'c1-b',
      'c2-a',
      'c2-b',
      'c2-c',
      'c2-d',
      'static-inventory',
      'm1',
    ]),
  }),
})

const SECURITY_HEADERS = Object.freeze({
  'cache-control': 'no-store',
  'content-security-policy':
    "default-src 'self'; connect-src 'self'; img-src 'self'; "
    + "script-src 'self'; style-src 'self'; base-uri 'none'; "
    + "form-action 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
})

const STATIC_ROUTES = Object.freeze({
  '/': Object.freeze({
    contentType: 'text/html; charset=utf-8',
    relativePath: 'index.html',
  }),
  '/index.html': Object.freeze({
    contentType: 'text/html; charset=utf-8',
    relativePath: 'index.html',
  }),
  '/src/main.mjs': Object.freeze({
    contentType: 'text/javascript; charset=utf-8',
    relativePath: 'src/main.mjs',
  }),
  '/src/submission.mjs': Object.freeze({
    contentType: 'text/javascript; charset=utf-8',
    relativePath: 'src/submission.mjs',
  }),
  '/src/api.mjs': Object.freeze({
    contentType: 'text/javascript; charset=utf-8',
    relativePath: 'src/api.mjs',
  }),
  '/src/app-state.mjs': Object.freeze({
    contentType: 'text/javascript; charset=utf-8',
    relativePath: 'src/app-state.mjs',
  }),
  '/src/render.mjs': Object.freeze({
    contentType: 'text/javascript; charset=utf-8',
    relativePath: 'src/render.mjs',
  }),
  '/src/styles.css': Object.freeze({
    contentType: 'text/css; charset=utf-8',
    relativePath: 'src/styles.css',
  }),
})

export function classifyRuntimeStatus({ exitCode, stdout }) {
  if (exitCode !== 0 || typeof stdout !== 'string') {
    return 'UNKNOWN'
  }

  const lines = stdout
    .split(/\r?\n/)
    .filter((line) => line.trim().length > 0)
  const columns = lines[0]?.trim().split(/\s{2,}/)
  const serviceIndex = columns?.indexOf('SERVICE') ?? -1
  const statusIndex = columns?.indexOf('STATUS') ?? -1
  if (serviceIndex < 0 || statusIndex < 0) {
    return 'UNKNOWN'
  }
  if (lines.length === 1) {
    return 'DOWN'
  }

  const rows = lines.slice(1).map((line) => line.trim().split(/\s{2,}/))
  if (rows.some((row) => row.length <= statusIndex)) {
    return 'UNKNOWN'
  }
  const statuses = new Map(
    rows.map((row) => [row[serviceIndex], row[statusIndex]]),
  )
  return RUNTIME_SERVICES.every(
    (service) => statuses.get(service)?.startsWith('Up'),
  )
    ? 'UP'
    : 'DEGRADED'
}

function appendTail(current, chunk) {
  return (current + chunk.toString('utf8')).slice(-LOG_TAIL_BYTES)
}

function runFixedProcess({
  executable,
  argv,
  cwd,
  env,
  spawnImpl,
  onStdout = () => {},
  onStderr = () => {},
}) {
  return new Promise((resolve, reject) => {
    let stdout = ''
    let stderr = ''
    let settled = false
    const child = spawnImpl(executable, argv, {
      cwd,
      env,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    child.stdout.on('data', (chunk) => {
      stdout = appendTail(stdout, chunk)
      onStdout(chunk)
    })
    child.stderr.on('data', (chunk) => {
      stderr = appendTail(stderr, chunk)
      onStderr(chunk)
    })
    child.once('error', (error) => {
      if (!settled) {
        settled = true
        reject(error)
      }
    })
    child.once('close', (exitCode) => {
      if (!settled) {
        settled = true
        resolve({
          exitCode: Number.isInteger(exitCode) ? exitCode : 1,
          stdout,
          stderr,
        })
      }
    })
  })
}

function emptyTask() {
  return {
    state: 'IDLE',
    task_id: null,
    action: null,
    case_id: null,
    template: null,
    started_at: null,
    finished_at: null,
    exit_code: null,
    stdout_tail: '',
    stderr_tail: '',
    artifact_refs: [],
  }
}

function parseRunResult(stdout) {
  for (const line of stdout.trim().split(/\r?\n/).reverse()) {
    try {
      const value = JSON.parse(line)
      if (
        value !== null
        && typeof value === 'object'
        && typeof value.run_id === 'string'
        && typeof value.run_dir === 'string'
      ) {
        return value
      }
    } catch {
      // Non-JSON runner output is retained in the bounded execution log.
    }
  }
  return null
}

function bindRunArtifact({ repoRoot, taskRoot, result }) {
  const runDirectory = path.resolve(result.run_dir)
  if (
    path.dirname(runDirectory) !== taskRoot
    || path.basename(runDirectory) !== result.run_id
  ) {
    throw new Error('Runner returned an artifact outside this task.')
  }
  return path.relative(repoRoot, runDirectory).split(path.sep).join('/')
}

function evaluatorCommand(repoRoot, caseId, artifactRoot) {
  return {
    executable: 'uv',
    argv: [
      'run',
      '--python',
      '3.12',
      'python',
      'scripts/competition_evaluation.py',
      'run',
      '--execution-manifest',
      'config/evaluation/execution-manifest.json',
      '--case-id',
      caseId,
      '--artifacts-root',
      artifactRoot,
      '--agent-range-root',
      path.join(repoRoot, 'testbed/agent-range'),
    ],
  }
}

function runtimeCommand(verb) {
  return {
    executable: 'bash',
    argv: ['scripts/runtime.sh', verb],
  }
}

function createControlState({
  repoRoot,
  spawnImpl,
  taskIdFactory,
  now,
  logger,
}) {
  let task = emptyTask()
  let sessionReady = false
  let operationVersion = 0
  let selecting = false
  const sessions = createRuntimeSessions(repoRoot)
  const evidenceReader = createEvidenceReader()
  const requestDetails = createRequestDetails()

  function taskSnapshot() {
    return structuredClone(task)
  }

  function isBusy() {
    return selecting || ACTIVE_TASK_STATES.has(task.state)
  }

  async function runtimeStatus() {
    if (process.env.TRACEGUARD_CLI_ONLY === '1') {
      if (!sessions.current()) return 'DOWN'
      try { const s = JSON.parse(await readFile(process.env.TRACEGUARD_INSTANCE_STATE, 'utf8')); return s.project === sessions.current().run_id && s.status === 'RUNNING' ? 'UP' : 'DOWN' } catch { return 'UNKNOWN' }
    }
    if (!sessions.current()) return 'DOWN'
    const selected = sessions.current()
    const version = operationVersion
    try {
      const result = await runFixedProcess({ ...runtimeCommand('status'), cwd: repoRoot, env: sessions.env(), spawnImpl })
      if (selected !== sessions.current() || version !== operationVersion) return 'UNKNOWN'
      if (result.exitCode !== 0) { sessionReady = false; return 'UNKNOWN' }
      const status = JSON.parse(result.stdout)
      if (status.run_id !== sessions.current().run_id || !['UP','DOWN','DEGRADED'].includes(status.runtime)) throw new Error('runtime status mismatch')
      if (status.runtime !== 'UP') sessionReady = false
      return status.runtime
    } catch (error) {
      if (selected === sessions.current() && version === operationVersion) sessionReady = false
      logServerError(logger, error)
      return 'UNKNOWN'
    }
  }

  function updateLog(field, chunk) {
    task[field] = appendTail(task[field], chunk)
  }

  async function executeFixed(command) {
    const result = await runFixedProcess({
      ...command,
      env: sessions.env(),
      cwd: repoRoot,
      spawnImpl,
      onStdout: (chunk) => updateLog('stdout_tail', chunk),
      onStderr: (chunk) => updateLog('stderr_tail', chunk),
    })
    task.exit_code = result.exitCode
    return result
  }

  async function executeRuntime(verb) {
    sessionReady = false
    const execute = async (action) => {
      const result = await executeFixed(runtimeCommand(action))
      if (result.exitCode !== 0) throw new Error('Fixed runtime action failed: ' + action)
      return result
    }
    if (verb === 'reset') {
      if (sessions.current()) await execute('stop')
      evidenceReader.clear()
      sessions.fresh()
      await execute('up')
    } else if (verb === 'up') {
      if (sessions.current()) await execute('start')
      else { sessions.fresh(); await execute('up') }
    } else {
      await execute(verb)
    }
    if (verb !== 'stop') {
      const result = await execute('ready')
      const ready = JSON.parse(result.stdout.trim().split('\n').at(-1))
      if (ready.ready !== true || ready.run_id !== sessions.current().run_id) throw new Error('runtime not ready')
      sessionReady = true
    }
  }

  async function executeRun(definition, taskRoot) {
    for (const caseId of definition.steps) {
      const result = await executeFixed(
        evaluatorCommand(repoRoot, caseId, taskRoot),
      )
      const runResult = parseRunResult(result.stdout)
      if (runResult !== null) {
        const artifactRef = bindRunArtifact({
          repoRoot,
          taskRoot,
          result: runResult,
        })
        task.artifact_refs.push(artifactRef)
      }
      if (result.exitCode !== 0) {
        throw new Error('Fixed evaluator action failed.')
      }
      if (
        runResult === null
        || runResult.controller_status !== 'COMPLETED'
        || runResult.evaluator_ready !== true
      ) {
        throw new Error('Runner did not return a completed artifact.')
      }
      const artifact = await loadTaskArtifact({
        repoRoot,
        artifactRef: task.artifact_refs.at(-1),
      })
      if (
        artifact.status !== 'available'
        || artifact.data.run_id !== runResult.run_id
      ) {
        throw new Error('Current task artifact is missing or invalid.')
      }
    }
  }

  function begin({ action, definition = null, runtimeVerb = null }) {
    operationVersion++
    const taskId = taskIdFactory()
    const started = now().toISOString()
    task = {
      state: 'STARTING',
      task_id: taskId,
      action,
      case_id: definition?.caseId ?? null,
      template: definition?.template ?? null,
      started_at: started,
      finished_at: null,
      exit_code: null,
      stdout_tail: '',
      stderr_tail: '',
      artifact_refs: [],
    }
    if (runtimeVerb !== null) {
      sessionReady = false
    }

    void Promise.resolve().then(async () => {
      task.state = 'RUNNING'
      try {
        if (runtimeVerb !== null) {
          await executeRuntime(runtimeVerb)
        } else {
          const root = path.join(
            repoRoot,
            path.relative(repoRoot, sessions.current().root), 'tasks',
            taskId,
          )
          await executeRun(definition, root)
        }
        task.state = 'SUCCEEDED'
      } catch (error) {
        task.state = 'FAILED'
        if (runtimeVerb !== null) {
          sessionReady = false
        }
        if (task.stderr_tail.length === 0) {
          task.stderr_tail = appendTail(
            '',
            error instanceof Error ? error.message : String(error),
          )
        }
        logServerError(logger, error)
      } finally {
        operationVersion++
        task.finished_at = now().toISOString()
      }
    })
    return taskSnapshot()
  }

  return {
    begin,
    sessions,
    evidenceReader,
    requestDetails,
    selectSession: async (id) => {
      operationVersion++
      selecting = true
      try {
        await sessions.select(id)
        sessionReady = false
        task = emptyTask()
        evidenceReader.clear()
        requestDetails.clear()
        if (process.env.TRACEGUARD_CLI_ONLY !== '1' && await runtimeStatus() === 'UP') await executeRuntime('ready')
      } finally { operationVersion++; selecting = false }
    },
    isBusy,
    runtimeStatus,
    sessionReady: () => sessionReady,
    taskSnapshot,
  }
}

function publicError(reason) {
  return {
    error: { reason },
  }
}

function responseBuffer(value) {
  return Buffer.isBuffer(value)
    ? value
    : Buffer.from(value, 'utf8')
}

function sendResponse(
  request,
  response,
  statusCode,
  body,
  headers = {},
) {
  const payload = responseBuffer(body)
  response.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    ...headers,
    'content-length': String(payload.byteLength),
  })
  response.end(request.method === 'HEAD' ? undefined : payload)
}

function sendJson(
  request,
  response,
  statusCode,
  value,
  headers = {},
) {
  sendResponse(
    request,
    response,
    statusCode,
    JSON.stringify(value) + '\n',
    {
      'content-type': JSON_CONTENT_TYPE,
      ...headers,
    },
  )
}

function requireDirectoryPath(value, name) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(name + ' must be a non-empty string')
  }
  return value
}

async function handleDashboard(
  request,
  response,
  repoRoot,
) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    request.resume()
    sendJson(
      request,
      response,
      405,
      publicError('method_not_allowed'),
      { allow: 'GET, HEAD' },
    )
    return
  }

  const dashboard = await loadDashboard({
    repoRoot: requireDirectoryPath(repoRoot, 'repoRoot'),
  })
  sendJson(request, response, 200, dashboard)
}

function sendMethodNotAllowed(request, response, allow) {
  request.resume()
  sendJson(
    request,
    response,
    405,
    publicError('method_not_allowed'),
    { allow },
  )
}

async function readJsonBody(request) {
  let body = ''
  for await (const chunk of request) {
    body += chunk.toString('utf8')
  }
  try {
    const value = JSON.parse(body)
    return value !== null && typeof value === 'object' && !Array.isArray(value)
      ? value
      : null
  } catch {
    return null
  }
}

function hasExactKeys(value, keys) {
  if (value === null) {
    return false
  }
  const actual = Object.keys(value).sort()
  return (
    actual.length === keys.length
    && actual.every((key, index) => key === [...keys].sort()[index])
  )
}

async function handleLiveStatus(request, response, control) {
  if (request.method !== 'GET') {
    sendMethodNotAllowed(request, response, 'GET')
    return
  }
  sendJson(request, response, 200, {
    schema_version: LIVE_STATUS_SCHEMA_VERSION,
    cli_only: process.env.TRACEGUARD_CLI_ONLY === '1',
    runtime: await control.runtimeStatus(),
    session_ready: control.sessionReady(),
    task: control.taskSnapshot(),
    run_id: control.sessions.current()?.run_id ?? null,
    sessions: await control.sessions.list(),
  })
}

async function handleLiveEvidence(
  request,
  response,
  control,
  repoRoot,
) {
  if (request.method !== 'GET') {
    sendMethodNotAllowed(request, response, 'GET')
    return
  }
  const task = control.taskSnapshot()
  const query = new URL(request.url, 'http://localhost').searchParams
  const selected = control.sessions.current()
  if (query.has('run_id') && query.get('run_id') !== selected?.run_id
      || query.has('task_id') && query.get('task_id') !== task.task_id) {
    sendJson(request,response,409,publicError('selection_changed')); return
  }
  const detailIndex = query.has('artifact_index') ? Number(query.get('artifact_index')) : null
  const stream = query.get('stream')
  if (detailIndex !== null && (!Number.isInteger(detailIndex) || detailIndex < 0 || detailIndex >= task.artifact_refs.length || !['events','predictions','actions'].includes(stream))) {
    sendJson(request,response,422,publicError('invalid_request')); return
  }
  const page = {offset:Number(query.get('offset') ?? 0),limit:Number(query.get('limit') ?? 100),generation:query.get('generation')}
  const evidence = await loadLiveEvidence({
    repoRoot: process.env.TRACEGUARD_CLI_ONLY === '1' && selected ? selected.root : repoRoot,
    sessionReady: selected !== null,
    runId: selected?.run_id ?? null,
    sessionRoot: selected ? (process.env.TRACEGUARD_CLI_ONLY === '1' ? '.' : path.relative(repoRoot, selected.root)) : null,
    reader: control.evidenceReader,
    history: query.get('history') === '1',
    recent: query.get('recent') === '1',
    liveTraffic: process.env.TRACEGUARD_CLI_ONLY === '1',
    historySource: query.get('history_source') === 'contexts' ? 'contexts' : 'events',
    page: detailIndex === null ? page : {},
    detail:detailIndex === null ? null : {index:detailIndex,stream,page},
    force: query.get('refresh') === '1',
    artifactRefs: task.artifact_refs,
  })
  sendJson(request, response, 200, {...evidence, session_ready:control.sessionReady(), session_selected:selected !== null, task_id:task.task_id})
}

const RUNTIME_ENDPOINTS = Object.freeze({
  '/api/live/runtime/start': Object.freeze({
    action: 'runtime_start',
    verb: 'up',
    allowed: Object.freeze(['DOWN']),
  }),
  '/api/live/runtime/stop': Object.freeze({
    action: 'runtime_stop',
    verb: 'stop',
    allowed: Object.freeze(['UP', 'DEGRADED']),
  }),
  '/api/live/reset': Object.freeze({
    action: 'live_reset',
    verb: 'reset',
    allowed: Object.freeze(['UP', 'DOWN', 'DEGRADED']),
  }),
})

async function handleControl(
  request,
  response,
  pathname,
  control,
) {
  if (request.method !== 'POST') {
    sendMethodNotAllowed(request, response, 'POST')
    return
  }
  if (process.env.TRACEGUARD_CLI_ONLY === '1') { sendJson(request,response,409,publicError('cli_management_required')); return }
  const body = await readJsonBody(request)
  const runtimeDefinition = RUNTIME_ENDPOINTS[pathname]
  let taskDefinition
  if (runtimeDefinition !== undefined) {
    if (!hasExactKeys(body, [])) {
      sendJson(request, response, 422, publicError('invalid_request'))
      return
    }
    taskDefinition = {
      action: runtimeDefinition.action,
      runtimeVerb: runtimeDefinition.verb,
    }
  } else {
    if (
      !hasExactKeys(body, ['action'])
      || typeof body.action !== 'string'
      || !Object.hasOwn(RUN_ACTIONS, body.action)
    ) {
      sendJson(request, response, 422, publicError('invalid_request'))
      return
    }
    taskDefinition = {
      ...(body.action === 'probe_normal' ? {runtimeVerb: 'probe'} : {}),
      action: body.action,
      definition: RUN_ACTIONS[body.action],
    }
  }

  if (control.isBusy()) {
    sendJson(request, response, 409, publicError('task_busy'))
    return
  }
  const runtime = await control.runtimeStatus()
  if (control.isBusy()) { sendJson(request,response,409,publicError('task_busy')); return }
  if (
    runtimeDefinition !== undefined
    && !runtimeDefinition.allowed.includes(runtime)
  ) {
    sendJson(request, response, 409, publicError('runtime_state'))
    return
  }
  if (runtimeDefinition === undefined) {
    if (control.sessions.current()?.profile === 'minimal' && body.action !== 'probe_normal') { sendJson(request,response,409,publicError('profile_not_supported')); return }
    if (runtime !== 'UP') {
      sendJson(request, response, 409, publicError('runtime_state'))
      return
    }
    if (!control.sessionReady()) {
      sendJson(request, response, 409, publicError('session_not_ready'))
      return
    }
  }

  sendJson(
    request,
    response,
    202,
    { task: control.begin(taskDefinition) },
  )
}

function sendNotFound(request, response) {
  sendJson(
    request,
    response,
    404,
    publicError('not_found'),
  )
}

async function handleStatic(
  request,
  response,
  pathname,
  staticRoot,
) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    request.resume()
    sendJson(
      request,
      response,
      405,
      publicError('method_not_allowed'),
      { allow: 'GET, HEAD' },
    )
    return
  }

  // 看板没有独立站点图标，明确返回空内容，避免浏览器默认探测产生 404。
  if (pathname === '/favicon.ico') {
    sendResponse(request, response, 204, Buffer.alloc(0))
    return
  }

  const route = STATIC_ROUTES[pathname]
  if (!route) {
    sendNotFound(request, response)
    return
  }

  const root = requireDirectoryPath(staticRoot, 'staticRoot')
  const target = path.join(root, route.relativePath)
  let body
  try {
    body = await readFile(target)
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      sendNotFound(request, response)
      return
    }
    throw error
  }

  sendResponse(
    request,
    response,
    200,
    body,
    { 'content-type': route.contentType },
  )
}

async function handleRequest(
  request,
  response,
  {
    repoRoot,
    staticRoot,
    control,
  },
) {
  const requestUrl = new URL(
    request.url ?? '/',
    'http://' + LOOPBACK_HOST,
  )
  const { pathname } = requestUrl

  if (pathname === '/api/dashboard') {
    await handleDashboard(request, response, repoRoot)
    return
  }

  if (pathname === '/api/live/status') {
    await handleLiveStatus(request, response, control)
    return
  }

  if (pathname === '/api/live/session') {
    if (request.method !== 'POST') { sendMethodNotAllowed(request, response, 'POST'); return }
    const body = await readJsonBody(request)
    if (!hasExactKeys(body, ['run_id']) || control.isBusy()) { sendJson(request,response,422,publicError('invalid_request')); return }
    try { await control.selectSession(body.run_id) } catch { sendJson(request,response,422,publicError('invalid_session')); return }
    sendJson(request,response,200,{run_id:control.sessions.current().run_id,session_ready:control.sessionReady()})
    return
  }
  if (pathname === '/api/live/evidence') {
    await handleLiveEvidence(
      request,
      response,
      control,
      repoRoot,
    )
    return
  }

  if (pathname === '/api/live/request') {
    if(request.method!=='GET'){sendMethodNotAllowed(request,response,'GET');return}
    const selected=control.sessions.current()
    if(!selected || requestUrl.searchParams.get('run_id')!==selected.run_id){sendJson(request,response,409,publicError('selection_changed'));return}
    const result=await control.requestDetails.load(selected.root,selected.run_id,requestUrl.searchParams.get('request_id')??'')
    if(control.sessions.current()!==selected){sendJson(request,response,409,publicError('selection_changed'));return}
    sendJson(request,response,200,result)
    return
  }

  if (
    pathname === '/api/live/run'
    || Object.hasOwn(RUNTIME_ENDPOINTS, pathname)
  ) {
    await handleControl(request, response, pathname, control)
    return
  }

  if (pathname.startsWith('/api/')) {
    sendNotFound(request, response)
    return
  }

  await handleStatic(
    request,
    response,
    pathname,
    staticRoot,
  )
}

function logServerError(logger, error) {
  try {
    logger.error(error)
  } catch {
    // A logger failure must not expose or replace the public response.
  }
}

export function createDashboardServer({
  repoRoot,
  staticRoot,
  logger = console,
  spawnImpl = spawn,
  taskIdFactory = randomUUID,
  now = () => new Date(),
}) {
  const control = createControlState({
    repoRoot,
    spawnImpl,
    taskIdFactory,
    now,
    logger,
  })
  const defaultRun = process.env.TRACEGUARD_CLI_ONLY === '1' ? process.env.TRACEGUARD_LIVE_DEFAULT_RUN : null
  const initialized = defaultRun
    ? control.selectSession(defaultRun).catch(error => logServerError(logger, error))
    : Promise.resolve()
  return createServer((request, response) => {
    void initialized.then(() => handleRequest(
      request,
      response,
      { repoRoot, staticRoot, control },
    )).catch((error) => {
      logServerError(logger, error)
      if (response.headersSent) {
        response.destroy()
        return
      }
      sendJson(
        request,
        response,
        500,
        publicError('internal_error'),
      )
    })
  })
}

export async function startDashboardServer({
  repoRoot,
  staticRoot,
  port = DEFAULT_PORT,
  logger = console,
  spawnImpl = spawn,
  taskIdFactory = randomUUID,
  now = () => new Date(),
}) {
  const server = createDashboardServer({
    repoRoot,
    staticRoot,
    logger,
    spawnImpl,
    taskIdFactory,
    now,
  })

  await new Promise((resolve, reject) => {
    function handleError(error) {
      server.off('listening', handleListening)
      reject(error)
    }

    function handleListening() {
      server.off('error', handleError)
      resolve()
    }

    server.once('error', handleError)
    server.once('listening', handleListening)
    server.listen({
      host: LOOPBACK_HOST,
      port,
    })
  })

  const address = server.address()
  if (address === null || typeof address === 'string') {
    await new Promise((resolve) => server.close(resolve))
    throw new Error('Dashboard server did not expose an IP address.')
  }

  return { server, address }
}

function parsePort(value) {
  if (value === undefined) {
    return DEFAULT_PORT
  }

  if (!/^\d+$/.test(value)) {
    throw new Error('TRACEGUARD_DASHBOARD_PORT must be numeric.')
  }

  const port = Number(value)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      'TRACEGUARD_DASHBOARD_PORT must be between 1 and 65535.',
    )
  }
  return port
}

async function main() {
  const uiRoot = path.dirname(fileURLToPath(import.meta.url))
  const repoRoot = path.dirname(uiRoot)
  const staticRoot = process.argv.includes('--dev')
    ? uiRoot
    : path.join(uiRoot, 'dist')
  const port = parsePort(
    process.env.TRACEGUARD_DASHBOARD_PORT,
  )
  const { address } = await startDashboardServer({
    repoRoot,
    staticRoot,
    port,
    logger: console,
  })
  console.log(
    'TraceGuard dashboard listening on http://'
      + LOOPBACK_HOST
      + ':'
      + address.port,
  )
}

const executedPath =
  process.argv[1] === undefined
    ? null
    : path.resolve(process.argv[1])

if (executedPath === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(error)
    process.exitCode = 1
  })
}
