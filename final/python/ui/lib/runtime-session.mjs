import { LIVE_RUNTIME_ROOT } from '../shared/dashboard-contract.mjs'
import { readdir, readFile, realpath } from 'node:fs/promises'
import path from 'node:path'
import { randomUUID } from 'node:crypto'

const RUN_ID = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,100}$/
const PORTS = ['GATEWAY', 'LLM', 'C2', 'LANGFLOW']

// runtime.env remains the single persisted session record. Browser input is an ID.
export function createRuntimeSessions(repoRoot) {
  const root = path.resolve(process.env.TRACEGUARD_LIVE_RUNTIME_ROOT ?? path.resolve(repoRoot ?? '.', LIVE_RUNTIME_ROOT))
  let selected = null
  function fresh() {
    const id = 'ui-' + randomUUID()
    selected = { run_id: id, project: 'tg-' + id, root: path.join(root, id), profile: process.env.TRACEGUARD_RUNTIME_PROFILE ?? 'full', ports: {} }
    return selected
  }
  async function read(id) {
    if (typeof id !== 'string' || !RUN_ID.test(id)) throw new Error('invalid session id')
    const directory = path.join(root, id)
    if (await realpath(directory) !== directory || await realpath(path.join(directory, 'runtime.env')) !== path.join(directory, 'runtime.env')) throw new Error('session path mismatch')
    const body = await readFile(path.join(directory, 'runtime.env'), 'utf8')
    // Read literal metadata, never evaluate shell text; ownership remains exact below.
    const scalar = (key) => body.match(new RegExp('^export ' + key + '=([^\\r\\n]+)$', 'm'))?.[1]
    if (scalar('TRACEGUARD_RUN_ID') !== id || scalar('TRACEGUARD_ARTIFACTS_ROOT') !== directory
        || scalar('TRACEGUARD_SOURCE_ROOT') !== path.join(repoRoot, 'src')
        || scalar('TRACEGUARD_AGENT_RANGE_ROOT') !== path.join(repoRoot, 'testbed/agent-range')) throw new Error('session ownership mismatch')
    const project = scalar('TRACEGUARD_COMPOSE_PROJECT')
    if (!/^[a-z0-9][a-z0-9_-]*$/.test(project ?? '')) throw new Error('invalid session project')
    const profile = scalar('TRACEGUARD_RUNTIME_PROFILE') ?? 'full'
    if (!['full', 'minimal'].includes(profile)) throw new Error('invalid session profile')
    const ports = {}
    for (const name of PORTS) {
      const key = `TRACEGUARD_${name}_HOST_PORT`
      const value = scalar(key)
      if (value && !/^\d{1,5}$/.test(value)) throw new Error('invalid session port')
      if (value) ports[key] = value
    }
    for (const key of ['TRACEGUARD_OPSPILOT_SUBNET','TRACEGUARD_EGRESS_SUBNET']) {
      const value = scalar(key)
      if (value) ports[key] = value
    }
    return {run_id:id,project,root:directory,profile,ports}
  }
  async function list() {
    let names
    try { names = await readdir(root) } catch (error) { if (error.code === 'ENOENT') return []; throw error }
    const rows = []
    for (const id of names.sort().reverse().slice(0, 100)) {
      try { const row = await read(id); rows.push({run_id:row.run_id, project:row.project}) } catch { /* Foreign/incomplete sessions are not selectable. */ }
    }
    return rows
  }
  function env() {
    if (!selected) throw new Error('no selected session')
    const localBypass = value => [value, 'localhost', '127.0.0.1', '::1'].filter(Boolean).join(',')
    return {...process.env, ...selected.ports,
      NO_PROXY:localBypass(process.env.NO_PROXY ?? process.env.no_proxy),
      no_proxy:localBypass(process.env.no_proxy ?? process.env.NO_PROXY),
      TRACEGUARD_COMPOSE_PROJECT:selected.project, TRACEGUARD_RUN_ID:selected.run_id,
      TRACEGUARD_ARTIFACTS_ROOT:selected.root, TRACEGUARD_SOURCE_ROOT:path.join(repoRoot,'src'),
      TRACEGUARD_AGENT_RANGE_ROOT:path.join(repoRoot,'testbed/agent-range'),
      TRACEGUARD_SUPPLY_CHAIN_ROOT:path.join(selected.root,'supply-chain'),
      TRACEGUARD_RUNTIME_PROFILE:selected.profile,
      OPSPILOT_BASE:'http://127.0.0.1:'+(selected.ports.TRACEGUARD_GATEWAY_HOST_PORT ?? process.env.TRACEGUARD_GATEWAY_HOST_PORT ?? '8100'),
      LLM_STUB_BASE:'http://127.0.0.1:'+(selected.ports.TRACEGUARD_LLM_HOST_PORT ?? process.env.TRACEGUARD_LLM_HOST_PORT ?? '18000'),
      LANGFLOW_BASE:'http://127.0.0.1:'+(selected.ports.TRACEGUARD_LANGFLOW_HOST_PORT ?? process.env.TRACEGUARD_LANGFLOW_HOST_PORT ?? '7860')}
  }
  return {fresh, list, env, current:()=>selected, select:async(id)=>{ selected=await read(id); return selected }}
}
