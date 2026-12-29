import { copyFile, mkdir, readFile, rm } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const WEB_FILES = Object.freeze([
  'index.html',
  'src/main.mjs',
  'src/api.mjs',
  'src/submission.mjs',
  'src/app-state.mjs',
  'src/render.mjs',
  'src/styles.css',
])

const scriptRoot = path.dirname(fileURLToPath(import.meta.url))
const uiRoot = path.dirname(scriptRoot)
const distRoot = path.resolve(uiRoot, 'dist')
const externalBoundary = /(?:https?:)?\/\/(?=[^\s"'\`<>()])/i
const inlineHandler = /\son[a-z]+\s*=/i
const unsafeRuntime = (
  /\beval\s*\(|\bFunction\s*\(|innerHTML\s*\+=|localStorage|WebSocket|EventSource/
)
const scriptAttribute = (
  /\s*([^\s"'=<>\`]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\`]+)))?/gy
)

function assertSourceIntegrity(relativePath, source) {
  if (externalBoundary.test(source)) {
    throw new Error(`External URL is not allowed in ${relativePath}`)
  }
  if (inlineHandler.test(source)) {
    throw new Error(`Inline event handlers are not allowed in ${relativePath}`)
  }
  if (relativePath.endsWith('.mjs') && unsafeRuntime.test(source)) {
    throw new Error(`Unsafe runtime boundary is not allowed in ${relativePath}`)
  }
}

function assertIndexEntry(source) {
  const scriptOpenings = [...source.matchAll(/<script\b/gi)]
  const scripts = [...source.matchAll(
    /<script\b([^>]*)>([\s\S]*?)<\/script>/gi,
  )]
  if (scriptOpenings.length !== 1 || scripts.length !== 1) {
    throw new Error('index.html must contain exactly one script entry')
  }

  const [, attributes, body] = scripts[0]
  const parsed = new Map()
  let cursor = 0
  while (cursor < attributes.length) {
    if (/^\s*$/.test(attributes.slice(cursor))) {
      break
    }

    scriptAttribute.lastIndex = cursor
    const match = scriptAttribute.exec(attributes)
    if (!match) {
      throw new Error('index.html script entry has malformed attributes')
    }

    const name = match[1].toLowerCase()
    const value = match[2] ?? match[3] ?? match[4] ?? null
    if (!['src', 'type'].includes(name) || value === null) {
      throw new Error('index.html script entry has an unsupported attribute')
    }
    if (parsed.has(name)) {
      throw new Error(`index.html script entry has duplicate ${name} attribute`)
    }
    parsed.set(name, value)
    cursor = scriptAttribute.lastIndex
  }

  if (parsed.get('type') !== 'module') {
    throw new Error('index.html script entry must be a module')
  }
  if (parsed.get('src') !== '/src/main.mjs') {
    throw new Error('index.html script entry must use only /src/main.mjs')
  }
  if (body.trim() !== '') {
    throw new Error('Inline script content is not allowed in index.html')
  }
}

if (
  path.basename(distRoot) !== 'dist'
  || path.basename(path.dirname(distRoot)) !== 'ui'
) {
  throw new Error('Refusing to replace an unexpected build directory')
}

await rm(distRoot, { recursive: true, force: true })
await mkdir(distRoot, { recursive: true })

let builtIndex = null
for (const relativePath of WEB_FILES) {
  const sourcePath = path.join(uiRoot, relativePath)
  const destinationPath = path.join(distRoot, relativePath)

  await mkdir(path.dirname(destinationPath), { recursive: true })
  await copyFile(sourcePath, destinationPath)
  const builtSource = await readFile(destinationPath, 'utf8')
  assertSourceIntegrity(relativePath, builtSource)
  if (relativePath === 'index.html') {
    builtIndex = builtSource
  }
}

assertIndexEntry(builtIndex)
console.log(`Copied ${WEB_FILES.length} web files.`)
