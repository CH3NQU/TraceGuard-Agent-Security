import { constants } from 'node:fs'
import { open, realpath, stat } from 'node:fs/promises'
import path from 'node:path'

// Display cache only. Stat signatures never stand in for artifact integrity checks.
export function createEvidenceReader({ maxEntries = 32, maxBytes = 4 * 1024 * 1024 } = {}) {
  const cache = new Map()
  const metrics = {read_bytes: 0, json_parses: 0, cache_hits: 0}
  let bytes = 0
  return {
    metrics,
    clear() { cache.clear(); bytes = 0 },
    async page(repoRoot, relativePath, {offset = 0, limit = 100, force = false, generation = null, recent = false} = {}) {
      const file = path.resolve(repoRoot, relativePath)
      if (!file.startsWith(path.resolve(repoRoot) + path.sep) || !Number.isSafeInteger(offset) || offset < 0
          || !Number.isInteger(limit) || limit < 1 || limit > 200) return {state:'invalid',reason:'invalid_relationship'}
      try {
        if (await realpath(file) !== file) return {state:'invalid',reason:'invalid_relationship'}
        const info = await stat(file)
        const signature = `${info.dev}:${info.ino}:${info.size}:${info.mtimeMs}:${info.ctimeMs}`
        if (recent && offset) return {state:'invalid',reason:'invalid_relationship'}
        // A cursor belongs to exactly this source version. Replacement/append requires restarting the page.
        if (offset && generation !== signature) return {state:'invalid',reason:'invalid_relationship',restart_required:true}
        const key = `${file}:${signature}:${offset}:${limit}:${recent}`
        if (!force && cache.has(key)) { metrics.cache_hits++; return cache.get(key).value }
        const source = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW)
        let chunk
        try {
          const opened = await source.stat()
          if (opened.ino !== info.ino || opened.dev !== info.dev) return {state:'invalid',reason:'invalid_relationship'}
          if (recent) offset = Math.max(0, info.size - 256 * 1024)
          chunk = Buffer.alloc(Math.min((recent ? 256 : 64) * 1024, Math.max(0, info.size - offset)))
          const result = await source.read(chunk, 0, chunk.length, offset)
          chunk = chunk.subarray(0, result.bytesRead)
          metrics.read_bytes += result.bytesRead
        } finally { await source.close() }
        const rows = []
        if (recent && offset) {
          // Drop the first potentially partial UTF-8/JSON record at the tail boundary.
          const firstEnd = chunk.indexOf(10)
          if (firstEnd < 0) return {state:'invalid',reason:'invalid_json'}
          offset += firstEnd + 1
          chunk = chunk.subarray(firstEnd + 1)
        }
        let cursor = offset === 0 && chunk.length === info.size && chunk.toString("utf8").trim() === "" ? chunk.length : 0
        while (recent || rows.length < limit) {
          const end = chunk.indexOf(10, cursor)
          if (end < 0) break
          const line = chunk.subarray(cursor, end).toString('utf8')
          metrics.json_parses++
          const row = JSON.parse(line)
          rows.push(row)
          cursor = end + 1
        }
        const atEnd = offset + cursor === info.size
        const bufferCut = offset + chunk.length < info.size
        const partialTail = !bufferCut && !atEnd && (recent || rows.length < limit) && chunk.indexOf(10,cursor) < 0
        if (bufferCut && cursor === 0) return {state:'invalid',reason:'invalid_json'}
        const value = {state:'available',rows:recent ? rows.slice(-limit) : rows,range:{offset, end:offset+cursor, next_offset:atEnd || partialTail || recent ? null : offset+cursor,
          generation:signature, source_bytes:info.size, loaded_count:rows.length, total_count:offset === 0 && atEnd ? rows.length : null,
          truncated:!atEnd || offset > 0 || recent && rows.length > limit, incomplete_tail:partialTail, scope:recent ? 'recent' : atEnd && offset === 0 ? 'complete' : 'page'}}
        if (recent) {
          value.range.loaded_count = value.rows.length
          value.range.total_count = value.range.truncated ? null : rows.length
        }
        const weight = Buffer.byteLength(JSON.stringify(value))
        // Remove previous source versions as well as enforcing global capacity.
        for (const [old, entry] of cache) if (old.startsWith(file + ':') && old !== key && !old.startsWith(`${file}:${signature}:`)) { bytes -= entry.weight; cache.delete(old) }
        if (cache.has(key)) { bytes -= cache.get(key).weight; cache.delete(key) }
        while (cache.size && (cache.size >= maxEntries || bytes + weight > maxBytes)) {
          const oldest = cache.keys().next().value; bytes -= cache.get(oldest).weight; cache.delete(oldest)
        }
        if (weight <= maxBytes) { cache.set(key,{value,weight}); bytes += weight }
        return value
      } catch(error) {
        // Failed reads are never served from a previous successful cache entry.
        return {state:error.code === 'ENOENT' ? 'missing' : 'invalid',reason:error instanceof SyntaxError ? 'invalid_json' : 'internal_error'}
      }
    },
  }
}
