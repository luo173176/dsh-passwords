/** Hash-chained, secret-free audit JSONL with cross-process append locking. */
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import path from 'node:path'
import { sha256Hex } from './crypto.js'
import { FILE_MODE } from './constants.js'
const GENESIS = '0'.repeat(64)
const clean = value => String(value).replace(/[\u0000-\u001f\u007f]/g, ' ')
async function withFileLock(filePath, fn, { timeoutMs = 3000, staleMs = 10000 } = {}) {
  const lockPath = `${filePath}.lock`, deadline = Date.now() + timeoutMs
  for (;;) {
    try { fs.mkdirSync(lockPath, { mode: 0o700 }); break } catch (err) {
      if (err.code !== 'EEXIST') throw err
      try {
        if (Date.now() - fs.statSync(lockPath).mtimeMs > staleMs) { fs.rmSync(lockPath, { recursive: true, force: true }); continue }
      } catch { continue }
      if (Date.now() > deadline) throw new Error(`passwords: audit lock busy (${lockPath})`)
      await new Promise(r => setTimeout(r, 15))
    }
  }
  try { return await fn() } finally { try { fs.rmSync(lockPath, { recursive: true, force: true }) } catch { /* best effort */ } }
}
export class AuditLog {
  constructor(filePath) {
    this.path = filePath
    this._queue = Promise.resolve()
  }
  append(event) {
    const write = this._queue.then(() => this.#appendNow(event))
    this._queue = write.then(() => undefined, () => undefined)
    return write
  }
  async #appendNow(event) {
    await fsp.mkdir(path.dirname(this.path), { recursive: true, mode: 0o700 }).catch(() => {})
    const bounded = { ...event }
    if (typeof bounded.detail === 'string') bounded.detail = clean(bounded.detail).slice(0, 2000)
    if (typeof bounded.title === 'string') bounded.title = clean(bounded.title).slice(0, 300)
    if (bounded.entryId !== undefined && bounded.entryId !== null) bounded.entryId = clean(bounded.entryId).slice(0, 300)
    if (Array.isArray(bounded.fields)) bounded.fields = bounded.fields.slice(0, 64).map(name => clean(name).slice(0, 200))
    return withFileLock(this.path, async () => {
      let prev = GENESIS
      try {
        const tail = readTailLine(this.path)
        if (tail) prev = sha256Hex(tail)
      } catch { /* new file */ }
      const record = { at: bounded.at ?? Date.now(), actor: bounded.actor, action: bounded.action, ...bounded, prev }
      delete record.hash
      record.hash = sha256Hex(JSON.stringify(record))
      await fsp.appendFile(this.path, JSON.stringify(record) + '\n', { mode: FILE_MODE })
      await fsp.chmod(this.path, FILE_MODE).catch(() => {})
      return record
    })
  }
  async verify() {
    let raw
    try { raw = await fsp.readFile(this.path, 'utf8') } catch (err) {
      if (err.code === 'ENOENT') return { valid: true, count: 0 }
      throw err
    }
    const lines = raw.split('\n').filter(Boolean)
    let prev = GENESIS
    for (let i = 0; i < lines.length; i++) {
      let rec
      try { rec = JSON.parse(lines[i]) } catch { return { valid: false, count: i, brokenAt: i } }
      if (rec.prev !== prev || sha256Hex(JSON.stringify({ ...rec, hash: undefined })) !== rec.hash) return { valid: false, count: i, brokenAt: i }
      prev = sha256Hex(lines[i])
    }
    return { valid: true, count: lines.length }
  }
  async recent(limit = 20) {
    let raw
    try { raw = await fsp.readFile(this.path, 'utf8') } catch { return [] }
    return raw.split('\n').filter(Boolean).slice(-limit).reverse().map(l => { try { return JSON.parse(l) } catch { return null } }).filter(Boolean)
  }
}
function readTailLine(filePath) {
  const fd = fs.openSync(filePath, 'r')
  try {
    const size = fs.fstatSync(fd).size
    if (!size) return null
    const chunk = Math.min(size, 64 * 1024), buf = Buffer.alloc(chunk)
    fs.readSync(fd, buf, 0, chunk, size - chunk)
    const lines = buf.toString('utf8').split('\n').filter(Boolean)
    return lines.at(-1) ?? null
  } finally { fs.closeSync(fd) }
}