/** Operator policy for model access and plaintext reveal. */
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { FILE_MODE } from './constants.js'
export const ACCESS_MODES = ['sealed', 'readonly', 'write', 'edit']
export const REVEAL_MODES = ['deny', 'ask', 'allow']
export const DEFAULT_POLICY = Object.freeze({
  version: 1, accessMode: 'readonly', autoCapture: false, revealRequiresConfirm: true,
  totpViaModel: false, envExport: true, modelReveal: 'ask',
})
export function normalise(raw) {
  const p = raw && typeof raw === 'object' ? raw : {}
  return {
    version: 1,
    accessMode: ACCESS_MODES.includes(p.accessMode) ? p.accessMode : DEFAULT_POLICY.accessMode,
    autoCapture: typeof p.autoCapture === 'boolean' ? p.autoCapture : false,
    revealRequiresConfirm: p.revealRequiresConfirm !== false,
    totpViaModel: p.totpViaModel === true,
    envExport: p.envExport !== false,
    modelReveal: REVEAL_MODES.includes(p.modelReveal) ? p.modelReveal : DEFAULT_POLICY.modelReveal,
  }
}
export class PolicyStore {
  constructor(filePath) {
    this.path = filePath
    this.cache = { ...DEFAULT_POLICY }
    this._queue = Promise.resolve()
  }
  load() {
    try {
      this.cache = normalise(JSON.parse(fs.readFileSync(this.path, 'utf8')))
      this.lastError = undefined
    } catch (err) {
      if (err.code === 'ENOENT') this.cache = { ...DEFAULT_POLICY }
      else {
        this.lastError = err
        // A damaged policy must not silently loosen sealed/deny permissions.
        this.cache = { ...DEFAULT_POLICY, accessMode: 'sealed', modelReveal: 'deny', totpViaModel: false, envExport: false }
      }
    }
    return this.cache
  }
  get() { return this.cache }
  set(patch) {
    const write = this._queue.then(() => this.#setNow(patch))
    this._queue = write.then(() => undefined, () => undefined)
    return write
  }
  async #setNow(patch) {
    const next = normalise({ ...this.cache, ...patch })
    await fsp.mkdir(path.dirname(this.path), { recursive: true, mode: 0o700 }).catch(() => {})
    const tmp = `${this.path}.${process.pid}.${randomUUID()}.tmp`
    const handle = await fsp.open(tmp, 'w', FILE_MODE)
    try {
      await handle.writeFile(JSON.stringify(next, null, 2), 'utf8')
      await handle.sync()
    } finally { await handle.close() }
    await fsp.rename(tmp, this.path)
    await fsp.chmod(this.path, FILE_MODE).catch(() => {})
    this.cache = next
    return next
  }
}
export function checkModelAccess(policy, toolName, context = {}) {
  const mode = policy.accessMode, family = toolName.replace(/^passwords_/, '')
  if (mode === 'sealed') return { allowed: false, reason: 'passwords: model access is sealed by operator policy' }
  if (family === 'intent') return { allowed: true }
  if (family === 'reveal') {
    if (context.sensitivity === 'high') return { allowed: false, reason: 'passwords: entry is high-sensitivity (human-only channel, never revealed to the model)' }
    if (policy.modelReveal === 'deny') return { allowed: false, reason: 'passwords: plaintext reveal to the model is disabled (use $DSH_* or lower the modelReveal dial)' }
    if (policy.modelReveal === 'allow') return { allowed: true }
    return { allowed: true, ask: true, reason: 'passwords: assistant is reading a plaintext credential — approve this one time' }
  }
  if (family === 'login') return policy.modelReveal === 'deny'
    ? { allowed: false, reason: 'passwords: plaintext reveal to the model is disabled (use $DSH_* or lower the modelReveal dial)' }
    : { allowed: true }
  if (context.sensitivity === 'high') return { allowed: false, reason: 'passwords: entry is marked high-sensitivity (human-only channel)' }
  if (family === 'totp') return policy.totpViaModel
    ? { allowed: true }
    : { allowed: false, reason: 'passwords: TOTP codes are withheld from the model (operator can enable totpViaModel)' }
  if (['list', 'search', 'get', 'describe', 'field_names', 'add'].includes(family)) return { allowed: true }
  if (['update', 'set'].includes(family)) {
    if (mode === 'readonly') return { allowed: false, reason: 'passwords: read-only mode (the assistant may store new entries but not change existing ones)' }
    if (context.origin === 'operator') return { allowed: false, reason: 'passwords: entry is operator-owned; the model may not modify it' }
    return { allowed: true }
  }
  if (family === 'delete') {
    if (mode !== 'edit') return { allowed: false, reason: 'passwords: delete requires edit mode' }
    if (context.origin === 'operator') return { allowed: false, reason: 'passwords: entry is operator-owned; the model may not delete it' }
    return { allowed: true }
  }
  return { allowed: false, reason: `passwords: unknown tool family "${family}"` }
}
