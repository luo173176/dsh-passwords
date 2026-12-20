/** Encrypted vault document: per-field AES-256-GCM, metadata MAC, atomic writes. */
import fs from 'node:fs'
import fsp from 'node:fs/promises'
import path from 'node:path'
import {
  newVaultKey, newKdfParams, deriveMasterKey, wrapKey, unwrapKey, makeCheck, verifyCheck,
  seal, unseal, fieldAad, newId, hmac, safeEqual,
} from './crypto.js'
import { DIR_MODE, FILE_MODE, MAX_ENTRIES, SENSITIVITIES } from './constants.js'
const RESERVED_FIELDS = new Set(['__notes__', 'envField'])
const FORBIDDEN_FIELDS = new Set(['__proto__', 'constructor', 'prototype'])
export const ENV_NAME_RE = /^DSH_[A-Z][A-Z0-9_]{2,}$/
export const RESERVED_ENV_NAMES = new Set([
  'DSH_HOME', 'DSH_SHELL', 'DSH_SESSION_ID', 'DSH_PROFILE', 'DSH_PROFILE_DIR',
  'DSH_INSTALL_DIR', 'DSH_NODE_EXECUTABLE', 'DSH_WEB_URL', 'DSH_ENV', 'DSH_PATH',
  'DSH_TMPDIR', 'DSH_SANDBOX', 'DSH_SANDBOX_ID', 'DSH_SANDBOX_DIR',
])
export function validateEnvName(value) {
  const env = String(value ?? '')
  if (!ENV_NAME_RE.test(env)) throw new Error('passwords: env name must be DSH_ followed by an uppercase suffix')
  if (RESERVED_ENV_NAMES.has(env)) throw new Error(`passwords: env name ${env} is reserved by the DSH runtime`)
  return env
}
function isBlob(v) {
  return v && typeof v === 'object'
    && typeof v.ivHex === 'string' && /^[0-9a-f]{24}$/.test(v.ivHex)
    && typeof v.tagHex === 'string' && /^[0-9a-f]{32}$/.test(v.tagHex)
    && typeof v.dataHex === 'string' && /^[0-9a-f]*$/.test(v.dataHex)
}
export function sanitizeDocument(doc) {
  if (!doc || typeof doc !== 'object' || !doc.header || !Array.isArray(doc.entries)) {
    throw new Error('passwords: vault file is not a recognized Passwords document')
  }
  const h = doc.header
  if (!h.kdf || h.kdf.algo !== 'scrypt' || !/^[0-9a-f]{32}$/.test(h.kdf.saltHex)
    || !Number.isInteger(h.kdf.n) || h.kdf.n < 2 || (h.kdf.n & (h.kdf.n - 1)) !== 0
    || !Number.isInteger(h.kdf.r) || h.kdf.r < 1 || !Number.isInteger(h.kdf.p) || h.kdf.p < 1
    || !isBlob(h.wrappedKey) || !isBlob(h.check)) {
    throw new Error('passwords: vault header is malformed (kdf/wrappedKey/check)')
  }
  const ids = new Set(), envs = new Set()
  const entries = doc.entries.map((e, i) => {
    if (!e || typeof e !== 'object' || typeof e.id !== 'string' || !/^[0-9a-f]{24}$/.test(e.id)
      || typeof e.title !== 'string' || !e.title || !e.fields || typeof e.fields !== 'object' || Array.isArray(e.fields)) {
      throw new Error(`passwords: entry #${i} is malformed (id/title/fields)`)
    }
    if (ids.has(e.id)) throw new Error(`passwords: duplicate entry id ${e.id}`)
    ids.add(e.id)
    const fields = Object.create(null)
    for (const [name, blob] of Object.entries(e.fields)) {
      if (FORBIDDEN_FIELDS.has(name)) throw new Error(`passwords: entry ${e.id} has forbidden field name "${name}"`)
      if (!isBlob(blob)) throw new Error(`passwords: entry ${e.id} field "${name}" is not a valid encrypted blob`)
      fields[name] = { ivHex: blob.ivHex, tagHex: blob.tagHex, dataHex: blob.dataHex }
    }
    const out = {
      id: e.id, title: e.title, kind: typeof e.kind === 'string' ? e.kind : 'secret',
      sensitivity: SENSITIVITIES.includes(e.sensitivity) ? e.sensitivity : 'normal',
      tags: Array.isArray(e.tags) ? e.tags.filter(t => typeof t === 'string') : [],
      fields, createdAt: Number.isFinite(e.createdAt) ? e.createdAt : 0,
      updatedAt: Number.isFinite(e.updatedAt) ? e.updatedAt : 0,
    }
    if (typeof e.env === 'string' && e.env) {
      validateEnvName(e.env)
      if (envs.has(e.env)) throw new Error(`passwords: duplicate env name ${e.env}`)
      envs.add(e.env)
      const envField = typeof e.envField === 'string' ? e.envField : 'password'
      if (!Object.prototype.hasOwnProperty.call(fields, envField)) {
        throw new Error(`passwords: entry ${e.id} envField "${envField}" does not exist`)
      }
      out.env = e.env
      out.envField = envField
    }
    if (typeof e.metaMac === 'string' && /^[0-9a-f]{64}$/.test(e.metaMac)) out.metaMac = e.metaMac
    return out
  })
  return {
    version: 1,
    header: {
      kdf: { algo: 'scrypt', n: h.kdf.n, r: h.kdf.r, p: h.kdf.p, saltHex: h.kdf.saltHex },
      wrappedKey: { ...h.wrappedKey }, check: { ...h.check },
      ...(h.managed === true ? { managed: true } : {}),
    },
    entries,
  }
}
function metaMacFor(raw, vk) {
  const projection = JSON.stringify([
    raw.id, raw.title, raw.kind ?? 'secret', raw.sensitivity ?? 'normal',
    raw.env ?? '', raw.envField ?? '', [...(raw.tags ?? [])].sort(),
    Object.keys(raw.fields).sort(), raw.createdAt ?? 0,
  ])
  return hmac('sha256', hmac('sha256', vk, 'passwords-meta-mac-v1'), projection).toString('hex')
}
export function validateEntryMeta({ env, envField, sensitivity, fieldNames }, entries) {
  for (const name of fieldNames) {
    if (FORBIDDEN_FIELDS.has(name)) throw new Error(`passwords: field name "${name}" is reserved (prototype safety)`)
  }
  if (env === undefined || env === null || env === '') return
  validateEnvName(env)
  if (sensitivity === 'high') throw new Error('passwords: high-sensitivity entries cannot be exported to $DSH_*')
  if (envField === undefined || !fieldNames.includes(envField)) {
    throw new Error(`passwords: envField "${envField}" does not exist on the entry`)
  }
  const clash = entries.find(e => e.env === env)
  if (clash) throw new Error(`passwords: env name ${env} is already used by entry "${clash.title}"`)
}
export class Entry {
  constructor(raw) {
    this.raw = raw.raw ?? raw
    if (raw.vk !== undefined) this.vk = raw.vk
  }
  get id() { return this.raw.id }
  get title() { return this.raw.title }
  get kind() { return this.raw.kind }
  get sensitivity() { return this.raw.sensitivity }
  get env() { return this.raw.env }
  get tags() { return this.raw.tags }
  get createdAt() { return this.raw.createdAt }
  get updatedAt() { return this.raw.updatedAt }
  field(name) {
    const blob = this.raw.fields[name]
    if (!blob) return undefined
    return unseal(blob, this.vk, fieldAad(this.raw.id, name)).toString('utf8')
  }
  has(name) { return Object.prototype.hasOwnProperty.call(this.raw.fields, name) }
  fieldNames() { return Object.keys(this.raw.fields) }
  summary() {
    return {
      id: this.raw.id, title: this.raw.title, kind: this.raw.kind, sensitivity: this.raw.sensitivity,
      ...(this.raw.env ? { env: this.raw.env, envField: this.raw.envField } : {}),
      tags: this.raw.tags ?? [],
      fields: this.fieldNames().filter(f => !RESERVED_FIELDS.has(f)),
      createdAt: this.raw.createdAt, updatedAt: this.raw.updatedAt,
    }
  }
}
export class VaultStore {
  constructor({ path: filePath, doc, vaultKey }) {
    this.path = filePath
    this.doc = doc ?? { version: 1, header: null, entries: [] }
    this.vk = vaultKey ?? null
    this._dirty = false
    this._saveQueue = Promise.resolve()
  }
  get unlocked() { return this.vk !== null }
  get empty() { return (this.doc.entries ?? []).length === 0 }
  get size() { return (this.doc.entries ?? []).length }
  static async createNew({ path: filePath, masterPassword }) {
    const vk = newVaultKey()
    const kdf = newKdfParams()
    const mk = await deriveMasterKey(masterPassword, kdf)
    const doc = {
      version: 1,
      header: { kdf, wrappedKey: wrapKey(vk, mk), check: makeCheck(vk), managed: true },
      entries: [],
    }
    return new VaultStore({ path: filePath, doc, vaultKey: vk })
  }
  static fromFile({ path: filePath }) {
    const raw = fs.readFileSync(filePath, 'utf8')
    return new VaultStore({ path: filePath, doc: sanitizeDocument(JSON.parse(raw)), vaultKey: null })
  }
  async unlock(masterPassword) {
    const mk = await deriveMasterKey(masterPassword, this.doc.header.kdf)
    const vk = unwrapKey(this.doc.header.wrappedKey, mk)
    mk.fill(0)
    if (!verifyCheck(this.doc.header.check, vk)) {
      vk.fill(0)
      throw Object.assign(new Error('passwords: wrong vault wrapping key'), { code: 'auth' })
    }
    const managed = this.doc.header.managed === true
    const broken = (this.doc.entries ?? []).filter(raw => raw.metaMac
      ? !safeEqual(raw.metaMac, metaMacFor(raw, vk))
      : managed)
    if (broken.length) {
      vk.fill(0)
      throw Object.assign(new Error('passwords: vault metadata integrity check failed'), { code: 'integrity' })
    }
    if (this.vk) this.vk.fill(0)
    this.vk = vk
    return this
  }
  lock() {
    if (!this.vk) return this
    this.vk.fill(0)
    this.vk = null
    return this
  }
  verifyMetadata() {
    this.#requireUnlocked()
    let unsigned = 0
    const broken = []
    for (const raw of this.doc.entries ?? []) {
      if (!raw.metaMac) {
        if (this.doc.header.managed === true) broken.push({ id: raw.id, title: raw.title })
        else unsigned += 1
      } else if (!safeEqual(raw.metaMac, metaMacFor(raw, this.vk))) broken.push({ id: raw.id, title: raw.title })
    }
    return { ok: broken.length === 0, unsigned, broken }
  }
  entries() { return (this.doc.entries ?? []).map(raw => new Entry({ raw, vk: this.vk })) }
  get(id) {
    const raw = (this.doc.entries ?? []).find(e => e.id === id)
    return raw ? new Entry({ raw, vk: this.vk }) : undefined
  }
  search(query, { limit = 50 } = {}) {
    const q = String(query ?? '').toLowerCase().trim()
    const out = []
    for (const raw of this.doc.entries ?? []) {
      const hay = [raw.title, ...(raw.tags ?? []), raw.env ?? '', raw.kind ?? ''].join(' ').toLowerCase()
      if (!q || hay.includes(q)) {
        out.push(new Entry({ raw, vk: this.vk }).summary())
        if (out.length >= limit) break
      }
    }
    return out
  }
  envEntries() {
    return (this.doc.entries ?? []).filter(raw => typeof raw.env === 'string' && ENV_NAME_RE.test(raw.env))
      .map(raw => ({ env: raw.env, id: raw.id, title: raw.title, sensitivity: raw.sensitivity, field: raw.envField ?? 'password' }))
  }
  add({ title, kind = 'login', sensitivity = 'normal', env, envField, tags = [], fields = {}, notes = '', createdAt, updatedAt }) {
    this.#requireUnlocked()
    if (this.size >= MAX_ENTRIES) throw new Error(`passwords: entry limit (${MAX_ENTRIES}) reached`)
    title = String(title ?? '').trim()
    if (!title) throw new Error('passwords: entry requires a non-empty title')
    if (!SENSITIVITIES.includes(sensitivity)) sensitivity = 'normal'
    const cleaned = Object.fromEntries(Object.entries(fields).filter(([name, value]) =>
      name !== 'envField' && value !== undefined && value !== null && value !== ''))
    const resolvedEnvField = envField || (env ? firstSecretField(cleaned) : undefined)
    if (env) {
      if (!cleaned[resolvedEnvField]) throw new Error('passwords: env entry has no recognizable secret field')
    }
    validateEntryMeta({ env, envField: resolvedEnvField, sensitivity, fieldNames: Object.keys(cleaned) }, this.doc.entries ?? [])
    const id = newId(), now = Date.now(), encFields = {}
    for (const [name, value] of Object.entries(cleaned)) encFields[name] = seal(String(value), this.vk, fieldAad(id, name))
    const raw = {
      id, title, kind, sensitivity, ...(env ? { env, envField: resolvedEnvField } : {}),
      tags: Array.isArray(tags) ? tags : [String(tags)], fields: encFields,
      createdAt: createdAt ?? now, updatedAt: updatedAt ?? now,
    }
    if (notes) raw.fields.__notes__ = seal(String(notes), this.vk, fieldAad(id, '__notes__'))
    raw.metaMac = metaMacFor(raw, this.vk)
    this.doc.entries.push(raw)
    this._dirty = true
    return new Entry({ raw, vk: this.vk })
  }
  remove(id) {
    const before = this.doc.entries.length
    this.doc.entries = this.doc.entries.filter(e => e.id !== id)
    if (this.doc.entries.length === before) return false
    this._dirty = true
    return true
  }
  update(id, patch) {
    this.#requireUnlocked()
    const raw = this.doc.entries.find(e => e.id === id)
    if (!raw) throw Object.assign(new Error('passwords: entry not found'), { code: 'not-found' })
    const nextTitle = patch.title !== undefined ? String(patch.title).trim() : raw.title
    if (!nextTitle) throw new Error('passwords: entry requires a non-empty title')
    const nextSensitivity = patch.sensitivity !== undefined && SENSITIVITIES.includes(patch.sensitivity)
      ? patch.sensitivity : raw.sensitivity
    const fieldPatch = {}
    for (const [name, value] of Object.entries(patch.fields ?? {})) {
      if (FORBIDDEN_FIELDS.has(name)) throw new Error(`passwords: field name "${name}" is reserved (prototype safety)`)
      if (value !== undefined) fieldPatch[name] = value
    }
    const nextFieldNames = new Set(Object.keys(raw.fields))
    for (const [name, value] of Object.entries(fieldPatch)) {
      if (value === null || value === '') nextFieldNames.delete(name)
      else nextFieldNames.add(name)
    }
    let nextEnv = patch.env !== undefined ? (patch.env || undefined) : raw.env
    let nextEnvField = patch.envField !== undefined ? patch.envField : raw.envField
    if (nextSensitivity === 'high' && nextEnv) { nextEnv = undefined; nextEnvField = undefined }
    validateEntryMeta(
      { env: nextEnv, envField: nextEnvField, sensitivity: nextSensitivity, fieldNames: [...nextFieldNames] },
      (this.doc.entries ?? []).filter(e => e.id !== id),
    )
    if (patch.title !== undefined) raw.title = nextTitle
    if (patch.kind !== undefined) raw.kind = String(patch.kind)
    raw.sensitivity = nextSensitivity
    if (patch.tags !== undefined) raw.tags = Array.isArray(patch.tags) ? patch.tags : [String(patch.tags)]
    if (nextEnv) { raw.env = nextEnv; raw.envField = nextEnvField ?? 'password' }
    else { delete raw.env; delete raw.envField }
    for (const [name, value] of Object.entries(fieldPatch)) {
      if (value === null || value === '') delete raw.fields[name]
      else raw.fields[name] = seal(String(value), this.vk, fieldAad(raw.id, name))
    }
    raw.updatedAt = Date.now()
    raw.metaMac = metaMacFor(raw, this.vk)
    this._dirty = true
    return new Entry({ raw, vk: this.vk })
  }
  save() {
    const write = this._saveQueue.then(() => this.#saveNow())
    this._saveQueue = write.then(() => undefined, () => undefined)
    return write
  }
  async #saveNow() {
    if (!this.doc.header) throw new Error('passwords: header missing — cannot save')
    if (this.unlocked && this.doc.header.managed !== true) {
      for (const raw of this.doc.entries ?? []) if (!raw.metaMac) raw.metaMac = metaMacFor(raw, this.vk)
    }
    const dir = path.dirname(this.path)
    await fsp.mkdir(dir, { recursive: true, mode: DIR_MODE }).catch(() => {})
    await fsp.chmod(dir, DIR_MODE).catch(() => {})
    const tmp = `${this.path}.${process.pid}.${Date.now()}.${newId()}.tmp`
    const handle = await fsp.open(tmp, 'w', FILE_MODE)
    try {
      await handle.writeFile(JSON.stringify(this.doc, null, 2), 'utf8')
      await handle.sync()
    } finally { await handle.close() }
    try {
      await fsp.copyFile(this.path, `${this.path}.bak`).catch(() => {})
      await fsp.rename(tmp, this.path)
    } finally { await fsp.rm(tmp, { force: true }).catch(() => {}) }
    await fsp.chmod(this.path, FILE_MODE).catch(() => {})
    await fsp.chmod(`${this.path}.bak`, FILE_MODE).catch(() => {})
    try {
      const dh = await fsp.open(dir, 'r')
      try { await dh.sync() } finally { await dh.close() }
    } catch { /* some filesystems do not allow opening dirs */ }
    this._dirty = false
  }
  #requireUnlocked() {
    if (!this.vk) throw Object.assign(new Error('passwords: vault is locked'), { code: 'locked' })
  }
}
function firstSecretField(fields) {
  for (const p of ['apiKey', 'password', 'secret', 'token', 'accessToken', 'privateKey']) {
    if (fields[p]) return p
  }
  return Object.keys(fields).find(k => !['username', 'host', 'url', 'notes', 'envField'].includes(k)) ?? 'password'
}
export function defaultVaultPath(dshHome) {
  return path.join(dshHome ?? '~/.dsh', 'passwords', 'vault.json')
}