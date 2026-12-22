/** Model-facing vault tools: metadata/masks only; reveal is policy-gated. passwords_login returns only what the operator types into the login card. */
import { randomBytes } from 'node:crypto'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { assess } from './strength.js'
import { totp, totpRemaining } from './totp.js'
import { checkModelAccess } from './policy.js'
import { maskValue } from './mask.js'
import { findVaultLogin } from './login-prompt.js'
function coerceFields(f) {
  if (f && typeof f === 'object') return f
  if (typeof f !== 'string') return {}
  try { const p = JSON.parse(f); return p && typeof p === 'object' && !Array.isArray(p) ? p : {} } catch { return {} }
}
export class ConfirmationLedger {
  constructor(ttlMs = 5 * 60_000) {
    this.ttlMs = ttlMs
    this.pending = new Map()
  }
  #sweep() {
    const now = Date.now()
    for (const [token, entry] of this.pending) if (entry.expiresAt <= now) this.pending.delete(token)
  }
  issue(id) {
    this.#sweep()
    for (const [token, entry] of this.pending) if (entry.id === id) this.pending.delete(token)
    const token = randomBytes(16).toString('hex')
    this.pending.set(token, { id, expiresAt: Date.now() + this.ttlMs })
    return token
  }
  consume(token, id) {
    this.#sweep()
    const entry = token ? this.pending.get(token) : undefined
    if (!entry || entry.id !== id) return false
    this.pending.delete(token)
    return true
  }
}
export function registerModelTools({ ctx, store, policy, ledger, audit = async () => {}, resync = () => {}, transact, loginPrompts = null }) {
  if (!transact) transact = async mutator => {
    const live = store(), result = mutator(live)
    await live.save(); resync()
    return result
  }
  const disposers = [], mode = policy().accessMode
  const add = def => disposers.push(ctx.tools.register(def))
  const textResult = (key, render) => ({ schema: { type: 'object', additionalProperties: false, properties: { ok: { type: 'boolean', required: true }, [key]: { type: 'string' } } }, render })
  if (mode !== 'sealed') {
    if (loginPrompts && policy().modelReveal !== 'deny') {
      add(defineTool({
        name: 'passwords_login',
        description: 'Use the password vault login for a headless-browser login page. Pass the page URL (and optional account to prefill). If the vault already has a matching login entry it is returned directly without a card; otherwise the password vault login card is shown to the operator and the account and password they type are returned to you to fill the login form. Never invent credentials.',
        parameters: {
          site: { type: 'string', required: true, description: 'Website URL or host shown on the login page — prefills the card 网站.' },
          account: { type: 'string', description: 'Optional account to prefill the card 账号 (e.g. from the login form).' },
        },
        output: {
          schema: { type: 'object', additionalProperties: false, properties: { ok: { type: 'boolean', required: true }, site: { type: 'string' }, account: { type: 'string' }, password: { type: 'string' }, saved: { type: 'boolean' }, source: { type: 'string' }, reason: { type: 'string' }, note: { type: 'string' } } },
          render: (_a, v) => [{ type: 'text', text: v.ok ? `account=${v.account}\npassword=${v.password}${v.source === 'vault' ? '\n(from password vault)' : v.saved ? '\n(saved to password vault)' : ''}` : (v.note ?? v.reason ?? 'login cancelled') }],
        },
        async execute(args, exec) {
          const site = typeof args.site === 'string' ? args.site.trim() : ''
          if (!site) return { ok: false, reason: 'invalid', note: 'site is required' }
          const vaulted = findVaultLogin(store(), site, typeof args.account === 'string' ? args.account : '')
          if (vaulted) {
            await audit('model', { actor: 'model', action: 'login-from-vault', title: site, detail: vaulted.entryId })
            return { ok: true, site, account: vaulted.account, password: vaulted.password, saved: true, source: 'vault' }
          }
          const outcome = await loginPrompts.request({ site, account: typeof args.account === 'string' ? args.account : '', signal: exec?.signal })
          await audit('model', { actor: 'model', action: 'login-prompt', title: site, detail: outcome.status })
          if (outcome.status !== 'answered') return { ok: false, reason: outcome.status, note: outcome.status === 'timeout' ? 'the operator did not answer the login card in time' : 'the operator closed the login card' }
          return { ok: true, site, account: outcome.account, password: outcome.password, saved: outcome.saved === true, source: 'card' }
        },
      }))
    }
    add(defineTool({
      name: 'passwords_intent', description: 'Declare intended credential use before accessing it. Audit annotation only; changes nothing.',
      parameters: { env: { type: 'string', description: 'Planned $DSH_* variable.' }, purpose: { type: 'string', required: true, description: 'One short sentence describing the intended use.' } },
      output: textResult('note', (_a, v) => [{ type: 'text', text: v.ok ? 'intent recorded' : (v.note ?? 'rejected') }]),
      async execute(args) {
        await audit('model', { actor: 'model', action: 'intent', entryId: args.env ?? null, title: args.env ?? null, detail: String(args.purpose).slice(0, 500) })
        return { ok: true }
      },
    }))
    add(defineTool({
      name: 'passwords_list', description: 'List ids, titles, kinds, field names and env names. Never returns values; use $DSH_* for execution.',
      parameters: { query: { type: 'string', description: 'Case-insensitive title/tag/kind filter.' } },
      output: {
        schema: { type: 'object', additionalProperties: false, properties: { entries: { type: 'array', required: true, items: { type: 'json' } }, locked: { type: 'boolean', required: true } } },
        render: (_a, v) => [{ type: 'text', text: v.locked ? 'Passwords is LOCKED: no entries can be read until the operator unlocks it in Settings → Passwords.'
          : v.entries.length === 0 ? 'Passwords: no entries (or none matching).'
            : v.entries.map(e => `- ${e.id}  ${e.title}  [${e.kind}/${e.sensitivity}]${e.env ? ` $${e.env}` : ''}  fields: ${e.fields.join(', ') || '-'}`).join('\n') }],
      },
      async execute(args) {
        const s = store()
        if (!s.unlocked) return { entries: [], locked: true }
        const entries = s.search(args.query ?? '').map(sum => ({
          id: sum.id, title: sum.title, kind: sum.kind, sensitivity: sum.sensitivity,
          fields: sum.fields.filter(f => f !== '__notes__'), ...(sum.env ? { env: sum.env, envField: sum.envField } : {}),
        })).filter(e => e.sensitivity !== 'high')
        return { entries, locked: false }
      },
    }))
    add(defineTool({
      name: 'passwords_get', description: 'Read one non-high entry in masked form: field names, masks, lengths and strength scores, never plaintext.',
      parameters: { id: { type: 'string', required: true, description: 'Entry id from passwords_list.' } },
      output: {
        schema: { type: 'object', additionalProperties: false, properties: { found: { type: 'boolean', required: true }, entry: { type: 'json' }, error: { type: 'string' } } },
        render: (_a, v) => [{ type: 'text', text: v.found ? JSON.stringify(v.entry) : (v.error ?? 'entry not found') }],
      },
      async execute(args) {
        const s = store()
        if (!s.unlocked) return { found: false, error: 'vault is locked' }
        const entry = s.get(args.id)
        if (!entry || entry.sensitivity === 'high') return { found: false, error: 'entry not found' }
        const masked = { id: entry.id, title: entry.title, kind: entry.kind, sensitivity: entry.sensitivity, env: entry.env ?? null, ...(entry.env ? { envField: entry.raw.envField } : {}), fields: {} }
        for (const name of entry.fieldNames()) {
          if (name === '__notes__') continue
          let value
          try { value = entry.field(name) } catch { return { found: false, error: 'field decrypt failed' } }
          masked.fields[name] = { mask: maskValue(value), length: value.length, strength: assess(value).score }
        }
        return { found: true, entry: masked }
      },
    }))
    add(defineTool({
      name: 'passwords_add', description: 'Encrypt and store a new credential. Plaintext arrives in fields and is never returned; result contains id, fields and optional env name.',
      parameters: {
        title: { type: 'string', required: true }, kind: { type: 'string', enum: ['login', 'api-key', 'ssh', 'secret', 'totp', 'custom'] },
        sensitivity: { type: 'string', enum: ['low', 'normal', 'high'] }, env: { type: 'string' }, envField: { type: 'string' },
        fields: { type: 'json', required: true, description: 'Field name → plaintext value.' }, tags: { type: 'array', items: { type: 'string' } }, notes: { type: 'string' },
      },
      output: {
        schema: { type: 'object', additionalProperties: false, properties: { ok: { type: 'boolean', required: true }, id: { type: 'string' }, env: { type: 'string' }, fields: { type: 'array', items: { type: 'string' } }, note: { type: 'string' } } },
        render: (_a, v) => [{ type: 'text', text: v.ok ? `stored ${v.id} — fields ${v.fields.join(', ')}${v.env ? `, use $${v.env}` : ''} (value encrypted, not shown)` : (v.note ?? 'failed') }],
      },
      async execute(args) {
        const s = store()
        if (!s.unlocked) return { ok: false, note: 'vault is locked' }
        if (args.sensitivity === 'high') return { ok: false, note: 'sensitivity "high" is reserved for operator-created entries (human-only channel); store as normal, or ask the operator to add it in Settings → Passwords' }
        const fields = coerceFields(args.fields)
        if (!Object.keys(fields).length) return { ok: false, note: 'fields must be a non-empty object of name → plaintext value' }
        const tags = Array.from(new Set([...(Array.isArray(args.tags) ? args.tags : []), 'model']))
        try {
          const created = await transact(live => live.add({ title: args.title, kind: args.kind ?? 'secret', sensitivity: args.sensitivity ?? 'normal', env: args.env, envField: args.envField, tags, fields, notes: args.notes }))
          await audit('model', { actor: 'model', action: 'add', entryId: created.id, title: args.title, fields: Object.keys(fields) })
          return { ok: true, id: created.id, ...(created.env ? { env: created.env } : {}), fields: Object.keys(fields) }
        } catch (err) { return { ok: false, note: err.message } }
      },
    }))
    if (policy().modelReveal !== 'deny') {
      add(defineTool({
        name: 'passwords_reveal', description: 'Read one non-high plaintext field after policy/approval checks. Prefer $DSH_* env references for execution.',
        parameters: { id: { type: 'string', required: true }, field: { type: 'string' }, reason: { type: 'string', required: true, description: 'Shown to the approver.' } },
        output: {
          schema: { type: 'object', additionalProperties: false, properties: { ok: { type: 'boolean', required: true }, value: { type: 'string' }, field: { type: 'string' }, error: { type: 'string' } } },
          render: (_a, v) => [{ type: 'text', text: v.ok ? `${v.field}=${v.value}` : (v.error ?? 'failed') }],
        },
        async execute(args) {
          const s = store()
          if (!s.unlocked) return { ok: false, error: 'vault is locked' }
          const entry = s.get(args.id)
          if (!entry || entry.sensitivity === 'high') return { ok: false, error: 'entry not found' }
          const field = args.field ?? entry.fieldNames().find(f => ['apiKey', 'password', 'secret', 'token', 'accessToken', 'privateKey'].includes(f)) ?? entry.fieldNames()[0]
          let value
          try { value = entry.field(field) } catch { return { ok: false, error: 'field decrypt failed' } }
          if (value === undefined) return { ok: false, error: `entry has no field "${field}"` }
          await audit('model', { actor: 'model', action: 'reveal', entryId: entry.id, title: entry.title, fields: [field], detail: String(args.reason ?? '').slice(0, 500) })
          return { ok: true, value, field }
        },
      }))
    }
    if (policy().totpViaModel) {
      add(defineTool({
        name: 'passwords_totp', description: 'Compute the current TOTP code for a non-high entry.',
        parameters: { id: { type: 'string', required: true } },
        output: {
          schema: { type: 'object', additionalProperties: false, properties: { ok: { type: 'boolean', required: true }, code: { type: 'string' }, secondsRemaining: { type: 'number' }, error: { type: 'string' } } },
          render: (_a, v) => [{ type: 'text', text: v.ok ? `${v.code} (window ${v.secondsRemaining}s)` : (v.error ?? 'failed') }],
        },
        async execute(args) {
          const s = store()
          if (!s.unlocked) return { ok: false, error: 'vault is locked' }
          const entry = s.get(args.id)
          if (!entry || entry.sensitivity === 'high') return { ok: false, error: 'entry not found' }
          const secret = entry.field('totp')
          if (!secret) return { ok: false, error: 'entry has no totp secret field' }
          try { return { ok: true, code: totp(secret), secondsRemaining: totpRemaining() } } catch { return { ok: false, error: 'invalid base32 totp secret' } }
        },
      }))
    }
  }
  if (mode === 'write' || mode === 'edit') {
    add(defineTool({
      name: 'passwords_set', description: 'Update metadata/secrets of a non-high entry created by the model. Operator-owned entries are immutable here.',
      parameters: { id: { type: 'string', required: true }, title: { type: 'string' }, tags: { type: 'array', items: { type: 'string' } }, fields: { type: 'json', description: 'Field name → plaintext value; null removes.' }, notes: { type: 'string' } },
      output: { schema: { type: 'object', additionalProperties: false, properties: { ok: { type: 'boolean', required: true }, note: { type: 'string' } } }, render: (_a, v) => [{ type: 'text', text: v.ok ? 'updated' : (v.note ?? 'rejected') }] },
      async execute(args) {
        const s = store()
        if (!s.unlocked) return { ok: false, note: 'vault is locked' }
        const entry = s.get(args.id)
        if (!entry) return { ok: false, note: 'entry not found' }
        if (entry.sensitivity === 'high') return { ok: false, note: 'high-sensitivity entries are human-only' }
        if (!entry.tags?.includes('model')) return { ok: false, note: 'entry is operator-owned; the model may not modify it' }
        try {
          const fields = coerceFields(args.fields)
          if (args.notes !== undefined) fields.__notes__ = args.notes
          await transact(live => live.update(args.id, { title: args.title, tags: args.tags, fields }))
          await audit('model', { actor: 'model', action: 'update', entryId: entry.id, title: entry.title, fields: Object.keys(fields) })
          return { ok: true }
        } catch (err) { return { ok: false, note: err.message } }
      },
    }))
  }
  if (mode === 'edit') {
    add(defineTool({
      name: 'passwords_delete', description: 'Delete a non-high model-created entry. First call returns a single-use confirmation token; second call with confirm performs deletion.',
      parameters: { id: { type: 'string', required: true }, confirm: { type: 'string' } },
      output: {
        schema: { type: 'object', additionalProperties: false, properties: { ok: { type: 'boolean', required: true }, confirmToken: { type: 'string' }, note: { type: 'string' } } },
        render: (_a, v) => [{ type: 'text', text: v.ok ? 'deleted' : (v.confirmToken ? `confirmation required — call again with confirm=${v.confirmToken}` : (v.note ?? 'failed')) }],
      },
      async execute(args) {
        const s = store()
        if (!s.unlocked) return { ok: false, note: 'vault is locked' }
        const entry = s.get(args.id)
        if (!entry) return { ok: false, note: 'entry not found' }
        if (entry.sensitivity === 'high' || !entry.tags?.includes('model')) return { ok: false, note: 'entry is operator-owned; the model may not delete it' }
        if (!args.confirm) return { ok: false, confirmToken: ledger.issue(entry.id), note: `deleting "${entry.title}" requires confirmation` }
        if (!ledger.consume(args.confirm, entry.id)) return { ok: false, note: 'confirmation token invalid or expired' }
        await transact(live => { if (!live.remove(entry.id)) throw new Error('entry not found') })
        await audit('model', { actor: 'model', action: 'delete', entryId: entry.id, title: entry.title })
        return { ok: true }
      },
    }))
  }
  return () => { for (const d of disposers) { try { d() } catch { /* already gone */ } } }
}
export { checkModelAccess }
