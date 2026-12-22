/** Passwords host plugin: managed-key encrypted vault, operator panel and model tools. */
import fs from 'node:fs'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import Schema from '@deepseek-ai/schemastery'
import { TypertRemoteService } from '@deepseek-ai/dsh-typert-protocol'
import { resolveDshHome } from '@deepseek-ai/dsh-home-paths'
import { VaultStore, defaultVaultPath } from './store.js'
import { PolicyStore, ACCESS_MODES, REVEAL_MODES, checkModelAccess } from './policy.js'
import { AuditLog } from './audit.js'
import { registerModelTools, ConfirmationLedger } from './tools.js'
import { LoginPromptHub, findVaultLogin } from './login-prompt.js'
import { PLUGIN_NAME, AUDIT_FILE, POLICY_FILE } from './constants.js'
export const name = PLUGIN_NAME
export const inject = ['shellEnv', 'tools', 'systemPrompt', 'credentials']
export const Config = Schema.object({
  /** Where the vault document lives. Default: <dshHome>/passwords/vault.json */
  storePath: Schema.string().default(''),
  /** Skip $DSH_* injection entirely. */
  disableEnvExport: Schema.boolean().default(false),
})
const REMOTE_METHOD_DESCRIPTOR = '@deepseek-ai/dsh-typert-protocol/remote-methods'
function markRemoteMethods(ctor, methods) {
  const existing = ctor.prototype[REMOTE_METHOD_DESCRIPTOR]
  const markers = methods.map(method => Object.freeze({ method, invocation: Object.freeze({ kind: 'direct' }) }))
  Object.defineProperty(ctor.prototype, REMOTE_METHOD_DESCRIPTOR, {
    configurable: true,
    value: Object.freeze({ version: 1, methods: Object.freeze([...(existing?.methods ?? []), ...markers]) }),
  })
}
const plugin = {
  name,
  Config,
  inject,
  apply(ctx, config = {}) {
    const dshHome = resolveDshHome()
    const storePath = config.storePath || defaultVaultPath(dshHome)
    const audit = new AuditLog(path.join(dshHome, AUDIT_FILE))
    const policyStore = new PolicyStore(path.join(dshHome, POLICY_FILE))
    policyStore.load()
    const ledger = new ConfirmationLedger()
    const loginPrompts = new LoginPromptHub()
    const credentials = ctx.credentials ?? (typeof ctx.get === 'function' ? ctx.get('credentials') : undefined)
    const MANAGED_KEY = ['passwords', 'vault-key-v1'].join('/')
    /** @type {VaultStore|null} */ let store = null
    let loadError = null
    let operationError = null
    let legacyPending = false
    let toolDisposer = null
    let envRegistration = null
    let activeEnvNames = []
    let mutationQueue = Promise.resolve()
    let managedReady = false
    let managedInit = null
    const note = line => console.log(`passwords: [${new Date().toISOString()}] ${line}`)
    const noteAudit = event => {
      audit.append(event).catch(err => ctx.logger?.warn?.(`passwords: audit append failed (${err?.message ?? err})`))
    }
    function loadStore() {
      if (store) return store
      try {
        store = VaultStore.fromFile({ path: storePath })
        loadError = null
      } catch (err) {
        if (err.code === 'ENOENT') {
          loadError = null
          store = new VaultStore({ path: storePath, doc: null, vaultKey: null })
        } else {
          loadError = err.message
          ctx.logger?.warn?.(`passwords: cannot read vault document (${err.message}); running locked`)
          store = new VaultStore({ path: storePath, doc: { version: 1, header: null, entries: [] }, vaultKey: null })
        }
      }
      return store
    }
    async function readManagedKey() {
      if (!credentials) throw new Error('DSH credentials service is unavailable')
      const record = await credentials.readRecord(MANAGED_KEY)
      if (record === undefined) return null
      if (record?.kind !== 'grant' || record.payload?.version !== 1
        || typeof record.payload?.key !== 'string' || !record.payload.key) {
        throw new Error('managed vault key record is malformed')
      }
      return record.payload.key
    }
    async function ensureManagedKey() {
      const existing = await readManagedKey()
      if (existing) return existing
      const candidate = randomBytes(32).toString('base64url')
      await credentials.modifyRecord(MANAGED_KEY, async current => current === undefined
        ? { kind: 'grant', payload: { version: 1, key: candidate } }
        : undefined)
      const key = await readManagedKey()
      if (!key) throw new Error('managed vault key could not be persisted in the host credential store')
      return key
    }
    async function initManagedVault() {
      const s = loadStore()
      if (loadError) return
      if (!s.doc.header) {
        const key = await ensureManagedKey()
        const fresh = await VaultStore.createNew({ path: storePath, masterPassword: key })
        await fresh.save()
        store = fresh
        await audit.append({ actor: 'system', action: 'provision-managed-vault' })
      } else if (s.doc.header.managed === true) {
        const key = await readManagedKey()
        if (!key) throw new Error('this managed vault has no matching key in the host credential store')
        await s.unlock(key)
      } else if (s.empty) {
        // Preserve an empty legacy document, then provision the managed vault.
        fs.copyFileSync(storePath, `${storePath}.legacy-${Date.now()}.bak`)
        const key = await ensureManagedKey()
        const fresh = await VaultStore.createNew({ path: storePath, masterPassword: key })
        await fresh.save()
        store = fresh
        await audit.append({ actor: 'system', action: 'migrate-empty-legacy-vault' })
      } else {
        legacyPending = true
        return
      }
      resyncEnv()
      retool()
    }
    function resyncEnv({ strict = false } = {}) {
      if (envRegistration) { envRegistration(); envRegistration = null }
      activeEnvNames = []
      const s = loadStore()
      const pol = policyStore.get()
      if (!s.unlocked || pol.accessMode === 'sealed' || pol.envExport === false || config.disableEnvExport) return true
      const candidates = s.envEntries().filter(c => c.sensitivity !== 'high')
      if (!candidates.length) return true
      const variables = {}
      for (const c of candidates) variables[c.env] = { description: `Passwords credential for ${c.title}` }
      try {
        envRegistration = ctx.shellEnv.register({
          name: 'passwords',
          variables,
          resolve() {
            const cur = loadStore()
            if (!cur.unlocked) return {}
            if (!fs.existsSync(cur.path)) { cur.lock(); return {} }
            const out = {}
            for (const c of cur.envEntries()) {
              if (c.sensitivity === 'high' || !variables[c.env]) continue
              try {
                const value = cur.get(c.id)?.field(c.field)
                if (value !== undefined) out[c.env] = value
              } catch { /* skip a broken field; other variables still resolve */ }
            }
            return out
          },
        })
        activeEnvNames = Object.keys(variables)
        return true
      } catch (err) {
        envRegistration = null
        ctx.logger?.warn?.(`passwords: $DSH_* registration rejected (${err?.message ?? err})`)
        if (strict) throw new Error(`$DSH_* registration rejected: ${err?.message ?? err}`)
        return false
      }
    }
    function serializeMutation(operation) {
      const run = mutationQueue.then(operation)
      mutationQueue = run.then(() => undefined, () => undefined)
      return run
    }
    async function transactNow(mutator) {
      const s = loadStore()
      if (!s.unlocked) throw Object.assign(new Error('vault is locked'), { code: 'locked' })
      const beforeDoc = JSON.parse(JSON.stringify(s.doc))
      const beforeDirty = s._dirty
      try {
        const result = await mutator(s)
        resyncEnv({ strict: true })
        await s.save()
        return result
      } catch (err) {
        s.doc = beforeDoc
        s._dirty = beforeDirty
        resyncEnv()
        throw err
      }
    }
    const transact = mutator => serializeMutation(() => transactNow(mutator))
    function retool() {
      if (toolDisposer) { try { toolDisposer() } catch { /* already gone */ } toolDisposer = null }
      toolDisposer = registerModelTools({
        ctx,
        store: loadStore,
        policy: () => policyStore.get(),
        ledger,
        loginPrompts,
        audit: (actor, data) => audit.append({ ...data, actor }),
        transact,
      })
      noteAudit({ actor: 'system', action: 'retool', detail: `accessMode=${policyStore.get().accessMode}` })
    }
    // Defense in depth: re-check live policy and target ownership at call time.
    ctx.on('tools/pre-execute', (exec, next) => {
      if (!exec?.name?.startsWith('passwords_')) return next()
      const s = loadStore()
      const args = exec.arguments ?? {}
      let meta = {}
      if (typeof args.id === 'string') {
        const entry = s.get(args.id)
        if (entry) meta = { sensitivity: entry.sensitivity, origin: entry.tags?.includes('model') ? 'model' : 'operator' }
      }
      const decision = checkModelAccess(policyStore.get(), exec.name, meta)
      if (!decision.allowed) {
        noteAudit({ actor: 'model', action: `denied:${exec.name}`, entryId: args.id ?? args.env ?? null, detail: decision.reason })
        return { kind: 'deny', reason: decision.reason }
      }
      if (decision.ask) {
        noteAudit({ actor: 'model', action: `ask:${exec.name}`, entryId: args.id ?? null, detail: decision.reason })
        return {
          kind: 'ask',
          reason: decision.reason,
          displayReason: {
            en: `Passwords: the assistant wants to read the plaintext value of entry ${args.id ?? '?'} (field: ${args.field ?? 'primary secret'}). Reason given: ${String(args.reason ?? '(none)')}`,
            zh: `Passwords：助手请求读取条目 ${args.id ?? '?'} 的明文值（字段：${args.field ?? '主密钥字段'}）。给出的理由：${String(args.reason ?? '（未给出）')}`,
          },
        }
      }
      return next()
    })
    ctx.systemPrompt?.section({
      name: 'passwords',
      order: 140,
      text: () => {
        const pol = policyStore.get()
        const lines = [
          '## Passwords credential vault (this is YOUR assistant vault; encrypted at rest)',
          `- Access mode: ${pol.accessMode.toUpperCase()}${pol.accessMode === 'sealed' ? ' — vault tools are not registered.' : '.'}`,
          `- Plaintext reveal posture: ${String(pol.modelReveal).toUpperCase()}${pol.modelReveal === 'ask' ? ' — every passwords_reveal call needs a one-time human approval.' : pol.modelReveal === 'allow' ? ' — reveals run unattended; still prefer env refs.' : ' — no plaintext ever reaches you; $DSH_* env refs are the only consumption path.'}`,
          'Storing: when the user hands you a credential and confirms it works (or you validate it), call passwords_add with the plaintext in fields — it is encrypted immediately and never echoed back. You own what you store (tagged model).',
          'Consuming — choose the form by usability: if the secret is only needed to RUN something, prefer the out-of-band path: reference its $DSH_* variable in a shell command (the host substitutes at execution; value never enters the transcript). If you genuinely must SEE the plaintext (e.g. to write it into a config file the user requested), call passwords_reveal with a clear one-line reason.',
          'Discover names via passwords_list; check metadata via passwords_get (masked, plus which fields exist); declare intent via passwords_intent before first use of an env var.',
          'High-sensitivity entries are human-only: invisible to you, never injected, never revealable to you. Do not attempt to reconstruct them.',
          'Vault access is provisioned automatically by the host credential store; never ask the user to configure or reveal a vault master passphrase.',
        ]
        lines.push(pol.autoCapture
          ? 'autoCapture is ON: if a credential appears in the conversation and the user wants it kept, store it via passwords_add without being asked each time.'
          : 'autoCapture is OFF: store credentials when the user asks or clearly intends persistence, not merely from observing them.')
        if (pol.accessMode !== 'sealed' && pol.modelReveal !== 'deny') lines.push('Headless browser login: when a site needs an account, call passwords_login with the site URL. If the vault already has a login for that site, it is used directly; otherwise the operator gets the password-vault login card and the account and password they type are returned to you to fill the login form. Never invent credentials.')
        return lines.join('\n')
      },
    })
    class PasswordsGateway extends TypertRemoteService {
      constructor(context) { super(context, 'passwords') }
      status() {
        if (!managedReady) return managedInit.then(() => this.status())
        const s = loadStore()
        const pol = policyStore.get()
        return {
          exists: Boolean(s.doc.header),
          locked: !s.unlocked,
          corrupted: Boolean(loadError),
          ...(loadError ? { loadError } : {}),
          entries: s.size,
          accessMode: pol.accessMode,
          modelReveal: pol.modelReveal,
          policy: pol,
          managed: true,
          ready: managedReady,
          operationError,
          legacyPending,
          envVariables: s.unlocked && pol.accessMode !== 'sealed' && pol.envExport && !config.disableEnvExport
            ? [...activeEnvNames] : [],
          ...(policyStore.lastError ? { policyError: String(policyStore.lastError.message ?? policyStore.lastError) } : {}),
        }
      }
      list() {
        const s = loadStore()
        return s.unlocked ? s.entries().map(e => ({
          ...e.summary(),
          notes: (() => { try { return e.field('__notes__') } catch { return undefined } })(),
        })) : []
      }
      reveal(id, field) {
        const s = loadStore()
        if (!s.unlocked) return { ok: false, error: 'vault is locked' }
        const e = s.get(id)
        if (!e) return { ok: false, error: 'not found' }
        const value = e.field(field)
        noteAudit({ actor: 'operator', action: 'reveal', entryId: id, title: e.title, fields: [field] })
        return { ok: true, value }
      }
      async add(title, kind, sensitivity, env, envField, tags, fields, notes) {
        const s = loadStore()
        if (!s.unlocked) return { ok: false, error: 'vault is locked' }
        try {
          const created = await transact(live => live.add({
            title, kind, sensitivity, env: env || undefined, envField,
            tags: Array.isArray(tags) ? tags.filter(tag => tag !== 'model') : [],
            fields: fields ?? {}, notes,
          }))
          await audit.append({ actor: 'operator', action: 'add', entryId: created.id, title, fields: Object.keys(fields ?? {}) })
          return { ok: true, id: created.id }
        } catch (err) { return { ok: false, error: err.message } }
      }
      async update(id, patch) {
        const s = loadStore()
        if (!s.unlocked) return { ok: false, error: 'vault is locked' }
        try {
          const merged = { ...(patch ?? {}) }
          if (merged.notes !== undefined) {
            merged.fields = { ...(merged.fields ?? {}), __notes__: merged.notes }
            delete merged.notes
          }
          if (Array.isArray(merged.tags)) merged.tags = merged.tags.filter(tag => tag !== 'model')
          const patched = await transact(live => live.update(id, merged))
          await audit.append({ actor: 'operator', action: 'update', entryId: id, title: patched.title, fields: Object.keys(merged.fields ?? {}) })
          return { ok: true }
        } catch (err) { return { ok: false, error: err.message } }
      }
      async remove(id) {
        const s = loadStore()
        if (!s.unlocked) return { ok: false, error: 'vault is locked' }
        const e = s.get(id)
        if (!e) return { ok: false, error: 'not found' }
        await transact(live => { if (!live.remove(id)) throw new Error('not found') })
        await audit.append({ actor: 'operator', action: 'delete', entryId: id, title: e.title })
        return { ok: true }
      }
      getPolicy() { return policyStore.get() }
      async setPolicy(accessMode, autoCapture, totpViaModel, envExport, modelReveal, revealRequiresConfirm) {
        const patch = {}
        if (ACCESS_MODES.includes(accessMode)) patch.accessMode = accessMode
        if (typeof autoCapture === 'boolean') patch.autoCapture = autoCapture
        if (typeof totpViaModel === 'boolean') patch.totpViaModel = totpViaModel
        if (typeof envExport === 'boolean') patch.envExport = envExport
        if (REVEAL_MODES.includes(modelReveal)) patch.modelReveal = modelReveal
        if (typeof revealRequiresConfirm === 'boolean') patch.revealRequiresConfirm = revealRequiresConfirm
        const next = await policyStore.set(patch)
        retool(); resyncEnv()
        await audit.append({ actor: 'operator', action: 'set-policy', detail: Object.keys(patch).join(',') })
        return next
      }
      async recentAudit(limit) { return audit.recent(Math.min(Number(limit) || 30, 200)) }
      async verifyAudit() { return audit.verify() }
      async verifyVault() {
        const s = loadStore()
        if (!s.unlocked) return { ok: false, error: 'vault is locked' }
        const broken = []
        for (const e of s.entries()) {
          for (const f of e.fieldNames()) {
            try { e.field(f) } catch (err) { broken.push({ id: e.id, title: e.title, field: f, error: err.message }) }
          }
        }
        const metadata = s.verifyMetadata()
        return { ok: broken.length === 0 && metadata.ok, broken, metadata, total: s.size }
      }
      loginPromptPending() { return loginPrompts.list() }
      async loginPromptAnswer(requestId, account, password, saved) {
        const ok = loginPrompts.answer(requestId, { account, password, saved })
        if (ok) await audit.append({ actor: 'operator', action: 'login-prompt-answer', detail: requestId })
        return { ok }
      }
      async loginPromptCancel(requestId) {
        const ok = loginPrompts.cancel(requestId)
        if (ok) await audit.append({ actor: 'operator', action: 'login-prompt-cancel', detail: requestId })
        return { ok }
      }
    }
    markRemoteMethods(PasswordsGateway, [
      'status', 'list', 'reveal', 'add', 'update', 'remove',
      'getPolicy', 'setPolicy', 'recentAudit', 'verifyAudit', 'verifyVault',
      'loginPromptPending', 'loginPromptAnswer', 'loginPromptCancel',
    ])
    new PasswordsGateway(ctx)
    note('plugin loaded')
    retool()
    managedInit = initManagedVault().then(() => {
      note(legacyPending ? 'legacy non-empty vault needs migration' : 'managed encrypted vault ready')
    }).catch(err => {
      operationError = String(err?.message ?? err)
      note(`managed vault unavailable: ${operationError}`)
    }).finally(() => { managedReady = true })
    ctx.effect(() => () => {
      if (toolDisposer) { try { toolDisposer() } catch { /* noop */ } }
      if (envRegistration) { try { envRegistration() } catch { /* noop */ } }
      loginPrompts.dispose()
    }, 'passwords teardown')
  },
}
export default plugin
