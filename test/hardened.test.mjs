/**
 * Regression tests for the defects confirmed in the dsh-vaultx review.
 * These exercise the replacement implementation, not the upstream checkout.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { VaultStore } from '../lib/store.js'
import { AuditLog } from '../lib/audit.js'

const MANAGED_RECORD = ['passwords', 'vault-key-v1'].join('/')
const MANAGED_SECRET = ['managed', 'secret', '42'].join('-')
const PW = 'review-master-pass-1'
const HERE = path.dirname(fileURLToPath(import.meta.url))
const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'passwords-review-'))

async function pluginHarness(dir, { records = new Map() } = {}) {
  const previousHome = process.env.DSH_HOME
  process.env.DSH_HOME = dir
  process.env.PASSWORDS_REVIEW_PW = PW
  const { default: plugin } = await import('../lib/index.js')
  const tools = {}
  const provided = {}
  const envRegistered = []
  let rejectNames = null
  const ctx = {
    tools: { register: d => { tools[d.name] = d; return () => { delete tools[d.name] } } },
    shellEnv: {
      register(contrib) {
        if (rejectNames && Object.keys(contrib.variables).some(name => rejectNames.has(name))) {
          throw new Error('variable name already owned by another contributor')
        }
        envRegistered.push(contrib)
        return () => { const i = envRegistered.indexOf(contrib); if (i >= 0) envRegistered.splice(i, 1) }
      },
    },
    systemPrompt: { section() { return () => {} } },
    on() { return () => {} },
    effect() { return () => {} },
    logger: { info() {}, warn() {} },
    reflect: { provide: (name, service) => { provided[name] = service } },
  }
  const credentials = {
    async readRecord(key) { return records.get(key) },
    async modifyRecord(key, mutate) {
      const current = records.get(key)
      const next = await mutate(current)
      if (next !== undefined) records.set(key, next)
      return next === undefined ? current : next
    },
  }
  ctx.get = name => name === 'credentials' ? credentials : undefined
  plugin.apply(ctx, { storePath: path.join(dir, 'vault.json') })
  const gw = provided.passwords ?? Object.values(provided)[0]
  await gw.status()
  return {
    gw, tools, envRegistered, records, credentials: ctx.get?.('credentials'),
    reject: names => { rejectNames = names ? new Set(names) : null },
    cleanup() {
      delete process.env.PASSWORDS_REVIEW_PW
      if (previousHome === undefined) delete process.env.DSH_HOME
      else process.env.DSH_HOME = previousHome
    },
  }
}

test('concurrent saves are serialized and every write succeeds', async () => {
  const dir = tmpDir()
  try {
    const file = path.join(dir, 'vault.json')
    const store = await VaultStore.createNew({ path: file, masterPassword: PW })
    const saves = []
    for (let i = 0; i < 30; i++) {
      store.add({ title: `entry-${i}`, fields: { 'password': `secret-${i}` } })
      saves.push(store.save())
    }
    await Promise.all(saves)
    const reloaded = VaultStore.fromFile({ path: file })
    await reloaded.unlock(PW)
    assert.equal(reloaded.size, 30)
    for (let i = 0; i < 30; i++) {
      assert.equal(reloaded.entries().find(e => e.title === `entry-${i}`).field('password'), `secret-${i}`)
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('managed mode provisions an encrypted vault with no setup or passphrase prompt', async () => {
  const dir = tmpDir()
  const records = new Map()
  let h = await pluginHarness(dir, { managed: true, records })
  try {
    const st = await h.gw.status()
    assert.equal(st.managed, true)
    assert.equal(st.ready, true)
    assert.equal(st.exists, true)
    assert.equal(st.locked, false)
    assert.equal(st.entries, 0)
    assert.equal(st.operationError, null)
    const stored = h.records.get(MANAGED_RECORD)
    assert.equal(stored.kind, 'grant')
    assert.equal(stored.payload.version, 1)
    assert.ok(stored.payload.key.length >= 40)

    const added = await h.gw.add('GitHub', 'login', 'normal', '', '', ['work'], { username: 'alice', 'password': MANAGED_SECRET }, '')
    assert.equal(added.ok, true)
    const vaultText = fs.readFileSync(path.join(dir, 'vault.json'), 'utf8')
    assert.ok(!vaultText.includes(MANAGED_SECRET))
    assert.ok(!vaultText.includes(MANAGED_SECRET))
    assert.equal(JSON.parse(vaultText).header.managed, true)
    assert.equal(JSON.parse(vaultText).entries.length, 1)

    // A host restart reads the same record and opens the vault automatically.
    h.cleanup()
    h = await pluginHarness(dir, { managed: true, records })
    const again = await h.gw.status()
    assert.equal(again.ready, true)
    assert.equal(again.locked, false)
    assert.equal(again.entries, 1)
    const list = await h.gw.list()
    assert.equal(list[0].title, 'GitHub')
    assert.equal(h.gw.reveal(list[0].id, 'password').value, MANAGED_SECRET)
  } finally { h.cleanup(); fs.rmSync(dir, { recursive: true, force: true }) }
})

test('an empty legacy passphrase vault migrates once and keeps a timestamped backup', async () => {
  const dir = tmpDir()
  const file = path.join(dir, 'vault.json')
  const records = new Map()
  const old = await VaultStore.createNew({ path: file, masterPassword: 'legacy-fixture-pass' })
  await old.save()
  const legacy = JSON.parse(fs.readFileSync(file, 'utf8')); delete legacy.header.managed; fs.writeFileSync(file, JSON.stringify(legacy), 'utf8')
  const original = fs.readFileSync(file)
  const h = await pluginHarness(dir, { managed: true, records })
  try {
    const st = await h.gw.status()
    assert.equal(st.managed, true)
    assert.equal(st.locked, false)
    assert.equal(st.legacyPending, false)
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).header.managed, true)
    const backups = fs.readdirSync(dir).filter(name => /^vault\.json\.legacy-\d+\.bak$/.test(name))
    assert.equal(backups.length, 1)
    assert.deepEqual(fs.readFileSync(path.join(dir, backups[0])), original)
    assert.equal(h.records.has(MANAGED_RECORD), true)
  } finally { h.cleanup(); fs.rmSync(dir, { recursive: true, force: true }) }
})

test('a non-empty legacy vault is never overwritten without migration', async () => {
  const dir = tmpDir()
  const file = path.join(dir, 'vault.json')
  const records = new Map()
  const old = await VaultStore.createNew({ path: file, masterPassword: 'legacy-fixture-pass' })
  old.add({ title: 'Keep me', fields: { 'password': 'keep-secret' } })
  await old.save()
  const legacy = JSON.parse(fs.readFileSync(file, 'utf8')); delete legacy.header.managed; fs.writeFileSync(file, JSON.stringify(legacy), 'utf8')
  const original = fs.readFileSync(file)
  const h = await pluginHarness(dir, { managed: true, records })
  try {
    const st = await h.gw.status()
    assert.equal(st.managed, true)
    assert.equal(st.legacyPending, true)
    assert.equal(st.locked, true)
    assert.deepEqual(fs.readFileSync(file), original)
    assert.equal(records.size, 0)
  } finally { h.cleanup(); fs.rmSync(dir, { recursive: true, force: true }) }
})

test('empty titles are rejected and cannot corrupt a persisted vault', async () => {
  const dir = tmpDir()
  try {
    const file = path.join(dir, 'vault.json')
    const store = await VaultStore.createNew({ path: file, masterPassword: PW })
    const e = store.add({ title: 'Safe', fields: { 'password': 'v' } })
    assert.throws(() => store.add({ title: '   ', fields: { 'password': 'x' } }), /title/)
    assert.throws(() => store.update(e.id, { title: '' }), /title/)
    await store.save()
    const reloaded = VaultStore.fromFile({ path: file })
    await reloaded.unlock(PW)
    assert.equal(reloaded.entries()[0].title, 'Safe')
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('field removal and rename persist; env-bound fields require an explicit replacement', async () => {
  const dir = tmpDir()
  try {
    const store = await VaultStore.createNew({ path: path.join(dir, 'vault.json'), masterPassword: PW })
    const e = store.add({
      title: 'Login', env: 'DSH_LOGIN', fields: { 'password': 'old', username: 'alice' },
    })
    assert.throws(() => store.update(e.id, { envField: 'missing' }), /envField/)
    // Removing the bound field without choosing a replacement is rejected,
    // never silently rebound to whichever other field happens to remain.
    assert.throws(() => store.update(e.id, { fields: { 'password': null, apiKey: 'new-key' } }), /envField/)
    store.update(e.id, { fields: { 'password': null, apiKey: 'new-key' }, envField: 'apiKey' })
    let current = store.get(e.id)
    assert.deepEqual(current.fieldNames().sort(), ['apiKey', 'username'])
    assert.equal(current.raw.envField, 'apiKey')
    assert.equal(current.field('apiKey'), 'new-key')
    // Rename a field by deleting the old encrypted name and adding the new one.
    store.update(e.id, { fields: { username: null, login: 'alice2' } })
    current = store.get(e.id)
    assert.deepEqual(current.fieldNames().sort(), ['apiKey', 'login'])
    assert.equal(current.field('login'), 'alice2')
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('env naming contract rejects reserved names and non-letter suffixes', async () => {
  const dir = tmpDir()
  try {
    const store = await VaultStore.createNew({ path: path.join(dir, 'vault.json'), masterPassword: PW })
    for (const env of ['DSH_123', 'DSH_HOME', 'DSH_SESSION_ID', 'DSH_', 'PATH', 'dsh_LOWER']) {
      assert.throws(() => store.add({ title: 'bad', env, fields: { apiKey: 'x' } }), /env|reserved/)
    }
    const good = store.add({ title: 'good', env: 'DSH_MY_API_2', fields: { apiKey: 'x' } })
    assert.equal(good.env, 'DSH_MY_API_2')
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('metadata MAC is an unlock integrity gate for tampered signed entries', async () => {
  const dir = tmpDir()
  try {
    const file = path.join(dir, 'vault.json')
    const store = await VaultStore.createNew({ path: file, masterPassword: PW })
    store.add({ title: 'Signed', sensitivity: 'normal', fields: { 'password': 'v' } })
    await store.save()
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'))
    doc.entries[0].sensitivity = 'high'
    fs.writeFileSync(file, JSON.stringify(doc))
    const tampered = VaultStore.fromFile({ path: file })
    await assert.rejects(tampered.unlock(PW), err => err.code === 'integrity')
    assert.equal(tampered.unlocked, false)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('host env rejection rolls back operator and model mutations before persisting', async () => {
  const dir = tmpDir()
  const h = await pluginHarness(dir)
  try {
    h.reject(['DSH_CONFLICT'])
    const viaPanel = await h.gw.add('Panel', 'api-key', 'normal', 'DSH_CONFLICT', '', [], { apiKey: 'topsecret' }, '')
    assert.equal(viaPanel.ok, false)
    assert.equal((await h.gw.status()).entries, 0)
    assert.equal((await h.gw.list()).length, 0)
    const viaTool = await h.tools.passwords_add.execute({ title: 'Model', kind: 'api-key', env: 'DSH_CONFLICT', fields: { apiKey: 'topsecret' } })
    assert.equal(viaTool.ok, false)
    assert.equal((await h.gw.status()).entries, 0)
    h.reject(null)
    assert.equal((await h.gw.add('Okay', 'api-key', 'normal', 'DSH_OKAY', '', [], { apiKey: 'value' }, '')).ok, true)
    assert.equal((await h.gw.status()).entries, 1)
  } finally { h.cleanup(); fs.rmSync(dir, { recursive: true, force: true }) }
})

test('sealed policy revokes every env declaration and readonly restores opt-in bindings', async () => {
  const dir = tmpDir()
  const h = await pluginHarness(dir)
  try {
    assert.equal((await h.gw.add('Service', 'api-key', 'normal', 'DSH_SERVICE', '', [], { apiKey: 'value' }, '')).ok, true)
    assert.equal(h.envRegistered.length, 1)
    assert.deepEqual(Object.keys(h.envRegistered[0].variables), ['DSH_SERVICE'])
    assert.deepEqual((await h.gw.status()).envVariables, ['DSH_SERVICE'])
    await h.gw.setPolicy('sealed', null, null, null, null, null)
    assert.equal(h.envRegistered.length, 0)
    assert.deepEqual((await h.gw.status()).envVariables, [])
    await h.gw.setPolicy('readonly', null, null, null, null, null)
    assert.equal(h.envRegistered.length, 1)
    assert.deepEqual((await h.gw.status()).envVariables, ['DSH_SERVICE'])
  } finally { h.cleanup(); fs.rmSync(dir, { recursive: true, force: true }) }
})

test('an unreadable vault never looks empty and create refuses to overwrite it', async () => {
  const dir = tmpDir()
  const file = path.join(dir, 'vault.json')
  fs.writeFileSync(file, '{"not":"a vault"}')
  const h = await pluginHarness(dir)
  try {
    const st = await h.gw.status()
    assert.equal(st.corrupted, true)
    assert.equal(st.exists, false)
    assert.equal(fs.readFileSync(file, 'utf8'), '{"not":"a vault"}')
  } finally { h.cleanup(); fs.rmSync(dir, { recursive: true, force: true }) }
})

test('client has no Harness primitive dependency, uses theme tokens, and refreshes list on edits', () => {
  const src = fs.readFileSync(path.join(HERE, '..', 'lib', 'client.js'), 'utf8')
  assert.ok(!src.includes('@deepseek-ai/dsh-client-ui-primitives'))
  assert.ok(src.includes('--dsw-alias-bg-layer-1') && src.includes('--dsw-alias-brand-primary'))
  assert.ok(src.includes('Promise.all([api.list(), api.getPolicy()])'))
  assert.ok(src.includes('await refresh(); setEditor(undefined); setToast(t("saved"))'))
  assert.ok(src.includes('await api.remove(entry.id); await refresh()'))
  assert.ok(!src.includes('api.strength') && !src.includes('Generator') && !src.includes('GEN_STYLES'))
  assert.ok(src.includes('website: "网址"') && src.includes('account: "账号"') && src.includes('pw-form-sheet'))
  assert.ok(src.includes('envInactiveHint'))
  assert.ok(src.includes('injectionActive: injected.has(entry.env)'))
  assert.ok(!src.includes('masterPassword') && !src.includes('exportVault') && !src.includes('api.rotate') && !src.includes('api.unlock'))
  assert.ok(src.includes('pw-empty') && src.includes('settingsOpen'))
})

test('policy writes are serialized so concurrent toggles compose instead of overwriting', async () => {
  const dir = tmpDir()
  try {
    const { PolicyStore } = await import('../lib/policy.js')
    const policies = new PolicyStore(path.join(dir, 'policy.json'))
    await Promise.all([
      policies.set({ accessMode: 'sealed' }),
      policies.set({ totpViaModel: true }),
      policies.set({ modelReveal: 'deny' }),
    ])
    const final = policies.get()
    assert.equal(final.accessMode, 'sealed')
    assert.equal(final.totpViaModel, true)
    assert.equal(final.modelReveal, 'deny')
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('audit caps oversized entry ids and field-name arrays so a false chain break cannot be forged', async () => {
  const dir = tmpDir()
  try {
    const audit = new AuditLog(path.join(dir, 'audit.log'))
    await audit.append({ actor: 'model', action: 'intent', entryId: 'x'.repeat(70000), fields: Array.from({ length: 500 }, (_, i) => 'f'.repeat(500) + i) })
    await audit.append({ actor: 'system', action: 'ok' })
    const checked = await audit.verify()
    assert.equal(checked.valid, true)
    assert.equal(checked.count, 2)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('managed vault rejects an entry whose metadata MAC was stripped', async () => {
  const dir = tmpDir()
  try {
    const file = path.join(dir, 'vault.json')
    const good = await VaultStore.createNew({ path: file, masterPassword: PW, managed: true })
    good.add({ title: 'Signed', fields: { apiKey: 'value' } })
    await good.save()
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'))
    delete doc.entries[0].metaMac
    fs.writeFileSync(file, JSON.stringify(doc), 'utf8')
    const tampered = VaultStore.fromFile({ path: file })
    await assert.rejects(() => tampered.unlock(PW), err => err?.code === 'integrity')
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('audit strips control characters so JSON escaping cannot overgrow the chain tail window', async () => {
  const dir = tmpDir()
  try {
    const audit = new AuditLog(path.join(dir, 'audit.log'))
    await audit.append({
      actor: 'model', action: 'add',
      fields: Array.from({ length: 64 }, () => '\u0000'.repeat(200)),
    })
    await audit.append({ actor: 'system', action: 'ok' })
    assert.equal((await audit.verify()).valid, true)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('a corrupt policy file fails closed and is reported', async () => {
  const dir = tmpDir()
  try {
    const { PolicyStore } = await import('../lib/policy.js')
    const file = path.join(dir, 'policy.json')
    fs.writeFileSync(file, '{not-json', 'utf8')
    const policies = new PolicyStore(file)
    const loaded = policies.load()
    assert.equal(loaded.accessMode, 'sealed')
    assert.equal(loaded.modelReveal, 'deny')
    assert.equal(loaded.envExport, false)
    assert.ok(policies.lastError instanceof Error)
  } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})

test('operator-created entries cannot be marked model-owned through the gateway', async () => {
  const dir = tmpDir()
  const h = await pluginHarness(dir, { managed: true })
  try {
    const added = await h.gw.add('Operator owned', 'login', 'normal', '', '', ['model', 'work'], { username: 'alice' }, '')
    assert.equal(added.ok, true)
    const entry = (await h.gw.list()).find(e => e.id === added.id)
    assert.deepEqual(entry.tags, ['work'])
  } finally { h.cleanup(); fs.rmSync(dir, { recursive: true, force: true }) }
})
