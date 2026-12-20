/**
 * Model-tool behavior tests — registerModelTools against a mocked ctx.
 * These lock the fusion's hard invariants at the tool level, not just the
 * policy function: NO tool result may contain a plaintext secret value.
 * Run: node --test test/tools.test.mjs
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { VaultStore } from '../lib/store.js'
import { PolicyStore } from '../lib/policy.js'
import { registerModelTools, ConfirmationLedger } from '../lib/tools.js'

const PW = 'tool-master-123456'

function tmpDir() { return fs.mkdtempSync(path.join(os.tmpdir(), 'passwords-tools-')) }

function makeEnv({ accessMode = 'readonly', totpViaModel = false, revealPolicy } = {}) {
  const dir = tmpDir()
  const store = VaultStore.createNew({ path: path.join(dir, 'vault.json'), masterPassword: PW })
  const registered = new Map()
  const audits = []
  const ctx = { tools: { register: def => { registered.set(def.name, def); return () => registered.delete(def.name) } } }
  const policyStore = new PolicyStore(path.join(dir, 'policy.json'))
  policyStore.load()
  return {
    dir,
    register: async () => {
      const s = await store
      await s.add({ title: 'OpenAI', kind: 'api-key', sensitivity: 'normal', env: 'DSH_OPENAI', fields: { apiKey: 'sk-REAL-SECRET-999' } })
      await s.add({ title: 'GitHub', kind: 'login', sensitivity: 'high', fields: { password: 'high-value-123' } })
      await s.add({ title: 'Vault', kind: 'totp', sensitivity: 'normal', fields: { totp: 'JBSWY3DPEHPK3PXP' } })
      const policy = new PolicyStore(path.join(dir, 'policy.json'))
      policy.load(); await policy.set({ accessMode, totpViaModel, ...(revealPolicy ? { modelReveal: revealPolicy } : {}) })
      const disposer = registerModelTools({
        ctx, store: () => s, policy: () => policy.get(),
        ledger: new ConfirmationLedger(),
        audit: async (_a, e) => { audits.push(e) },
      })
      return { s, policy, disposer, registered }
    },
    audits, registered, ctx,
  }
}

async function ready(env) { return env.register() }

test('readonly registers read + create + reveal; not set/delete', async () => {
  const { registered } = await ready(makeEnv({ accessMode: 'readonly' }))
  assert.ok(registered.has('passwords_list') && registered.has('passwords_get') && registered.has('passwords_intent'))
  assert.ok(registered.has('passwords_add'), 'assistant must be able to store')
  assert.ok(registered.has('passwords_reveal'), 'reveal exists under ask posture (gated by approval, not absent)')
  assert.ok(!registered.has('passwords_set'))
  assert.ok(!registered.has('passwords_delete'))
})

test('reveal registration follows modelReveal: deny removes it', async () => {
  const { registered } = await ready(makeEnv({ accessMode: 'readonly' , revealPolicy: 'deny'}))
  assert.ok(!registered.has('passwords_reveal'))
  const allowed = await ready(makeEnv({ accessMode: 'readonly' }))
  assert.ok(allowed.registered.has('passwords_reveal'))
})

test('sealed registers NOTHING', async () => {
  const { registered } = await ready(makeEnv({ accessMode: 'sealed' }))
  assert.equal(registered.size, 0)
})

test('passwords_list output contains NO plaintext secret of any entry', async () => {
  const { registered } = await ready(makeEnv())
  const result = await registered.get('passwords_list').execute({})
  const dump = JSON.stringify(result)
  assert.ok(!dump.includes('sk-REAL-SECRET-999'), 'apiKey leaked to model tool result!')
  assert.ok(!dump.includes('high-value-123'), 'high entry leaked!')
  assert.ok(!dump.includes('JBSWY3DPEHPK3PXP'), 'totp secret leaked!')
  assert.ok(dump.includes('OpenAI'), 'titles are fine to show')
  // high entry invisible entirely
  assert.ok(!dump.includes('GitHub'))
})

test('passwords_get is masked — mask present, plaintext absent', async () => {
  const { registered } = await ready(makeEnv())
  const entries = (await registered.get('passwords_list').execute({})).entries
  const openai = entries.find(e => e.title === 'OpenAI')
  const r = await registered.get('passwords_get').execute({ id: openai.id })
  const dump = JSON.stringify(r)
  assert.ok(!dump.includes('sk-REAL-SECRET-999'), 'get leaked plaintext!')
  assert.ok(r.entry.fields.apiKey.mask.includes('•'), 'expected a masked value')
})

test('totp tool is registered ONLY when policy allows it (withheld otherwise)', async () => {
  const off = await ready(makeEnv({ totpViaModel: false }))
  assert.ok(!off.registered.has('passwords_totp'), 'totp must not exist when withheld')
  const on = await ready(makeEnv({ totpViaModel: true }))
  assert.ok(on.registered.has('passwords_totp'))
  const v2 = (await on.registered.get('passwords_list').execute({})).entries.find(e => e.kind === 'totp')
  const ok = await on.registered.get('passwords_totp').execute({ id: v2.id })
  assert.equal(ok.ok, true)
  assert.match(ok.code, /^\d{6}$/)
})

test('model cannot touch operator-owned entries (set/delete) even in edit mode', async () => {
  const { registered, s } = await ready(makeEnv({ accessMode: 'edit' }))
  const openai = (await registered.get('passwords_list').execute({})).entries.find(e => e.title === 'OpenAI')
  const setR = await registered.get('passwords_set').execute({ id: openai.id, fields: { apiKey: 'hijack' } })
  assert.equal(setR.ok, false, 'operator entry must be immune to model set')
  assert.ok(/operator-owned/.test(setR.note))

  // a model-created entry: delete needs the two-phase confirm
  const created = await registered.get('passwords_add').execute({ title: 'Mine', fields: { apiKey: 'value' } })
  assert.equal(created.ok, true)
  const del1 = await registered.get('passwords_delete').execute({ id: created.id })
  assert.equal(del1.ok, false)
  assert.ok(del1.confirmToken, 'first delete call must mint a confirmation token')
  const del2 = await registered.get('passwords_delete').execute({ id: created.id, confirm: del1.confirmToken })
  assert.equal(del2.ok, true)
  assert.equal(s.get(created.id), undefined, 'confirmed delete must remove')
})

test('confirm token is single-use and id-bound', async () => {
  const { registered, s } = await ready(makeEnv({ accessMode: 'edit' }))
  const a = await registered.get('passwords_add').execute({ title: 'A', fields: { apiKey: 'a' } })
  const b = await registered.get('passwords_add').execute({ title: 'B', fields: { apiKey: 'b' } })
  const t1 = (await registered.get('passwords_delete').execute({ id: a.id })).confirmToken
  // re-issue supersedes
  const t1b = (await registered.get('passwords_delete').execute({ id: a.id })).confirmToken
  assert.notEqual(t1, t1b)
  // token for A must not work on B
  assert.equal((await registered.get('passwords_delete').execute({ id: b.id, confirm: t1b })).ok, false)
  // consuming works, second consume fails
  assert.equal((await registered.get('passwords_delete').execute({ id: a.id, confirm: t1b })).ok, true)
  assert.equal((await registered.get('passwords_delete').execute({ id: b.id, confirm: t1b })).ok, false)
})

test('intent records audit and is always registered', async () => {
  const env = makeEnv({ accessMode: 'readonly' })
  const { registered } = await ready(env)
  assert.ok(registered.has('passwords_intent'))
  const r = await registered.get('passwords_intent').execute({ purpose: 'deploy' })
  assert.equal(r.ok, true)
  assert.equal(env.audits.length, 1)
  assert.equal(env.audits[0].action, 'intent')
  assert.equal(env.audits[0].detail, 'deploy')
})

test('passwords_add stores plaintext securely and never echoes it back', async () => {
  const { registered, s } = await ready(makeEnv())
  const r = await registered.get('passwords_add').execute({
    title: 'GitHub PAT', kind: 'api-key', env: 'DSH_GH_TEST',
    fields: { apiKey: 'ghp-SUPER-SECRET-VALUE' }, tags: ['github'],
  })
  assert.equal(r.ok, true)
  const dump = JSON.stringify(r)
  assert.ok(!dump.includes('ghp-SUPER-SECRET-VALUE'), 'add leaked the stored value back into the tool result!')
  const entry = s.get(r.id)
  assert.equal(entry.field('apiKey'), 'ghp-SUPER-SECRET-VALUE') // encrypted round-trip works
  assert.ok(entry.tags.includes('model'), 'add must auto-tag model ownership')
  assert.equal(entry.env, 'DSH_GH_TEST')
})

test('passwords_add accepts fields as JSON string (host wire format) — regression', async () => {
  const { registered, s } = await ready(makeEnv())
  const r = await registered.get('passwords_add').execute({
    title: 'Str', kind: 'api-key', env: 'DSH_STR_TEST',
    fields: JSON.stringify({ apiKey: 'sk-string-delivered' }),
  })
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.equal(s.get(r.id).field('apiKey'), 'sk-string-delivered')
  const bad = await registered.get('passwords_add').execute({ title: 'X', fields: 'not-json' })
  assert.equal(bad.ok, false, 'garbage json must fail with guidance, not store empty')
})

test('passwords_reveal returns plaintext only via execute; high entries hidden at execute too', async () => {
  const { registered, s } = await ready(makeEnv({ accessMode: 'readonly' }))
  const e = s.add({ title: 'plain', kind: 'api-key', fields: { apiKey: 'sk-visible-test' } })
  await s.save()
  const r = await registered.get('passwords_reveal').execute({ id: e.id, field: 'apiKey', reason: 'test' })
  assert.equal(r.ok, true)
  assert.equal(r.value, 'sk-visible-test')
  const high = s.entries().find(x => x.sensitivity === 'high')
  const rh = await registered.get('passwords_reveal').execute({ id: high.id, field: 'password', reason: 'test' })
  assert.equal(rh.ok, false, 'execute-level defense: high entries not revealable')
})

test('locked vault: every tool answers with guidance, never throws', async () => {
  const dir = tmpDir()
  const { VaultStore: VS } = await import('../lib/store.js')
  const created = await VS.createNew({ path: path.join(dir, 'vault.json'), masterPassword: PW })
  await created.add({ title: 'X', fields: { password: 'p' } })
  await created.save()
  created.lock()
  const registered = new Map()
  const ctx = { tools: { register: d => { registered.set(d.name, d); return () => {} } } }
  registerModelTools({ ctx, store: () => created, policy: () => ({ accessMode: 'readonly' }), ledger: new ConfirmationLedger() })
  const argsFor = { passwords_add: { title: 't', fields: { password: 'p' } }, passwords_reveal: { id: 'x', reason: 'p' }, passwords_set: { id: 'x' }, passwords_delete: { id: 'x' } }
  for (const [name, def] of registered) {
    const r = await def.execute({ id: 'x', purpose: 'p', ...(argsFor[name] ?? {}) })
    // intent is legitimately ok:true while locked (it records only metadata)
    if (name === 'passwords_intent') { assert.equal(r.ok, true); continue }
    assert.ok(r.locked === true || r.ok === false || r.found === false, `${name} must fail soft when locked`)
  }
  const lockedList = await registered.get('passwords_list').execute({})
  assert.deepEqual(lockedList, { entries: [], locked: true }, 'locked vault must not disclose entry metadata to the model')
})
