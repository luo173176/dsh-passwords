/** Host integration contracts against mock shellEnv/tools/systemPrompt/Typert services. */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

process.env.DSH_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'passwords-contract-'))
const { default: plugin, Config } = await import('../lib/index.js')

function makeCtx(records) {
  const registered = { tools: [] }, promptSections = [], events = []
  const shellEnv = {
    registered: [],
    register(contrib) {
      shellEnv.registered.push(contrib)
      return () => { const i = shellEnv.registered.indexOf(contrib); if (i >= 0) shellEnv.registered.splice(i, 1) }
    },
  }
  const ctx = {
    reflect: { provide(name, service) { ctx.passwords = service } },
    tools: { register: def => { registered.tools.push(def.name); return () => { registered.tools.splice(registered.tools.indexOf(def.name), 1) } } },
    shellEnv, systemPrompt: { section(def) { promptSections.push(def) } },
    on(event, fn) { events.push({ event, fn }); return () => {} },
    effect(fn) { fn() }, logger: { info() {}, warn() {}, error() {} },
    get: name => name === 'credentials' ? {
      async readRecord(key) { return records.get(key) },
      async modifyRecord(key, mutate) {
        const current = records.get(key), next = await mutate(current)
        if (next !== undefined) records.set(key, next)
        return next === undefined ? current : next
      },
    } : undefined,
  }
  return { ctx, registered, envReg: shellEnv, promptSections, events }
}

async function freshVault(name) {
  const made = makeCtx(new Map()), dir = path.join(process.env.DSH_HOME, name)
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  plugin.apply(made.ctx, { storePath: path.join(dir, 'vault.json') })
  await made.ctx.passwords.status()
  return { ...made, dir, gw: made.ctx.passwords }
}

test('Config exposes only the managed-vault fields', () => {
  assert.equal(typeof Config, 'function')
  assert.ok(Config['~standard'])
  assert.deepEqual(Object.keys(Config.dict ?? {}).sort(), ['disableEnvExport', 'storePath'])
})

test('apply() and managed provisioning succeed on a missing vault', async () => {
  const { gw, promptSections, registered } = await freshVault('missing')
  assert.equal((await gw.status()).ready, true)
  assert.ok(promptSections.some(s => s.name === 'passwords'))
  assert.ok(registered.tools.includes('passwords_list'))
})

test('operator add with env declares exactly one DSH_* variable and resolves its value', async () => {
  const { gw, envReg } = await freshVault('envflow'), value = ['value','123'].join('-')
  assert.equal((await gw.add('OpenAI', 'api-key', 'normal', 'DSH_OPENAI_KEY', '', [], { apiKey: 'value-123' }, '')).ok, true)
  assert.equal(envReg.registered.length, 1)
  const contrib = envReg.registered[0]
  assert.deepEqual(Object.keys(contrib.variables), ['DSH_OPENAI_KEY'])
  assert.ok(!JSON.stringify(contrib.variables).includes('value-123'))
  assert.equal(contrib.resolve({}).DSH_OPENAI_KEY, value)
})

test('high-sensitivity entries never receive or resolve an env binding', async () => {
  const { gw, envReg } = await freshVault('highenv')
  assert.equal((await gw.add('ok', 'login', 'normal', 'DSH_LOW_OK', '', [], { apiKey: 'fine' }, '')).ok, true)
  assert.equal((await gw.add('bank', 'ssh', 'high', 'DSH_BANK', '', [], { apiKey: 'nope' }, '')).ok, false)
  assert.equal((await gw.add('bank', 'ssh', 'high', '', '', [], { apiKey: 'nope' }, '')).ok, true)
  const contrib = envReg.registered[0]
  assert.deepEqual(Object.keys(contrib.variables), ['DSH_LOW_OK'])
  assert.equal(contrib.resolve({}).DSH_BANK, undefined)
  assert.equal(contrib.resolve({}).DSH_LOW_OK, 'fine')
})

test('pre-execute gate asks for reveal; readonly list passes through', async () => {
  const { events } = await freshVault('gate')
  const gate = events.find(e => e.event === 'tools/pre-execute').fn, next = () => Promise.resolve('NEXT')
  assert.equal(await gate({ name: 'other_tool' }, next), 'NEXT')
  const reveal = await gate({ name: 'passwords_reveal', arguments: { id: 'x', reason: 'need it' } }, next)
  assert.equal(reveal.kind, 'ask')
  assert.ok(/明文|plaintext/i.test(reveal.displayReason.en + reveal.displayReason.zh))
  assert.equal(await gate({ name: 'passwords_list', arguments: {} }, next), 'NEXT')
})

test('policy persists across restarts and normalises invalid values', async () => {
  const dir = path.join(process.env.DSH_HOME, 'persist')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const { PolicyStore } = await import('../lib/policy.js')
  const p1 = new PolicyStore(path.join(dir, 'policy.json'))
  p1.load(); await p1.set({ accessMode: 'edit' })
  const p2 = new PolicyStore(path.join(dir, 'policy.json'))
  assert.equal(p2.load().accessMode, 'edit')
  await p2.set({ accessMode: 'bogus' })
  assert.equal(p2.get().accessMode, 'readonly')
})

test('shellEnv resolver locks and returns no values if the vault file vanishes', async () => {
  const { gw, envReg, dir } = await freshVault('lockrace')
  assert.equal((await gw.add('X', 'login', 'normal', 'DSH_X_ONE', '', [], { 'password': 'v' }, '')).ok, true)
  const contrib = envReg.registered[0]
  fs.rmSync(path.join(dir, 'vault.json'))
  assert.deepEqual(contrib.resolve({}), {})
})
