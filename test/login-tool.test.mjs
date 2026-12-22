/**
 * Headless-browser login tool: the host-side prompt broker and the model tool
 * that opens the operator's password-vault login card.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { LoginPromptHub, findVaultLogin } from '../lib/login-prompt.js'
import { registerModelTools, ConfirmationLedger } from '../lib/tools.js'
import { checkModelAccess } from '../lib/policy.js'

const emptyStore = () => ({ unlocked: true, entries: () => [] })

test('hub: a request is listed for the client and answer resolves the waiting tool', async () => {
  const hub = new LoginPromptHub()
  const pending = hub.request({ site: 'https://www.v2ex.com/signin', account: 'alice' })
  const list = hub.list()
  assert.equal(list.length, 1)
  assert.equal(list[0].site, 'https://www.v2ex.com/signin')
  assert.equal(list[0].account, 'alice')
  assert.equal('resolve' in list[0], false, 'the client view must not expose promise internals')
  assert.equal(hub.answer(list[0].id, { account: 'alice', password: 'pw', saved: true }), true)
  assert.deepEqual(await pending, { status: 'answered', account: 'alice', password: 'pw', saved: true })
  assert.equal(hub.list().length, 0)
  assert.equal(hub.answer(list[0].id, { account: 'x', password: 'y' }), false)
})

test('hub: cancel, timeout and abort all settle without credentials', async () => {
  const hub = new LoginPromptHub()
  const cancelled = hub.request({ site: 'https://a.example/login' })
  assert.equal(hub.cancel(hub.list()[0].id), true)
  assert.equal((await cancelled).status, 'cancelled')

  const short = new LoginPromptHub({ timeoutMs: 15 })
  assert.equal((await short.request({ site: 'https://b.example/login' })).status, 'timeout')

  const ac = new AbortController()
  const aborted = hub.request({ site: 'https://c.example/login', signal: ac.signal })
  ac.abort()
  assert.equal((await aborted).status, 'cancelled')
  assert.equal(hub.list().length, 0)
})

test('passwords_login tool waits for an answer and returns the operator-typed credentials', async () => {
  const registered = new Map()
  const hub = new LoginPromptHub()
  const ctx = { tools: { register: def => { registered.set(def.name, def); return () => {} } } }
  registerModelTools({
    ctx, store: emptyStore, policy: () => ({ accessMode: 'readonly' }),
    ledger: new ConfirmationLedger(), audit: async () => {}, loginPrompts: hub,
  })
  const def = registered.get('passwords_login')
  assert.ok(def, 'passwords_login must be registered when a hub is provided')
  const pending = def.execute({ site: 'https://www.v2ex.com/signin', account: 'alice' })
  await new Promise(resolve => setTimeout(resolve, 5))
  const list = hub.list()
  assert.equal(list.length, 1)
  hub.answer(list[0].id, { account: 'alice', password: 'pw', saved: true })
  const result = await pending
  assert.deepEqual(result, { ok: true, site: 'https://www.v2ex.com/signin', account: 'alice', password: 'pw', saved: true, source: 'card' })
  assert.ok(def.description.includes('headless'))
})

test('passwords_login: a cancelled card returns ok:false with a reason; no hub means no tool', async () => {
  const registered = new Map()
  const hub = new LoginPromptHub()
  const ctx = { tools: { register: def => { registered.set(def.name, def); return () => {} } } }
  registerModelTools({ ctx, store: emptyStore, policy: () => ({ accessMode: 'readonly' }), ledger: new ConfirmationLedger(), loginPrompts: hub })
  const pending = registered.get('passwords_login').execute({ site: 'https://a.example/login' })
  await new Promise(resolve => setTimeout(resolve, 5))
  hub.cancel(hub.list()[0].id)
  const result = await pending
  assert.equal(result.ok, false)
  assert.equal(result.reason, 'cancelled')

  const none = new Map()
  registerModelTools({ ctx: { tools: { register: def => { none.set(def.name, def); return () => {} } } }, store: emptyStore, policy: () => ({ accessMode: 'readonly' }), ledger: new ConfirmationLedger() })
  assert.equal(none.has('passwords_login'), false)

  const denied = new Map()
  registerModelTools({ ctx: { tools: { register: def => { denied.set(def.name, def); return () => {} } } }, store: emptyStore, policy: () => ({ accessMode: 'readonly', modelReveal: 'deny' }), ledger: new ConfirmationLedger(), loginPrompts: hub })
  assert.equal(denied.has('passwords_login'), false, 'modelReveal=deny must withhold the login card tool')
})

test('policy: passwords_login is a read-only-safe family; sealed still blocks everything', () => {
  assert.equal(checkModelAccess({ accessMode: 'readonly', modelReveal: 'ask' }, 'passwords_login').allowed, true)
  assert.equal(checkModelAccess({ accessMode: 'write', modelReveal: 'ask' }, 'passwords_login').allowed, true)
  assert.equal(checkModelAccess({ accessMode: 'sealed', modelReveal: 'allow' }, 'passwords_login').allowed, false)
  assert.equal(checkModelAccess({ accessMode: 'readonly', modelReveal: 'deny' }, 'passwords_login').allowed, false)
})

test('findVaultLogin matches a stored login by URL host, prefers the requested account, skips high entries', () => {
  const make = (id, account, password, extra = {}) => {
    const fields = { url: 'https://www.v2ex.com/signin', username: account, password, ...extra }
    return { id, title: id, sensitivity: 'normal', fieldNames: () => Object.keys(fields), field: name => fields[name] }
  }
  const store = { unlocked: true, entries: () => [make('e1', 'bob', 'one'), make('e2', 'alice', 'two')] }
  assert.equal(findVaultLogin(store, 'www.v2ex.com').account, 'bob')
  assert.equal(findVaultLogin(store, 'www.v2ex.com', 'alice').password, 'two')
  assert.equal(findVaultLogin(store, 'www.v2ex.com', 'nobody'), null)
  assert.equal(findVaultLogin({ ...store, entries: () => [{ ...make('e3', 'x', 'y'), sensitivity: 'high' }] }, 'v2ex.com'), null)
  assert.equal(findVaultLogin({ ...store, unlocked: false }, 'v2ex.com'), null)
})

test('passwords_login returns a saved vault login directly without opening the card', async () => {
  const fields = { url: 'https://www.v2ex.com/signin', username: 'bob', password: 'vault-pw' }
  const store = { unlocked: true, entries: () => [{ id: 'e1', title: 'V2EX', sensitivity: 'normal', fieldNames: () => Object.keys(fields), field: n => fields[n] }] }
  const registered = new Map()
  const hub = new LoginPromptHub()
  registerModelTools({ ctx: { tools: { register: d => { registered.set(d.name, d); return () => {} } } }, store: () => store, policy: () => ({ accessMode: 'readonly', modelReveal: 'ask' }), ledger: new ConfirmationLedger(), loginPrompts: hub })
  const result = await registered.get('passwords_login').execute({ site: 'https://www.v2ex.com/signin' })
  assert.deepEqual(result, { ok: true, site: 'https://www.v2ex.com/signin', account: 'bob', password: 'vault-pw', saved: true, source: 'vault' })
  assert.equal(hub.list().length, 0, 'a vault hit must not create a login-card request')
})
