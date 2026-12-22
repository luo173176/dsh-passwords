/**
 * Login-save prompt helpers: URL/title heuristics, browser-store reading and
 * vault coverage. Run: node --test test/login-prompt.test.mjs
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import vm from 'node:vm'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const src = fs.readFileSync(path.join(HERE, '..', 'lib', 'client.js'), 'utf8')

const reactStub = {
  useState(init) { return [typeof init === 'function' ? init() : init, () => {}] },
  useEffect() {}, useCallback(fn) { return fn }, useMemo(fn) { return fn() },
  useRef(init) { return { current: init } },
}
const jsxStub = (type, props, key) => ({ type, props, key })
function requireStub(id) {
  if (id === 'react') return reactStub
  if (id === 'react/jsx-runtime') return { jsx: jsxStub, jsxs: jsxStub, Fragment: 'Fragment' }
  throw new Error('unexpected require: ' + id)
}
const sandbox = { window: { __ModuleLoader__: { load(def) { captured = def } } }, console, URL, setTimeout, clearTimeout, setInterval, clearInterval }
let captured = null
vm.createContext(sandbox)
vm.runInContext(src, sandbox)
const mod = captured.factory(requireStub)

function useLocalStorage(initial = {}) {
  const data = new Map(Object.entries(initial))
  sandbox.localStorage = {
    getItem: key => data.has(key) ? data.get(key) : null,
    setItem: (key, value) => { data.set(key, String(value)) },
    removeItem: key => { data.delete(key) },
  }
  return data
}
useLocalStorage()

test('loginPromptHost normalizes a host without www and rejects non-URLs', () => {
  assert.equal(mod.loginPromptHost('https://www.v2ex.com/signin'), 'v2ex.com')
  assert.equal(mod.loginPromptHost('https://accounts.google.com/signin/v2'), 'accounts.google.com')
  assert.equal(mod.loginPromptHost('not a url'), '')
})

test('isLoginTarget accepts login URLs and titles but not ordinary pages', () => {
  assert.equal(mod.isLoginTarget({ url: 'https://www.v2ex.com/signin', title: 'V2EX' }), true)
  assert.equal(mod.isLoginTarget({ url: 'https://github.com/login', title: 'Sign in to GitHub' }), true)
  assert.equal(mod.isLoginTarget({ url: 'https://accounts.google.com/signin/v2/identifier', title: '' }), true)
  assert.equal(mod.isLoginTarget({ url: 'https://example.com/', title: '登录 - 示例' }), true)
  assert.equal(mod.isLoginTarget({ url: 'https://example.com/articles/hello', title: 'Hello' }), false)
  assert.equal(mod.isLoginTarget({ url: 'https://example.com/author/bob', title: 'Bob' }), false)
  assert.equal(mod.isLoginTarget(undefined), false)
})

test('readBrowserTargets reads the current target of every sidebar browser tab', () => {
  useLocalStorage({
    [mod.BROWSER_STATE_PREFIX + 's1']: JSON.stringify({
      byTab: {
        t1: { entries: [{ url: 'https://first.example/', title: 'First' }, { url: 'https://www.v2ex.com/signin', title: 'V2EX' }], index: 1 },
        t2: { entries: [{ url: 'https://github.com/login', title: 'Sign in' }], index: 0 },
      },
    }),
  })
  const targets = mod.readBrowserTargets('s1')
  assert.equal(JSON.stringify(targets.map(t => t.url)), JSON.stringify(['https://www.v2ex.com/signin', 'https://github.com/login']))
  assert.equal(mod.readBrowserTargets('missing').length, 0)
})

test('prompt log marks a host after it was shown once', () => {
  useLocalStorage()
  assert.equal(Object.keys(mod.readPromptLog()).length, 0)
  mod.markPrompted('v2ex.com')
  assert.equal(typeof mod.readPromptLog()['v2ex.com'], 'number')
})

test('vaultCoversSite matches an entry url host (and does not match another site)', async () => {
  const api = {
    status: async () => ({ exists: true, locked: false }),
    list: async () => [{ id: 'e1', title: '我的 V2EX', fields: ['url', 'username', 'password'] }],
    reveal: async (id, field) => id === 'e1' && field === 'url' ? { ok: true, value: 'https://www.v2ex.com/' } : { ok: false },
  }
  assert.equal(await mod.vaultCoversSite(api, 'v2ex.com'), true)
  assert.equal(await mod.vaultCoversSite(api, 'github.com'), false)
  assert.equal(await mod.vaultCoversSite({ ...api, status: async () => ({ exists: true, locked: true }) }, 'v2ex.com'), false)
})

test('apply registers the login prompt in shell.overlay and reads sidebarRight from ctx.get', () => {
  let overlay = null
  const sidebarRight = { mounted: { getSnapshot: () => null, subscribe: () => () => {} } }
  const ctx = {
    locale: { register() { return () => {} }, bind() { return k => k } },
    slots: {
      inject(key, cb) { cb() },
      register(options, component) { if (options.name === 'shell.overlay') overlay = { options, component }; return () => {} },
    },
    effect(fn) { fn() },
    get(name) {
      if (name === 'sidebarRight') return sidebarRight
      return { rpc: { call: async () => ({ ok: true, value: {} }) } }
    },
  }
  mod.apply(ctx)
  assert.ok(overlay, 'shell.overlay prompt entry was not registered')
  assert.equal(overlay.options.id, 'passwords.login-prompt')
  assert.equal(typeof overlay.component, 'function')
})

test('LoginSavePrompt renders nothing before a login candidate appears', () => {
  const t = k => k
  const api = { status: async () => ({ exists: true, locked: false }), list: async () => [] }
  const sidebarRight = { mounted: { getSnapshot: () => null, subscribe: () => () => {} } }
  assert.equal(mod.LoginSavePrompt({ t, api, sidebarRight }), null)
})
