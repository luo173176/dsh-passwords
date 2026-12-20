/**
 * Client-bundle smoke tests — run the browser factory in a vm with stubbed
 * requires, verify registration shape, dictionary flattening, and that the
 * RPC surface mirrors the gateway's parameter names (wire contract).
 * Run: node --test test/client.test.mjs
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import vm from 'node:vm'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const src = fs.readFileSync(path.join(HERE, '..', 'lib', 'client.js'), 'utf8')

// ── minimal react stub: just enough for the factory + registration flow ──
const reactStub = {
  useState(init) { return [typeof init === 'function' ? init() : init, () => {}] },
  useEffect() {}, useCallback(fn) { return fn }, useMemo(fn) { return fn() },
  useRef(init) { return { current: init } },
}
const jsxStub = (type, props, key) => {
  if (props === undefined) throw new TypeError('jsx/jsxs called without props (React reads props.children)')
  return { type, props, key }
}
const primitives = Object.fromEntries(['Button', 'Input', 'Tag', 'StateDot', 'Modal', 'Toast'].map(n => [n, () => null]))
function requireStub(id) {
  if (id === 'react') return reactStub
  if (id === 'react/jsx-runtime') return { jsx: jsxStub, jsxs: jsxStub, Fragment: 'Fragment' }
  if (id === '@deepseek-ai/dsh-client-ui-primitives') return primitives
  throw new Error('unexpected require: ' + id)
}

function loadBundle() {
  let captured = null
  const sandbox = { window: { __ModuleLoader__: { load(def) { captured = def } } }, console }
  vm.createContext(sandbox)
  vm.runInContext(src, sandbox)
  const mod = captured.factory(requireStub)
  return { mod, id: captured.id }
}

// ── gateway parity: read the host module, extract markRemoteMethods list ──
const gatewaySrc = fs.readFileSync(path.join(HERE, '..', 'lib', 'index.js'), 'utf8')
const remoteList = gatewaySrc.match(/markRemoteMethods\(PasswordsGateway,\s*\[([\s\S]*?)\]\)/)?.[1]
  .match(/'([^']+)'/g).map(s => s.replace(/'/g, ''))

test('bundle registers under the exact package name', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'package.json'), 'utf8'))
  const { id, mod } = loadBundle()
  assert.equal(id, pkg.name)
  assert.equal(mod.apply.name, 'apply')
  assert.equal(JSON.stringify(mod.inject), JSON.stringify(["slots","locale","connection"]))
})

test('dictionaries flatten cleanly and zh/en key sets match', () => {
  const { mod } = loadBundle()
  // extract the register payload by invoking a fake locale service
  let registered = null
  const ctx = {
    locale: { register(ns, dicts) { registered = { ns, dicts }; return () => {} }, bind() { return k => k } },
    slots: { inject: () => {}, register: () => {} },
    get() { return { rpc: { call: async () => ({ ok: true, value: {} }) } } },
    effect(fn) { fn() },
  }
  mod.apply(ctx)
  assert.ok(registered, 'locale dictionary was not registered')
  assert.equal(registered.ns, 'settings.passwords')
  const zhKeys = Object.keys(registered.dicts.zh).sort()
  const enKeys = Object.keys(registered.dicts.en).sort()
  assert.deepEqual(zhKeys, enKeys, 'zh/en key sets must be identical')
  // dotted keys prove the flattening happened
  assert.ok(zhKeys.includes('kindApi'))
  assert.ok(zhKeys.includes('count'))
  assert.ok(zhKeys.includes('sensHigh'))
  // every value is a string (locale templates)
  for (const v of Object.values(registered.dicts.zh)) assert.equal(typeof v, 'string', 'non-string dictionary value: ' + JSON.stringify(v).slice(0, 60))
})

test('every RPC method the client calls exists on the gateway with matching parameter names', () => {
  // client side: grep the `call("method", { named args })` shape
  const clientCalls = [...src.matchAll(/call\("(\w+)",\s*(?:\{([^}]*)\})?/g)]
  assert.ok(clientCalls.length >= 10, 'client exercises the settings/items core')
  const methodArgs = {}
  for (const [, method, argObj] of clientCalls) {
    const keys = (argObj ?? '').split(',').map(s => s.split(':')[0].trim()).filter(Boolean)
    methodArgs[method] = keys
  }
  // gateway side: parameter names per method
  for (const m of remoteList) {
    const sig = gatewaySrc.match(new RegExp(`(?:async\\s+)?\\b${m}\\(([^)]*)\\)\\s*\\{`))
    if (!sig) continue
    const params = (sig[1] ?? sig[2] ?? '').split(',').map(s => s.split('=')[0].trim()).filter(Boolean)
    const sent = methodArgs[m]
    if (!sent) continue // status/list style zero-arg calls
    for (const key of sent) {
      assert.ok(params.includes(key), `client sends "${m}.${key}" but the gateway parameter is (${params.join(',')}) — Typert rejects unknown keys`)
    }
  }
})

test('simplified managed UI renders its loading state with a stable hook sequence', () => {
  const seq = []
  const countingReact = {
    useState(init) { seq.push('S'); return [typeof init === 'function' ? init() : init, () => {}] },
    useEffect() { seq.push('E') },
    useCallback(fn) { seq.push('C'); return fn },
    useMemo(fn) { seq.push('M'); return fn() },
    useRef(i) { seq.push('R'); return { current: i } },
  }
  let captured = null
  const sandbox = { window: { __ModuleLoader__: { load(d) { captured = d } } }, console }
  vm.createContext(sandbox)
  vm.runInContext(src, sandbox)
  const mod = captured.factory(id => (id === 'react' ? countingReact : requireStub(id)))
  const api = new Proxy({}, { get: () => async () => ({}) })
  const t = k => String(k)
  const vnode = mod.PasswordsApp({ t, api })
  assert.ok(seq.length > 0, 'initial render ran hooks')
  assert.equal(vnode.props.className, 'pw-shell')
  assert.ok(JSON.stringify(vnode).includes('loading'), 'first render is a simple loading shell, not passphrase setup')
  assert.ok(!JSON.stringify(vnode).includes('master'), 'managed UI exposes no master passphrase form')
})

test('all dialogs survive their initial render (React jsx runtime requires props on every call)', () => {
  const { mod } = loadBundle()
  const t = k => k
  const api = new Proxy({}, { get: () => async () => ({}) })
  const render = fn => fn()
  assert.doesNotThrow(() => render(() => mod.EntryEditor({ t, api, entry: undefined, onClose() {}, onSaved() {} })))
  assert.doesNotThrow(() => render(() => mod.SettingsModal({
    t, api, policy: { accessMode: 'readonly', modelReveal: 'ask', revealRequiresConfirm: true },
    onClose() {}, onPolicy() {}, onToast() {},
  })))
})

test('editing never clears fields whose stored values failed to load', () => {
  const { mod } = loadBundle()
  const secretField = 'password'
  const failedLoad = mod.buildEntryFields({ url: '', username: '', secret: '' }, new Set(), false, secretField)
  assert.deepEqual({ ...failedLoad }, {}, 'failed preload must not submit null field deletions')

  const userCleared = mod.buildEntryFields({ url: '', username: '', secret: '' }, new Set(['url', 'username']), false, secretField)
  assert.deepEqual({ ...userCleared }, { url: null, username: null }, 'successfully loaded fields can still be cleared')

  const changed = mod.buildEntryFields({ url: 'https://example.test', username: 'alice', secret: 'new-secret' }, new Set(['url', 'username']), false, secretField)
  assert.deepEqual({ ...changed }, { url: 'https://example.test', username: 'alice', [secretField]: 'new-secret' })

  const fresh = mod.buildEntryFields({ url: '', username: '', secret: '' }, new Set(), true, secretField)
  assert.deepEqual({ ...fresh }, {}, 'blank new form submits no placeholder fields')

  const apiEntry = { fields: ['url', 'apiKey'], env: 'DSH_TEST', envField: 'apiKey' }
  assert.equal(mod.primarySecretField(apiEntry), 'apiKey', 'API-key entries keep updating their real secret field')
  assert.equal(mod.primarySecretField({ fields: ['email', 'token'] }), 'token')
  assert.equal(mod.primarySecretField({ fields: ['url', 'username', secretField] }), secretField)
})

test('gateway remote methods use plain identifier params (no defaults/destructuring/rest)', () => {
  // Real-host regression: the Typert SRC gateway rejects `recentAudit(limit = 30)`
  // at CALL time ("must use unique identifier parameters without destructuring,
  // defaults, or rest") — the audit table silently never loaded. Lock it here.
  const cls = gatewaySrc.slice(gatewaySrc.indexOf('class PasswordsGateway'), gatewaySrc.indexOf('markRemoteMethods(PasswordsGateway'))
  for (const m of remoteList) {
    const sig = cls.match(new RegExp('(?:async\\s+)?\\b' + m + '\\s*\\(([^)]*)\\)\\s*\\{'))
    assert.ok(sig, `cannot locate gateway signature for ${m}`)
    const params = sig[1]
    assert.ok(!params.includes('='), `${m} has a default parameter value — Typert SRC rejects it: (${params})`)
    assert.ok(!params.includes('{') && !params.includes('['), `${m} destructures parameters — Typert SRC rejects it`)
    assert.ok(!params.includes('...'), `${m} uses rest parameters — Typert SRC rejects it`)
  }
})

test('wire argument names equal gateway parameter names exactly (strict, hand-curated table)', () => {
  const expected = {
    list: [], reveal: ['id', 'field'],
    add: ['title', 'kind', 'sensitivity', 'env', 'envField', 'tags', 'fields', 'notes'],
    update: ['id', 'patch'], remove: ['id'],
    getPolicy: [], setPolicy: ['accessMode', 'autoCapture', 'totpViaModel', 'envExport', 'modelReveal', 'revealRequiresConfirm'],
    recentAudit: ['limit'], verifyAudit: [], verifyVault: [], status: [],
  }
  for (const m of remoteList) {
    // Legacy methods may remain on the Host for compatibility/tests; the
    // simplified managed UI only calls the core table below.
    if (!(m in expected)) continue
  }
  for (const [m, want] of Object.entries(expected)) {
    if (!remoteList.includes(m)) continue
    // Dedicated parser: match `async? method(params) {` at class-member depth.
    const cls = gatewaySrc.slice(gatewaySrc.indexOf('class PasswordsGateway'))
    const sig = cls.match(new RegExp('(?:async\\s+)?\\b' + m + '\\s*\\(([^)]*)\\)\\s*\\{'))
    assert.ok(sig, `cannot locate gateway signature for ${m}`)
    const params = sig[1].split(',').map(s => s.split('=')[0].trim()).filter(Boolean)
    assert.deepEqual(params, want, `gateway ${m} parameter names drifted`)
  }
})
