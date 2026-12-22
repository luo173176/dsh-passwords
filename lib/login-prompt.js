/** Host-side broker between a model tool call and the operator's login card. */
import { randomBytes } from 'node:crypto'

/** Hostname of a site URL or bare host, without a leading www. */
export function loginSiteHost(value) {
  const raw = String(value ?? '').trim()
  if (!raw) return ''
  try { return new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`).hostname.toLowerCase().replace(/^www\./, '') } catch { return '' }
}

function sameLoginSite(a, b) {
  return Boolean(a && b) && (a === b || a.endsWith('.' + b) || b.endsWith('.' + a))
}

const LOGIN_ACCOUNT_FIELDS = ['username', 'account', 'email', 'login', 'user']
const LOGIN_PASSWORD_FIELDS = ['password', 'pass', 'pwd', 'secret', 'token', 'apiKey', 'accessToken', 'privateKey']

/**
 * Find the saved login entry for a site (never a high-sensitivity entry).
 * @returns {{ entryId: string, title: string, account: string, password: string } | null}
 */
export function findVaultLogin(store, site, preferredAccount = '') {
  if (!store?.unlocked) return null
  const host = loginSiteHost(site)
  if (!host) return null
  const matches = []
  for (const entry of store.entries()) {
    if (entry.sensitivity === 'high') continue
    const names = entry.fieldNames()
    let matched = false
    for (const name of ['url', 'website', 'host']) {
      if (!names.includes(name)) continue
      try { if (sameLoginSite(loginSiteHost(entry.field(name)), host)) { matched = true; break } } catch { /* broken field */ }
    }
    if (!matched) matched = sameLoginSite(loginSiteHost(entry.title), host)
    if (!matched) continue
    let account = ''
    const accountName = LOGIN_ACCOUNT_FIELDS.find(n => names.includes(n))
    if (accountName) { try { account = String(entry.field(accountName) ?? '') } catch { /* broken field */ } }
    const passwordName = LOGIN_PASSWORD_FIELDS.find(n => names.includes(n))
    if (!passwordName) continue
    let password = ''
    try { password = String(entry.field(passwordName) ?? '') } catch { continue }
    if (!password) continue
    matches.push({ entryId: entry.id, title: entry.title, account, password })
  }
  if (preferredAccount) {
    const wanted = preferredAccount.trim().toLowerCase()
    return matches.find(m => m.account.toLowerCase() === wanted) ?? null
  }
  return matches[0] ?? null
}

/**
 * A pending login prompt. The tool call awaits `request()`; the Web client
 * polls `list()` and settles it through `answer()` or `cancel()`.
 */
export class LoginPromptHub {
  constructor({ timeoutMs = 5 * 60_000 } = {}) {
    this.timeoutMs = timeoutMs
    this.pending = new Map()
  }

  /** Public view for the client (no promise handles or timers). */
  list() {
    return [...this.pending.values()].map(({ id, site, account, createdAt }) => ({ id, site, account, createdAt }))
  }

  /**
   * @param {{ site: string, account?: string, signal?: AbortSignal }} input
   * @returns {Promise<{ status: 'answered', account: string, password: string, saved: boolean } | { status: 'cancelled' | 'timeout' }>}
   */
  request({ site, account = '', signal } = {}) {
    if (signal?.aborted) return Promise.resolve({ status: 'cancelled' })
    const id = randomBytes(8).toString('hex')
    return new Promise(resolve => {
      const entry = { id, site, account, createdAt: Date.now(), resolve }
      entry.timer = setTimeout(() => this.finish(entry, { status: 'timeout' }), this.timeoutMs)
      if (signal) {
        entry.signal = signal
        entry.onAbort = () => this.finish(entry, { status: 'cancelled' })
        signal.addEventListener('abort', entry.onAbort, { once: true })
      }
      this.pending.set(id, entry)
    })
  }

  finish(entry, value) {
    if (this.pending.get(entry.id) !== entry) return false
    this.pending.delete(entry.id)
    clearTimeout(entry.timer)
    if (entry.onAbort) entry.signal?.removeEventListener('abort', entry.onAbort)
    entry.resolve(value)
    return true
  }

  answer(id, { account = '', password = '', saved = false } = {}) {
    const entry = this.pending.get(id)
    if (!entry) return false
    return this.finish(entry, { status: 'answered', account: String(account), password: String(password), saved: saved === true })
  }

  cancel(id) {
    const entry = this.pending.get(id)
    if (!entry) return false
    return this.finish(entry, { status: 'cancelled' })
  }

  dispose() {
    for (const entry of [...this.pending.values()]) this.finish(entry, { status: 'cancelled' })
  }
}
