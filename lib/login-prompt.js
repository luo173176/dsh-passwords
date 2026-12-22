/** Host-side broker between a model tool call and the operator's login card. */
import { randomBytes } from 'node:crypto'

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
