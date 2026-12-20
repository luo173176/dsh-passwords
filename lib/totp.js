/** RFC 4226/6238 TOTP and RFC 4648 base32. */
import { randomBytes } from 'node:crypto'
import { hmac } from './crypto.js'
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
export function base32Decode(input) {
  const text = String(input).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '')
  if (!text) return Buffer.alloc(0)
  if (!/^[A-Z2-7]+$/.test(text)) throw new Error('passwords: invalid base32 input')
  let bits = 0, value = 0
  const out = []
  for (const ch of text) {
    value = (value << 5) | ALPHABET.indexOf(ch); bits += 5
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8 }
  }
  return Buffer.from(out)
}
export function base32Encode(buf) {
  let bits = 0, value = 0, out = ''
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5 }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31]
  return out
}
export function generateSecret(bytes = 20) { return base32Encode(randomBytes(bytes)) }
export function hotp(key, counter, { digits = 6, algo = 'sha1' } = {}) {
  const keyBuf = typeof key === 'string' ? base32Decode(key) : key, buf = Buffer.alloc(8)
  buf.writeBigUInt64BE(BigInt.asUintN(64, BigInt(counter)))
  const digest = hmac(algo, keyBuf, buf), offset = digest.at(-1) & 0x0f
  const code = ((digest[offset] & 0x7f) << 24 | digest[offset + 1] << 16 | digest[offset + 2] << 8 | digest[offset + 3]) % 10 ** digits
  return String(code).padStart(digits, '0')
}
export function totp(key, timeSeconds = Math.floor(Date.now() / 1000), { period = 30, ...rest } = {}) {
  return hotp(key, Math.floor(timeSeconds / period), rest)
}
export function totpRemaining(period = 30, timeSeconds = Math.floor(Date.now() / 1000)) { return period - (timeSeconds % period) }
export function verifyTotp(key, code, { window = 1, period = 30, digits = 6, algo = 'sha1', timeSeconds = Math.floor(Date.now() / 1000) } = {}) {
  if (typeof code !== 'string' || !new RegExp(`^\\d{${digits}}$`).test(code)) return false
  const counter = Math.floor(timeSeconds / period)
  for (let i = -window; i <= window; i++) if (hotp(key, counter + i, { digits, algo }) === code) return true
  return false
}
export function totpUri({ secret, label, issuer, period = 30, digits = 6, algo = 'SHA1' }) {
  const params = new URLSearchParams({ secret: String(secret).toUpperCase(), algorithm: algo, digits: String(digits), period: String(period) })
  if (issuer) params.set('issuer', issuer)
  return `otpauth://totp/${encodeURIComponent(label ?? issuer ?? 'passwords')}?${params}`
}