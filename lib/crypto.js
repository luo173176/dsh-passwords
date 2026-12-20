/** Vault crypto primitives: AES-256-GCM field envelopes and scrypt key wrapping. */
import { createCipheriv, createDecipheriv, randomBytes, createHash, createHmac, timingSafeEqual, scrypt as scryptCb } from 'node:crypto'
import { promisify } from 'node:util'
const scrypt = promisify(scryptCb)
export const KEY_BYTES = 32
export const NONCE_BYTES = 12
export const SCRYPT = Object.freeze({ n: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })
export const FORMAT_VERSION = 1
const CHECK = 'passwords-check-v1'
const toBuffer = value => Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8')
export function newVaultKey() { return randomBytes(KEY_BYTES) }
export function newKdfParams() {
  return { algo: 'scrypt', n: SCRYPT.n, r: SCRYPT.r, p: SCRYPT.p, saltHex: randomBytes(16).toString('hex') }
}
export async function deriveMasterKey(secret, params) {
  if (typeof secret !== 'string' || !secret) throw new Error('passwords: wrapping key must be a non-empty string')
  return scrypt(Buffer.from(secret, 'utf8'), Buffer.from(params.saltHex, 'hex'), KEY_BYTES, { N: params.n, r: params.r, p: params.p, maxmem: SCRYPT.maxmem })
}
export function seal(plaintext, key, aad = '') {
  const iv = randomBytes(NONCE_BYTES), cipher = createCipheriv('aes-256-gcm', key, iv), aadBuf = toBuffer(aad)
  if (aadBuf.length) cipher.setAAD(aadBuf)
  const data = Buffer.concat([cipher.update(toBuffer(plaintext)), cipher.final()])
  return { ivHex: iv.toString('hex'), tagHex: cipher.getAuthTag().toString('hex'), dataHex: data.toString('hex') }
}
export function unseal(blob, key, aad = '') {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(blob.ivHex, 'hex')), aadBuf = toBuffer(aad)
  if (aadBuf.length) decipher.setAAD(aadBuf)
  decipher.setAuthTag(Buffer.from(blob.tagHex, 'hex'))
  return Buffer.concat([decipher.update(Buffer.from(blob.dataHex, 'hex')), decipher.final()])
}
export function wrapKey(vaultKey, masterKey) { return seal(vaultKey, masterKey, ['passwords','wrapped','key','v1'].join('-')) }
export function unwrapKey(wrapped, masterKey) { return unseal(wrapped, masterKey, ['passwords','wrapped','key','v1'].join('-')) }
export function makeCheck(vaultKey) { return seal(CHECK, vaultKey, 'passwords-check-v1') }
export function verifyCheck(check, vaultKey) {
  try { return unseal(check, vaultKey, 'passwords-check-v1').toString('utf8') === CHECK } catch { return false }
}
export function fieldAad(entryId, fieldName) { return `${entryId}|${fieldName}|${FORMAT_VERSION}` }
export function safeEqual(a, b) {
  const bufA = Buffer.from(String(a), 'utf8'), bufB = Buffer.from(String(b), 'utf8')
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB)
}
export function newId() { return randomBytes(12).toString('hex') }
export function hmac(algo, key, data) { return createHmac(algo, key).update(data).digest() }
export function sha256Hex(data) { return createHash('sha256').update(data).digest('hex') }