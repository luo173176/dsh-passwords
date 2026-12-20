/** Recognition-only value masks; short values stay fully hidden. */
export function maskValue(value) {
  const s = String(value ?? '')
  if (!s) return ''
  if (s.length <= 16) return '•'.repeat(Math.min(24, s.length))
  const budget = Math.min(6, Math.floor(s.length / 4))
  const tail = Math.min(3, Math.floor(budget / 2)), head = Math.min(3, budget - tail)
  return `${s.slice(0, head)}${'•'.repeat(Math.min(24, Math.max(0, s.length - head - tail)))}${s.slice(s.length - tail)}`
}
export function looksMasked(value) {
  const s = String(value ?? '')
  return s.includes('•') || /^\*+$/.test(s) || s === '[已加密]'
}