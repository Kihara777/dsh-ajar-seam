/**
 * 字节工具 —— **只用 web 标准，Node 与浏览器都能跑。**
 *
 * ## 为什么不用 Buffer
 *
 * `Buffer` 是 Node 的。浏览器里没有它，而 clicker 跑在浏览器里。
 * 而**这一层的东西两端都必须一模一样** —— 差一个字节就解不开。
 *
 * 所以这里只用：`Uint8Array` · `DataView` · `TextEncoder` · `btoa`/`atob`。
 * 这四个在 Node 16+ 与所有现代浏览器里都是全局的。
 */

/** 拼起来。**顺序即约定** —— 换顺序就是换协议。 */
export function concat(...parts) {
  let total = 0
  for (const p of parts) total += p.length
  const out = new Uint8Array(total)
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

/** 是不是一个字节数组（`Uint8Array` 及其子类，包括 Buffer）。 */
export function isBytes(v) {
  return v instanceof Uint8Array
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

export function utf8Encode(str) { return encoder.encode(str) }
export function utf8Decode(bytes) { return decoder.decode(bytes) }

/** base64。`btoa`/`atob` 两边都有，而 Buffer 只有 Node 有。 */
export function base64Encode(bytes) {
  let s = ''
  // 分块拼 —— 一次拼一个巨大的字符串会在大数据上卡住主线程
  const CHUNK = 0x8000
  for (let i = 0; i < bytes.length; i += CHUNK) {
    s += String.fromCharCode(...bytes.subarray(i, i + CHUNK))
  }
  return btoa(s)
}

export function base64Decode(str) {
  const s = atob(str)
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

/** u32 小端。**帧与块的长度都是小端** —— 大端会让对方读出天文数字。 */
export function u32le(n) {
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, n, true)
  return out
}

export function readU32le(bytes, at = 0) {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(at, true)
}

/** u64 小端（用 BigInt）。序号用它 —— Number 在 2^53 之后会悄悄丢精度。 */
export function u64le(n) {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n), true)
  return out
}

export function readU64le(bytes, at = 0) {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(at, true)
}

/**
 * 定长比较 —— **不用 `timingSafeEqual`**（那是 Node 的）。
 *
 * 也不用 `a[i] === b[i]` 提前返回：那会把「前几位相同」泄露成时间差。
 * 而这一层比较的是握手哈希与 tag。
 */
export function equalBytes(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}
