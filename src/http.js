/**
 * HTTP 请求与回应的线上形状 —— **把整个 webui 塞进我们自己的通道。**
 *
 * ## 为什么不是"中继做代理"
 *
 * ```
 * 中继做代理   浏览器 ──HTTPS──→ 中继 ──→ 主机
 *                    ↑
 *              **中继必然看见明文** —— 而它不该被信任
 *         ↓
 * 我们这一条   clicker 在浏览器里自己做隧道
 *             中继只搬**已经加密过的帧**
 * ```
 *
 * 这不是为了更强,是为了让「服务器看不见」这句话是真的。
 *
 * ## 形状
 *
 * ```
 * u32le(元信息长度) | 元信息(JSON) | 载荷(原始字节)
 * ```
 *
 * **载荷不经过 JSON** —— 图片、字体、SSE 的每一块都是原始字节，
 * 把它们 base64 一遍既费时又费内存。
 *
 * 元信息只有**结构**（method/path/headers/status），没有内容。
 */
import { concat, u32le, readU32le, utf8Encode, utf8Decode } from './bytes.js'

/** 元信息的上限。头再多也不该超过这个 —— 超了说明哪里坏了。 */
export const MAX_META_BYTES = 64 * 1024

function pack(meta, payload) {
  const m = utf8Encode(JSON.stringify(meta))
  if (m.length > MAX_META_BYTES) throw new Error('META_TOO_LARGE')
  return concat(u32le(m.length), m, payload ?? new Uint8Array(0))
}

function unpack(bytes) {
  if (bytes.length < 4) throw new Error('META_TRUNCATED')
  const len = readU32le(bytes, 0)
  if (len > MAX_META_BYTES) throw new Error('META_TOO_LARGE')
  if (bytes.length < 4 + len) throw new Error('META_TRUNCATED')
  let meta
  try {
    meta = JSON.parse(utf8Decode(bytes.subarray(4, 4 + len)))
  } catch {
    throw new Error('BAD_META')
  }
  if (meta === null || typeof meta !== 'object') throw new Error('BAD_META')
  return { meta, payload: bytes.subarray(4 + len) }
}

/**
 * 一条请求。
 *
 * `path` 是**原样的** origin-form（带 query）—— 不做任何改写。
 * 改写会让 dsh webui 里那些绝对路径引用全部失效。
 */
export function encodeHttpRequest({ method, path, headers, body }) {
  if (typeof method !== 'string' || method === '') throw new Error('BAD_METHOD')
  if (typeof path !== 'string' || !path.startsWith('/')) throw new Error('BAD_PATH')
  if (headers !== undefined && (headers === null || typeof headers !== 'object')) {
    throw new Error('BAD_HEADERS')
  }
  return pack({ method: method.toUpperCase(), path, headers: headers ?? {} }, body)
}

export function decodeHttpRequest(bytes) {
  const { meta, payload } = unpack(bytes)
  if (typeof meta.method !== 'string' || meta.method === '') throw new Error('BAD_METHOD')
  if (typeof meta.path !== 'string' || !meta.path.startsWith('/')) throw new Error('BAD_PATH')
  return {
    method: meta.method,
    path: meta.path,
    headers: meta.headers ?? {},
    body: payload,
  }
}

/** 一条回应。`status` 是数字，`headers` 是对象。 */
export function encodeHttpResponse({ status, headers, body }) {
  if (!Number.isInteger(status) || status < 100 || status > 599) throw new Error('BAD_STATUS')
  return pack({ status, headers: headers ?? {} }, body)
}

export function decodeHttpResponse(bytes) {
  const { meta, payload } = unpack(bytes)
  if (!Number.isInteger(meta.status)) throw new Error('BAD_STATUS')
  return { status: meta.status, headers: meta.headers ?? {}, body: payload }
}
