/**
 * 消息 —— 帧里面装的那句话：一个请求，或一个回应。
 *
 * ```
 * 请求   { v:1, k:'q', id, op, body? }
 * 回应   { v:1, k:'s', id, ok, code?, body?, detail?, raw? }
 * ```
 *
 * ## 为什么用 JSON 而不是二进制
 *
 * 帧层已经给了机密性与完整性，**JSON 不会泄露什么**。
 * 而它换来的是：出问题时能直接看懂，不必先写一个解码器。
 * 一个协议的调试成本，往往比它的字节数更重要。
 *
 * ## 为什么解析要严
 *
 * **宽松的解析器是协议腐烂的起点。** 多一个不认识的字段就放过、
 * 类型不对就凑合 —— 这些"体贴"会在三年后变成"为什么两种形状都能跑"。
 *
 * ## 这一份是运行时无关的
 *
 * 不用 `Buffer`：clicker 跑在浏览器里。base64 走 `btoa`/`atob`。
 */
import { utf8Encode, utf8Decode, base64Encode, base64Decode } from './bytes.js'

/** 线上版本。**改了形状就换它** —— 而不是让旧的一端猜。 */
export const MESSAGE_VERSION = 1

/** 一条消息的上限。8 MiB —— 够传一屏内容，而不至于让一次误发拖垮进程。 */
export const MAX_MESSAGE_BYTES = 8 * 1024 * 1024

export const KIND = Object.freeze({ request: 'q', response: 's' })

function checkBodyShape(body) {
  if (body === undefined || body === null) return null
  if (!(body instanceof Uint8Array)) throw new Error('BAD_BODY')
  return body
}

export function encodeRequest({ id, op, body }) {
  if (!Number.isSafeInteger(id) || id < 0) throw new Error('BAD_ID')
  if (typeof op !== 'string' || op === '') throw new Error('BAD_OP')
  const b = checkBodyShape(body)
  return encode({
    v: MESSAGE_VERSION,
    k: KIND.request,
    id,
    op,
    ...(b === null ? {} : { body: base64Encode(b) }),
  })
}

/**
 * 一个回应。**失败时必须带 code** —— 否则对方只知道"不行"。
 *
 * ## `more`
 *
 * `more: true` 表示**这个 id 下面还有下文**。它是给 SSE 那种长流用的：
 *
 * ```
 * 第一块   头（状态码 + headers）
 * 中间块   **原始字节**
 * 最后一块 more: false
 * ```
 *
 * 不加一个新的 `k`，是因为「这是一个回应」这件事没变 ——
 * 变的只是它是回应的一部分。**多一种 kind 会让所有解码器都要改。**
 */
export function encodeResponse({ id, ok, code, body, detail, raw, more }) {
  if (!Number.isSafeInteger(id) || id < 0) throw new Error('BAD_ID')
  if (typeof ok !== 'boolean') throw new Error('BAD_OK')
  if (ok === false && (typeof code !== 'string' || code === '')) throw new Error('MISSING_CODE')
  const b = checkBodyShape(body)
  return encode({
    v: MESSAGE_VERSION,
    k: KIND.response,
    id,
    ok,
    ...(ok ? {} : { code }),
    // **原始码留着** —— 见 errors.js：否则查日志时看不到对方真正说了什么。
    ...(raw === undefined ? {} : { raw }),
    ...(detail === undefined ? {} : { detail }),
    ...(more === true ? { more: true } : {}),
    ...(b === null ? {} : { body: base64Encode(b) }),
  })
}

function encode(obj) {
  const buf = utf8Encode(JSON.stringify(obj))
  if (buf.length > MAX_MESSAGE_BYTES) throw new Error('MESSAGE_TOO_LARGE')
  return buf
}

/**
 * 解一条消息。**形状不对就抛。**
 */
export function decode(buffer) {
  if (!(buffer instanceof Uint8Array)) throw new Error('BAD_MESSAGE')
  if (buffer.length > MAX_MESSAGE_BYTES) throw new Error('MESSAGE_TOO_LARGE')

  let obj
  try {
    obj = JSON.parse(utf8Decode(buffer))
  } catch {
    throw new Error('BAD_MESSAGE')
  }
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('BAD_MESSAGE')

  // **版本先看** —— 后面所有字段的含义都依赖于它。
  if (obj.v !== MESSAGE_VERSION) throw new Error('PROTOCOL_MISMATCH')

  const kind = obj.k
  if (kind !== KIND.request && kind !== KIND.response) throw new Error('BAD_MESSAGE')
  if (!Number.isSafeInteger(obj.id) || obj.id < 0) throw new Error('BAD_ID')

  const body = obj.body === undefined ? null : decodeBody(obj.body)

  if (kind === KIND.request) {
    if (typeof obj.op !== 'string' || obj.op === '') throw new Error('BAD_OP')
    return { kind: 'request', id: obj.id, op: obj.op, body }
  }

  if (typeof obj.ok !== 'boolean') throw new Error('BAD_OK')
  if (obj.ok === false && (typeof obj.code !== 'string' || obj.code === '')) {
    throw new Error('MISSING_CODE')
  }
  if (obj.more !== undefined && typeof obj.more !== 'boolean') throw new Error('BAD_MORE')
  return {
    kind: 'response',
    id: obj.id,
    ok: obj.ok,
    code: obj.ok ? undefined : obj.code,
    raw: typeof obj.raw === 'string' ? obj.raw : undefined,
    detail: obj.detail === undefined ? undefined : obj.detail,
    more: obj.more === true,
    body,
  }
}

function decodeBody(value) {
  if (typeof value !== 'string') throw new Error('BAD_BODY')
  // **`atob` 对非法字符会抛 `InvalidCharacterError`** —— 那是它自己的类型。
  // 在这一层统一成 BAD_BODY：调用方只需要知道"这个形状不对"，
  // 不该为了读一个错误码去分辨两个运行时各自的异常类型。
  let buf
  try {
    buf = base64Decode(value)
  } catch {
    throw new Error('BAD_BODY')
  }
  // **base64 是宽松的** —— 非法输入会被静默丢弃而不是抛。
  // 所以回写一次再比：不一致就说明原文不是规范 base64。
  if (base64Encode(buf) !== value) throw new Error('BAD_BODY')
  return buf
}

/** 把一段 JSON 当消息体 —— 上面那些层最常用的一种。 */
export function jsonBody(value) {
  return utf8Encode(JSON.stringify(value))
}

/** 从消息体读回 JSON。**读不出就抛**，不返回 undefined 让人继续往下走。 */
export function parseJsonBody(body) {
  if (body === null || body === undefined) return null
  return JSON.parse(utf8Decode(body))
}
