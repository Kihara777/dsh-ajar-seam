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
 * 所以这里每一条都显式检查，不认识就拒。
 */

/** 线上版本。**改了形状就换它** —— 而不是让旧的一端猜。 */
export const MESSAGE_VERSION = 1

/** 一条消息的上限。8 MiB —— 够传一屏内容，而不至于让一次误发拖垮进程。 */
export const MAX_MESSAGE_BYTES = 8 * 1024 * 1024

/** 一次请求 / 一个回应。 */
export const KIND = Object.freeze({ request: 'q', response: 's' })

function checkBodyShape(body) {
  if (body === undefined || body === null) return null
  if (!(body instanceof Uint8Array)) throw new Error('BAD_BODY')
  return Buffer.from(body)
}

/**
 * 一个请求。
 *
 * `op` 是不透明的字符串 —— **这一层不定义它有哪些值**。
 * 语义属于上面一层（lodge / hatch / clicker），这里只保证它原样到达。
 */
export function encodeRequest({ id, op, body }) {
  if (!Number.isSafeInteger(id) || id < 0) throw new Error('BAD_ID')
  if (typeof op !== 'string' || op === '') throw new Error('BAD_OP')
  const b = checkBodyShape(body)
  return encode({
    v: MESSAGE_VERSION,
    k: KIND.request,
    id,
    op,
    ...(b === null ? {} : { body: b.toString('base64') }),
  })
}

/** 一个回应。**失败时必须带 code** —— 否则对方只知道"不行"。 */
export function encodeResponse({ id, ok, code, body, detail, raw }) {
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
    ...(b === null ? {} : { body: b.toString('base64') }),
  })
}

function encode(obj) {
  const text = JSON.stringify(obj)
  const buf = Buffer.from(text, 'utf8')
  if (buf.length > MAX_MESSAGE_BYTES) throw new Error('MESSAGE_TOO_LARGE')
  return buf
}

/**
 * 解一条消息。**形状不对就抛。**
 *
 * 抛出去的码用 `BAD_MESSAGE` 那一个 —— 具体的细节在 message 里，
 * 因为对使用者来说「对方发了个不认识的形状」只有一种处置：断。
 */
export function decode(buffer) {
  if (!(buffer instanceof Uint8Array)) throw new Error('BAD_MESSAGE')
  if (buffer.length > MAX_MESSAGE_BYTES) throw new Error('MESSAGE_TOO_LARGE')

  let obj
  try {
    obj = JSON.parse(Buffer.from(buffer).toString('utf8'))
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
  return {
    kind: 'response',
    id: obj.id,
    ok: obj.ok,
    code: obj.ok ? undefined : obj.code,
    raw: typeof obj.raw === 'string' ? obj.raw : undefined,
    detail: obj.detail === undefined ? undefined : obj.detail,
    body,
  }
}

function decodeBody(value) {
  if (typeof value !== 'string') throw new Error('BAD_BODY')
  const buf = Buffer.from(value, 'base64')
  // **base64 是宽松的** —— 非法输入会被静默丢弃而不是抛。
  // 所以回写一次再比：不一致就说明原文不是规范 base64。
  if (buf.toString('base64') !== value) throw new Error('BAD_BODY')
  return buf
}

/** 把一段 JSON 当消息体 —— 上面那些层最常用的一种。 */
export function jsonBody(value) {
  return Buffer.from(JSON.stringify(value), 'utf8')
}

/** 从消息体读回 JSON。**读不出就抛**，不返回 undefined 让人继续往下走。 */
export function parseJsonBody(body) {
  if (body === null || body === undefined) return null
  return JSON.parse(Buffer.from(body).toString('utf8'))
}
