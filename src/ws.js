/**
 * WebSocket 的几条小消息。
 *
 * ```
 * ws-open    { url }                     开一条，回应是一条长流
 * ws-send    { socket, kind } + 载荷      一次一帧往前走
 * ws-close   { socket, code, reason }
 * ```
 *
 * 形状与 `http.js` 一样：`u32le(元信息长度) | 元信息(JSON) | 载荷`。
 * **两处用同一种形状**，读代码的人不用记两套。
 */
import { concat, u32le, readU32le, utf8Encode, utf8Decode } from './bytes.js'

const MAX_META = 8 * 1024

function pack(meta, payload) {
  const m = utf8Encode(JSON.stringify(meta))
  if (m.length > MAX_META) throw new Error('WS_META_TOO_LARGE')
  return concat(u32le(m.length), m, payload ?? new Uint8Array(0))
}

function unpack(bytes) {
  if (bytes.length < 4) throw new Error('WS_META_TRUNCATED')
  const len = readU32le(bytes, 0)
  if (len > MAX_META) throw new Error('WS_META_TOO_LARGE')
  if (bytes.length < 4 + len) throw new Error('WS_META_TRUNCATED')
  let meta
  try { meta = JSON.parse(utf8Decode(bytes.subarray(4, 4 + len))) } catch { throw new Error('BAD_WS_META') }
  if (meta === null || typeof meta !== 'object') throw new Error('BAD_WS_META')
  return { meta, payload: bytes.subarray(4 + len) }
}

/** 只认 `ws://` 与 `wss://`。**别的协议在这一层没有意义。** */
export function encodeWsOpen({ url }) {
  if (typeof url !== 'string') throw new Error('BAD_WS_URL')
  if (!/^wss?:\/\//.test(url)) throw new Error('BAD_WS_URL')
  return pack({ url })
}

export function decodeWsOpen(bytes) {
  const { meta } = unpack(bytes)
  if (typeof meta.url !== 'string' || !/^wss?:\/\//.test(meta.url)) throw new Error('BAD_WS_URL')
  return { url: meta.url }
}

/** 一帧。`kind` 只能是 `text` 或 `binary` —— 混了对端就解错。 */
export function encodeWsFrame({ socket, kind, data }) {
  if (kind !== 'text' && kind !== 'binary') throw new Error('BAD_WS_KIND')
  if (typeof socket !== 'string' || socket === '') throw new Error('BAD_WS_SOCKET')
  return pack({ socket, kind }, data)
}

export function decodeWsFrame(bytes) {
  const { meta, payload } = unpack(bytes)
  if (meta.kind !== 'text' && meta.kind !== 'binary') throw new Error('BAD_WS_KIND')
  if (typeof meta.socket !== 'string' || meta.socket === '') throw new Error('BAD_WS_SOCKET')
  return { socket: meta.socket, kind: meta.kind, data: payload }
}

export function encodeWsClose({ socket, code = 1000, reason = '' }) {
  if (typeof socket !== 'string' || socket === '') throw new Error('BAD_WS_SOCKET')
  return pack({ socket, code, reason })
}

export function decodeWsClose(bytes) {
  const { meta } = unpack(bytes)
  if (typeof meta.socket !== 'string' || meta.socket === '') throw new Error('BAD_WS_SOCKET')
  return { socket: meta.socket, code: Number(meta.code) || 1000, reason: String(meta.reason ?? '') }
}
