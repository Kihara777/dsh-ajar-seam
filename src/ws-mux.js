/**
 * 在**一条 WebSocket** 上多路复用「流」。
 *
 * ## 为什么会有这个
 *
 * 2026-12-30：到 VPS 的 QUIC（UDP）在这条链路上只有 ~1KB/s（每 ~2 个 RTT
 * 才一个 1226B 的包），而 TCP 是 4.25MB/s。所以 hatch↔lodge 那条裸 QUIC
 * 换成 WebSocket（TCP），而 WebSocket **没有「流」的概念** —— 一条连接上
 * 只有消息。多路复用得自己来：
 *
 * ```
 * op(1) + id(4, little endian) + payload
 * ```
 *
 * - `HELLO`  hatch → lodge：报到（JSON { hostId, publicKey }）
 * - `PING`   hatch → lodge：心跳（连接上还在动的证据）
 * - `OPEN`   lodge → hatch：开一条新流（id 新）
 * - `DATA`  双向：流的数据
 * - `END`   双向：这一半写完（对端 push(null)）
 * - `RESET` 双向：这条流废了
 *
 * ## 两端接口不一样
 *
 * lodge 用的是 `ws` 库（`.on('message', (data) => ...)`，`send(buf, cb)`）；
 * hatch 用的是 Node 24 的全局 WebSocket（`addEventListener('message', ...)`）。
 * 所以这里不收 WebSocket 对象，只收三个函数：`send` / `onMessage` / `onClose`。
 */
import { EventEmitter } from 'node:events'
import { Duplex } from 'node:stream'

export const MUX_OP = { HELLO: 1, PING: 2, OPEN: 3, DATA: 4, END: 5, RESET: 6 }

export function encodeMuxFrame(op, id, payload = null) {
  const head = Buffer.alloc(5)
  head[0] = op
  head.writeUInt32LE(id >>> 0, 1)
  return payload === null ? head : Buffer.concat([head, payload])
}

/** 帧不完整（消息不该小于 5 字节）时返回 null —— 调用方跳过它。 */
export function decodeMuxFrame(buf) {
  if (buf.length < 5) return null
  return { op: buf[0], id: buf.readUInt32LE(1), payload: buf.subarray(5) }
}

/**
 * @param {object} options
 * @param {(buf: Buffer) => void} options.send
 * @param {(cb: (data: Buffer) => void) => void} options.onMessage
 * @param {(cb: () => void) => void} options.onClose
 */
export function createWsSession({ send, onMessage, onClose, log = () => {} }) {
  const session = new EventEmitter()
  const streams = new Map()
  let nextId = 1
  let closed = false

  const makeStream = (id) => {
    const s = new Duplex({
      read() { /* 由 push 驱动 */ },
      write(chunk, enc, cb) {
        try { send(encodeMuxFrame(MUX_OP.DATA, id, Buffer.from(chunk))) ; cb() } catch (e) { cb(e) }
      },
      final(cb) {
        try { send(encodeMuxFrame(MUX_OP.END, id)) } catch { /* 连接没了 */ }
        cb()
      },
      destroy(err, cb) {
        streams.delete(id)
        if (!closed) { try { send(encodeMuxFrame(MUX_OP.RESET, id)) } catch { /* 连接没了 */ } }
        cb(err)
      },
    })
    s.on('error', (e) => log(`流 #${id} 错误：${e?.message ?? e}`))
    streams.set(id, s)
    return s
  }

  onMessage((data) => {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data)
    const f = decodeMuxFrame(buf)
    if (f === null) return
    if (f.op === MUX_OP.HELLO) { session.emit('hello', f.payload); return }
    if (f.op === MUX_OP.PING) { session.emit('ping'); return }
    if (f.op === MUX_OP.OPEN) {
      const s = makeStream(f.id)
      session.emit('stream', s)
      return
    }
    const s = streams.get(f.id)
    if (s === undefined) return
    if (f.op === MUX_OP.DATA) s.push(f.payload)
    else if (f.op === MUX_OP.END) { s.push(null); streams.delete(f.id) }
    else if (f.op === MUX_OP.RESET) s.destroy(new Error('PEER_RESET'))
  })

  onClose(() => {
    closed = true
    for (const [, s] of streams) { try { s.push(null) } catch { /* 已关 */ } }
    streams.clear()
    session.emit('close')
  })

  session.openStream = () => {
    const id = nextId++
    send(encodeMuxFrame(MUX_OP.OPEN, id))
    return makeStream(id)
  }
  session.sendHello = (payload) => send(encodeMuxFrame(MUX_OP.HELLO, 0, payload))
  session.sendPing = () => send(encodeMuxFrame(MUX_OP.PING, 0))
  session.close = () => {
    closed = true
    for (const [, s] of streams) { try { s.destroy() } catch { /* 已关 */ } }
    streams.clear()
    session.emit('close')
  }

  return session
}
