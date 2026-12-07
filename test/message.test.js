import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Handshake } from '../src/handshake.js'
import { nodeBackend } from '../src/backend-node.js'
import { RecordLayer } from '../src/frame.js'
import { generateHybridKeyPair } from '../src/primitives.js'
import {
  encodeRequest,
  encodeResponse,
  decode,
  jsonBody,
  parseJsonBody,
  MESSAGE_VERSION,
  MAX_MESSAGE_BYTES,
} from '../src/message.js'

import { utf8Decode, utf8Encode } from '../src/bytes.js'

test('请求能往返', () => {
  const buf = encodeRequest({ id: 7, op: 'connect', body: utf8Encode('payload') })
  const msg = decode(buf)
  assert.equal(msg.kind, 'request')
  assert.equal(msg.id, 7)
  assert.equal(msg.op, 'connect')
  assert.equal(utf8Decode(msg.body), 'payload')
})

test('回应能往返 —— 成功与失败两种', () => {
  const ok = decode(encodeResponse({ id: 1, ok: true, body: utf8Encode('r') }))
  assert.equal(ok.ok, true)
  assert.equal(ok.code, undefined)

  const bad = decode(encodeResponse({ id: 2, ok: false, code: 'CREDENTIAL_REVOKED' }))
  assert.equal(bad.ok, false)
  assert.equal(bad.code, 'CREDENTIAL_REVOKED')
})

test('**失败必须带 code** —— 否则对方只知道"不行"', () => {
  assert.throws(() => encodeResponse({ id: 1, ok: false }), /MISSING_CODE/)
})

test('**原始码保留** —— 未知码降级后仍能查到对方说了什么', () => {
  const msg = decode(encodeResponse({ id: 3, ok: false, code: 'REJECTED', raw: 'SOMETHING_NEW' }))
  assert.equal(msg.code, 'REJECTED')
  assert.equal(msg.raw, 'SOMETHING_NEW')
})

test('**版本不对 → PROTOCOL_MISMATCH**，不是 BAD_MESSAGE', () => {
  // 「版本不一致」与「形状坏了」的处置不同：前者升级就能解决。
  const buf = utf8Encode(JSON.stringify({ v: 99, k: 'q', id: 1, op: 'x' }))
  assert.throws(() => decode(buf), /PROTOCOL_MISMATCH/)
})

test('形状不对一律拒 —— 宽松的解析器是协议腐烂的起点', () => {
  const cases = [
    ['数组', [1, 2, 3]],
    ['null', null],
    ['缺 kind', { v: MESSAGE_VERSION, id: 1, op: 'x' }],
    ['kind 不认识', { v: MESSAGE_VERSION, k: 'z', id: 1 }],
    ['id 是字符串', { v: MESSAGE_VERSION, k: 'q', id: '1', op: 'x' }],
    ['id 是小数', { v: MESSAGE_VERSION, k: 'q', id: 1.5, op: 'x' }],
    ['id 是负的', { v: MESSAGE_VERSION, k: 'q', id: -1, op: 'x' }],
    ['请求缺 op', { v: MESSAGE_VERSION, k: 'q', id: 1 }],
    ['op 是空串', { v: MESSAGE_VERSION, k: 'q', id: 1, op: '' }],
    ['回应缺 ok', { v: MESSAGE_VERSION, k: 's', id: 1 }],
    ['回应失败但缺 code', { v: MESSAGE_VERSION, k: 's', id: 1, ok: false }],
    ['body 不是字符串', { v: MESSAGE_VERSION, k: 'q', id: 1, op: 'x', body: 123 }],
    ['body 不是规范 base64', { v: MESSAGE_VERSION, k: 'q', id: 1, op: 'x', body: '!!not base64!!' }],
  ]
  for (const [name, obj] of cases) {
    assert.throws(() => decode(utf8Encode(JSON.stringify(obj))), /BAD_|PROTOCOL|MISSING/, `${name} 应当被拒`)
  }
})

test('不是 JSON 也拒', () => {
  assert.throws(() => decode(utf8Encode('not json at all')), /BAD_MESSAGE/)
})

test('**超大消息拒** —— 一次误发不该拖垮进程', () => {
  assert.throws(
    () => encodeRequest({ id: 1, op: 'x', body: Buffer.alloc(MAX_MESSAGE_BYTES + 1) }),
    /MESSAGE_TOO_LARGE/,
  )
})

test('**没有 body 与空 body 不是一回事**', () => {
  const none = decode(encodeRequest({ id: 1, op: 'x' }))
  const empty = decode(encodeRequest({ id: 1, op: 'x', body: Buffer.alloc(0) }))
  assert.equal(none.body, null)
  assert.equal(empty.body.length, 0)
})

test('JSON 体：往返', () => {
  const value = { path: '/api/sessions', method: 'GET' }
  const buf = encodeRequest({ id: 5, op: 'http', body: jsonBody(value) })
  const msg = decode(buf)
  assert.deepEqual(parseJsonBody(msg.body), value)
})

test('**读不出 JSON 就抛** —— 不返回 undefined 让人继续往下走', async () => {
  assert.throws(() => parseJsonBody(utf8Encode('{oops')))
  assert.equal(parseJsonBody(null), null)
})

test('**全链路**：握手 → 帧 → 消息，一路走通', async () => {
  // 单独测每一层都绿，不等于拼起来能用 —— 这条把它们串一次。
  const host = generateHybridKeyPair()
  const i = await new Handshake({ role: 'initiator', remoteStatic: { dh: host.dh.publicKey, kem: host.kem.publicKey }, backend: nodeBackend }).init()
  const r = await new Handshake({ role: 'responder', staticKeyPair: host, backend: nodeBackend }).init()
  await r.read(await i.write())
  await i.read(await r.write())

  const a = new RecordLayer({ send: i.transport().send, receive: i.transport().receive, handshakeHash: i.handshakeHash, backend: nodeBackend })
  const b = new RecordLayer({ send: r.transport().send, receive: r.transport().receive, handshakeHash: r.handshakeHash, backend: nodeBackend })

  // 请求 →
  const q = decode(await b.open(await a.seal(encodeRequest({ id: 1, op: 'connect', body: jsonBody({ want: 'dsh' }) }))))
  assert.equal(q.op, 'connect')
  assert.deepEqual(parseJsonBody(q.body), { want: 'dsh' })

  // ← 回应
  const s = decode(await a.open(await b.seal(encodeResponse({ id: q.id, ok: true, body: jsonBody({ ok: 1 }) }))))
  assert.equal(s.id, 1)
  assert.equal(s.ok, true)

  // ← 失败回应
  const f = decode(await a.open(await b.seal(encodeResponse({ id: 2, ok: false, code: 'CREDENTIAL_REVOKED' }))))
  assert.equal(f.code, 'CREDENTIAL_REVOKED')
})

test('**`more` 表示后面还有** —— 长流靠它', () => {
  const part = decode(encodeResponse({ id: 5, ok: true, body: utf8Encode('x'), more: true }))
  assert.equal(part.more, true)
  const last = decode(encodeResponse({ id: 5, ok: true, body: utf8Encode('y') }))
  assert.equal(last.more, false, '没写 more 就是 false —— 默认是「说完了」')
  // **不是布尔的 more 要拒** —— 宽松解析是协议腐烂的起点
  const bad = utf8Encode('{"v":1,"k":"s","id":1,"ok":true,"more":"yes"}')
  assert.throws(() => decode(bad), /BAD_MORE/)
})
