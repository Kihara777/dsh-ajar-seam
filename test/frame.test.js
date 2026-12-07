import { test } from 'node:test'
import assert from 'node:assert/strict'
import { RecordLayer, nonceOf } from '../src/frame.js'
import { ReplayWindow, WINDOW, MAX_SKIP } from '../src/replay.js'
import { Handshake } from '../src/handshake.js'
import { nodeBackend } from '../src/backend-node.js'
import { generateHybridKeyPair, hash } from '../src/primitives.js'
import { utf8Encode, utf8Decode, readU64le, u64le, concat } from '../src/bytes.js'

/** 走完握手，拿到一对**互相对称**的帧层。 */
async function pair() {
  const host = generateHybridKeyPair()
  const initiator = await new Handshake({
    role: 'initiator',
    remoteStatic: { dh: host.dh.publicKey, kem: host.kem.publicKey },
    backend: nodeBackend,
  }).init()
  const responder = await new Handshake({
    role: 'responder', staticKeyPair: host, backend: nodeBackend,
  }).init()
  await responder.read(await initiator.write())
  await initiator.read(await responder.write())

  const a = initiator.transport()
  const b = responder.transport()
  const hh = initiator.handshakeHash
  return {
    a: new RecordLayer({ send: a.send, receive: a.receive, handshakeHash: hh, backend: nodeBackend }),
    b: new RecordLayer({ send: b.send, receive: b.receive, handshakeHash: hh, backend: nodeBackend }),
  }
}

test('**帧能往返，两个方向都行**', async () => {
  const { a, b } = await pair()
  assert.equal(utf8Decode(await b.open(await a.seal(utf8Encode('ping')))), 'ping')
  assert.equal(utf8Decode(await a.open(await b.seal(utf8Encode('pong')))), 'pong')
})

test('**序号从 0 起，一条一增**', async () => {
  const { a, b } = await pair()
  assert.equal(a.nextSeq, 0)
  await b.open(await a.seal(utf8Encode('x')))
  assert.equal(a.nextSeq, 1)
  await b.open(await a.seal(utf8Encode('y')))
  assert.equal(a.nextSeq, 2)
  assert.equal(b.highestReceived, 1)
})

test('**重放同一条 → REPLAY**', async () => {
  const { a, b } = await pair()
  const frame = await a.seal(utf8Encode('once'))
  await b.open(frame)
  await assert.rejects(() => b.open(frame), /REPLAY/)
})

test('**改序号 → 解不开**（它进了认证数据）', async () => {
  const { a, b } = await pair()
  const frame = await a.seal(utf8Encode('x'))
  const bad = concat(u64le(99), frame.subarray(8))
  await assert.rejects(() => b.open(bad))
})

test('**改密文 → 解不开**', async () => {
  const { a, b } = await pair()
  const frame = await a.seal(utf8Encode('hello'))
  const bad = frame.slice()
  bad[bad.length - 1] ^= 0xff
  await assert.rejects(() => b.open(bad))
})

test('**窗口内乱序可以接受**', async () => {
  const { a, b } = await pair()
  const f0 = await a.seal(utf8Encode('0'))
  const f1 = await a.seal(utf8Encode('1'))
  const f2 = await a.seal(utf8Encode('2'))
  assert.equal(utf8Decode(await b.open(f2)), '2')
  assert.equal(utf8Decode(await b.open(f0)), '0')
  assert.equal(utf8Decode(await b.open(f1)), '1')
})

test('**窗口外太旧的 → STALE_FRAME**', async () => {
  const { a, b } = await pair()
  const old = await a.seal(utf8Encode('old'))
  for (let i = 1; i <= WINDOW + 1; i++) await b.open(await a.seal(utf8Encode(String(i))))
  await assert.rejects(() => b.open(old), /STALE_FRAME/)
})

test('**跳太远 → SEQ_AHEAD**', async () => {
  const { a, b } = await pair()
  const frame = await a.seal(utf8Encode('x'))
  const far = concat(u64le(MAX_SKIP + 10), frame.subarray(8))
  await assert.rejects(() => b.open(far), /SEQ_AHEAD/)
})

test('**伪造帧不许把窗口推前** —— 否则不用密钥就能打断连接', async () => {
  const { a, b } = await pair()
  const good = await a.seal(utf8Encode('real'))
  const forged = concat(u64le(50), good.subarray(8))
  await assert.rejects(() => b.open(forged))
  assert.equal(b.highestReceived, -1, '伪造帧推进了窗口')
  assert.equal(utf8Decode(await b.open(good)), 'real')
})

test('**跨连接的旧帧解不开** —— 新握手就是新密钥', async () => {
  const one = await pair()
  const two = await pair()
  const frame = await one.a.seal(utf8Encode('from old session'))
  await assert.rejects(() => two.b.open(frame))
})

test('**两个方向用不同的密钥** —— 把 A 的帧回给 A 无效', async () => {
  const { a } = await pair()
  const frame = await a.seal(utf8Encode('x'))
  await assert.rejects(() => a.open(frame))
})

test('nonce 形状：4 字节零 + 8 字节小端序号', () => {
  const n = nonceOf(1)
  assert.equal(n.length, 12)
  const dv = new DataView(n.buffer)
  assert.equal(dv.getUint32(0, true), 0)
  assert.equal(dv.getBigUint64(4, true), 1n)
})

test('**窗口只保留有界的记忆** —— 它不是无限集合', async () => {
  const { a, b } = await pair()
  for (let i = 0; i < WINDOW * 4; i++) await b.open(await a.seal(utf8Encode('x')))
  assert.equal(b.highestReceived, WINDOW * 4 - 1)
})

test('commit 不许接受一个本来就该拒的序号', () => {
  const w = new ReplayWindow()
  w.commit(0)
  assert.throws(() => w.commit(0), /REPLAY_COMMIT_WITHOUT_CHECK/)
  for (let i = 1; i <= WINDOW * 2; i++) w.commit(i)
  assert.throws(() => w.commit(1), /REPLAY_COMMIT_WITHOUT_CHECK/)
})

test('**握手哈希不同 → 帧不通用**（通道绑定真的起作用）', async () => {
  const host = generateHybridKeyPair()
  const i = await new Handshake({
    role: 'initiator',
    remoteStatic: { dh: host.dh.publicKey, kem: host.kem.publicKey },
    backend: nodeBackend,
  }).init()
  const r = await new Handshake({
    role: 'responder', staticKeyPair: host, backend: nodeBackend,
  }).init()
  await r.read(await i.write())
  await i.read(await r.write())

  const t = i.transport()
  const sender = new RecordLayer({
    send: t.send, receive: t.receive,
    handshakeHash: hash(utf8Encode('other channel')),
    backend: nodeBackend,
  })
  const real = new RecordLayer({
    send: r.transport().send, receive: r.transport().receive,
    handshakeHash: i.handshakeHash,
    backend: nodeBackend,
  })
  await assert.rejects(() => real.open(sender.seal(utf8Encode('x'))))
})
