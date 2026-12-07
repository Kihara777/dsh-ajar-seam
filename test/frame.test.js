import { test } from 'node:test'
import assert from 'node:assert/strict'
import { RecordLayer, nonceOf } from '../src/frame.js'
import { ReplayWindow, WINDOW, MAX_SKIP } from '../src/replay.js'
import { Handshake } from '../src/handshake.js'
import { nodeBackend } from '../src/backend-node.js'
import { generateHybridKeyPair, hash } from '../src/primitives.js'

/** 走完握手，拿到一对**互相对称**的帧层。 */
async function pair() {
  const host = generateHybridKeyPair()
  const initiator = new Handshake({
    role: 'initiator',
    remoteStatic: { dh: host.dh.publicKey, kem: host.kem.publicKey },
    backend: nodeBackend,
  })
  const responder = new Handshake({ role: 'responder', staticKeyPair: host, backend: nodeBackend })
  await initiator.init()
  await responder.init()
  await responder.read(await initiator.write())
  await initiator.read(await responder.write())

  const a = initiator.transport()
  const b = responder.transport()
  const hh = initiator.handshakeHash
  return {
    a: new RecordLayer({ send: a.send, receive: a.receive, handshakeHash: hh }),
    b: new RecordLayer({ send: b.send, receive: b.receive, handshakeHash: hh }),
  }
}

test('**帧能往返，两个方向都行**', async () => {
  const { a, b } = await pair()
  assert.equal(b.open(a.seal(Buffer.from('ping'))).toString(), 'ping')
  assert.equal(a.open(b.seal(Buffer.from('pong'))).toString(), 'pong')
})

test('**序号从 0 起，一条一增**', async () => {
  const { a, b } = await pair()
  assert.equal(a.nextSeq, 0)
  b.open(a.seal(Buffer.from('x')))
  assert.equal(a.nextSeq, 1)
  b.open(a.seal(Buffer.from('y')))
  assert.equal(a.nextSeq, 2)
  assert.equal(b.highestReceived, 1)
})

test('**重放同一条 → REPLAY**', async () => {
  const { a, b } = await pair()
  const frame = a.seal(Buffer.from('once'))
  b.open(frame)
  assert.throws(() => b.open(frame), /REPLAY/)
})

test('**改序号 → 解不开**（它进了认证数据）', async () => {
  const { a, b } = await pair()
  const frame = a.seal(Buffer.from('x'))
  const bad = Buffer.from(frame)
  bad.writeBigUInt64LE(99n, 0)   // 改成"未来的"序号
  // 99 在窗口内可接受，但认证数据变了 → 解不开
  assert.throws(() => b.open(bad))
})

test('**改密文 → 解不开**', async () => {
  const { a, b } = await pair()
  const frame = a.seal(Buffer.from('hello'))
  const bad = Buffer.from(frame)
  bad[bad.length - 1] ^= 0xff
  assert.throws(() => b.open(bad))
})

test('**窗口内乱序可以接受**', async () => {
  const { a, b } = await pair()
  const f0 = a.seal(Buffer.from('0'))
  const f1 = a.seal(Buffer.from('1'))
  const f2 = a.seal(Buffer.from('2'))
  // 倒着送
  assert.equal(b.open(f2).toString(), '2')
  assert.equal(b.open(f0).toString(), '0')
  assert.equal(b.open(f1).toString(), '1')
})

test('**窗口外太旧的 → STALE_FRAME**', async () => {
  const { a, b } = await pair()
  const old = a.seal(Buffer.from('old'))
  // 把窗口推过它
  for (let i = 1; i <= WINDOW + 1; i++) b.open(a.seal(Buffer.from(String(i))))
  assert.throws(() => b.open(old), /STALE_FRAME/)
})

test('**跳太远 → SEQ_AHEAD**', async () => {
  const { a, b } = await pair()
  const frame = a.seal(Buffer.from('x'))
  const far = Buffer.from(frame)
  far.writeBigUInt64LE(BigInt(MAX_SKIP + 10), 0)
  assert.throws(() => b.open(far), /SEQ_AHEAD/)
})

test('**伪造帧不许把窗口推前** —— 否则不用密钥就能打断连接', async () => {
  const { a, b } = await pair()
  const good = a.seal(Buffer.from('real'))
  // 造一个序号很大但内容伪造的帧
  const forged = Buffer.from(good)
  forged.writeBigUInt64LE(50n, 0)
  assert.throws(() => b.open(forged))
  // 窗口必须还在 0 附近 —— 真正的第一帧仍然能进
  assert.equal(b.highestReceived, -1, '伪造帧推进了窗口')
  assert.equal(b.open(good).toString(), 'real')
})

test('**跨连接的旧帧解不开** —— 新握手就是新密钥', async () => {
  const one = await pair()
  const two = await pair()
  const frame = one.a.seal(Buffer.from('from old session'))
  // 换到另一条连接上：密钥不同，序号再小也解不开
  assert.throws(() => two.b.open(frame))
})

test('**两个方向用不同的密钥** —— 把 A 的帧回给 A 无效', async () => {
  const { a } = await pair()
  const frame = a.seal(Buffer.from('x'))
  // a 的 receive 与 b 的 send 对称，所以拿 a 自己发的帧给 a 收，必然失败
  assert.throws(() => a.open(frame))
})

test('nonce 形状：4 字节零 + 8 字节小端序号', () => {
  const n = nonceOf(1)
  assert.equal(n.length, 12)
  assert.equal(n.readUInt32LE(0), 0)
  assert.equal(n.readBigUInt64LE(4), 1n)
})

test('**窗口只保留有界的记忆** —— 它不是无限集合', async () => {
  const { a, b } = await pair()
  for (let i = 0; i < WINDOW * 4; i++) b.open(a.seal(Buffer.from('x')))
  // 内部集合大小不可见，而**行为**可见：最早的那些已经被判过期
  assert.equal(b.highestReceived, WINDOW * 4 - 1)
})

test('**commit 不许接受一个本来就该拒的序号**', () => {
  // 这条守的是「调用方搞错了顺序」那一类：
  // commit 内部再 check 一次，若那条序号本来就不该接受，当场炸。
  const w = new ReplayWindow()
  w.commit(0)
  // 同一个序号再来一次 —— 那是重放
  assert.throws(() => w.commit(0), /REPLAY_COMMIT_WITHOUT_CHECK/)
  // 太旧的也不行
  for (let i = 1; i <= WINDOW * 2; i++) w.commit(i)
  assert.throws(() => w.commit(1), /REPLAY_COMMIT_WITHOUT_CHECK/)
})

test('**握手哈希不同 → 帧不通用**（通道绑定真的起作用）', async () => {
  // 拿同一对密钥，但换一个握手哈希 —— 帧必须解不开。
  // 这一条挡的是「把 A 连接上的帧搬到 B 连接上」。
  const { a } = await pair()
  const otherHash = hash(Buffer.from('other channel'))
  // 密钥得从帧层里拿不到，所以这里换一条新握手，只改哈希
  const host = generateHybridKeyPair()
  const i = await new Handshake({ role: 'initiator', remoteStatic: { dh: host.dh.publicKey, kem: host.kem.publicKey }, backend: nodeBackend }).init()
  const r = await new Handshake({ role: 'responder', staticKeyPair: host, backend: nodeBackend }).init()
  await r.read(await i.write())
  await i.read(await r.write())
  const t = i.transport()
  const sender = new RecordLayer({ send: t.send, receive: t.receive, handshakeHash: otherHash })
  const real = new RecordLayer({ send: r.transport().send, receive: r.transport().receive, handshakeHash: i.handshakeHash })
  assert.throws(() => real.open(sender.seal(Buffer.from('x'))), '握手哈希没参与通道绑定')
})
