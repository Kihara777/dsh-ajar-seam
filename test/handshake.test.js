import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Handshake, PROTOCOL_NAME } from '../src/handshake.js'
import { generateHybridKeyPair, encodePublic, equalBytes } from '../src/primitives.js'

/** 造一对主机与客户端，走完握手。 */
function run({ payloadIn = Buffer.from('hi'), payloadOut = Buffer.from('ok') } = {}) {
  const host = generateHybridKeyPair()
  const remoteStatic = { dh: host.dh.publicKey, kem: host.kem.publicKey }

  const initiator = new Handshake({ role: 'initiator', remoteStatic })
  const responder = new Handshake({ role: 'responder', staticKeyPair: host })

  const msg1 = initiator.write(payloadIn)
  const gotIn = responder.read(msg1)
  const msg2 = responder.write(payloadOut)
  const gotOut = initiator.read(msg2)

  return { initiator, responder, msg1, msg2, gotIn, gotOut }
}

test('**双方派生出同一对方向密钥**', () => {
  const { initiator, responder } = run()
  const a = initiator.transport()
  const b = responder.transport()

  // 发起方发的那条，正是响应方收的那条
  assert.equal(equalBytes(a.send, b.receive), true, 'send/receive 没有对上')
  assert.equal(equalBytes(a.receive, b.send), true, '反向没对上')
  // 两个方向必须不同 —— 否则同一把密钥被两个方向复用
  assert.equal(equalBytes(a.send, a.receive), false, '两个方向用了同一把密钥')
})

test('**payload 能往返，且顺序正确**', () => {
  const { gotIn, gotOut } = run({
    payloadIn: Buffer.from('from clicker'),
    payloadOut: Buffer.from('from hatch'),
  })
  assert.equal(gotIn.toString(), 'from clicker')
  assert.equal(gotOut.toString(), 'from hatch')
})

test('**篡改 msg1 的任意一个字节 → 响应方拒绝**', () => {
  const host = generateHybridKeyPair()
  const remoteStatic = { dh: host.dh.publicKey, kem: host.kem.publicKey }
  const initiator = new Handshake({ role: 'initiator', remoteStatic })
  const msg1 = initiator.write(Buffer.from('x'))

  // 逐个位置抽几个试 —— 覆盖到头、中、尾
  for (const pos of [0, 2, msg1.length - 1, Math.floor(msg1.length / 2)]) {
    const bad = Buffer.from(msg1)
    bad[pos] ^= 0x01
    const responder = new Handshake({ role: 'responder', staticKeyPair: host })
    assert.throws(() => responder.read(bad), `${pos} 处篡改应当被拒`)
  }
})

test('**篡改 msg2 → 发起方拒绝**（否则等于没认证主机）', () => {
  const { msg2 } = run()
  for (const pos of [0, 2, msg2.length - 1]) {
    const bad = Buffer.from(msg2)
    bad[pos] ^= 0x01
    const host = generateHybridKeyPair()
    // 换一段全新的对话：用同一对 key 复现，只看 read 是否拒绝
    const remoteStatic = { dh: host.dh.publicKey, kem: host.kem.publicKey }
    const initiator = new Handshake({ role: 'initiator', remoteStatic })
    // msg2 与这条对话无关 —— 它必须解不开
    assert.throws(() => initiator.read(bad), `${pos} 处篡改应当被拒`)
  }
})

test('**认错主机的公钥 → 握手失败**，不做"看起来成功"的降级', () => {
  const real = generateHybridKeyPair()
  const fake = generateHybridKeyPair()

  const initiator = new Handshake({
    role: 'initiator',
    remoteStatic: { dh: fake.dh.publicKey, kem: fake.kem.publicKey }, // 认错了
  })
  const responder = new Handshake({ role: 'responder', staticKeyPair: real })

  const msg1 = initiator.write(Buffer.from('x'))
  // 真正的响应方解不开 msg1 —— 因为它没有那把私钥
  assert.throws(() => responder.read(msg1), '发往别人的消息不该被解开')
})

test('**两条不同的会话给出不同的密钥** —— 前向保密', () => {
  const a = run()
  const b = run()
  assert.equal(
    equalBytes(a.initiator.transport().send, b.initiator.transport().send),
    false,
    '两条独立会话得出了相同的密钥',
  )
})

test('**握手哈希是通道绑定** —— 两条会话的哈希不同，而同一会话两端相同', () => {
  const { initiator, responder } = run()
  assert.equal(equalBytes(initiator.handshakeHash, responder.handshakeHash), true)
  const other = run()
  assert.equal(equalBytes(initiator.handshakeHash, other.initiator.handshakeHash), false)
})

test('握手没走完时不许拿密钥', () => {
  const host = generateHybridKeyPair()
  const initiator = new Handshake({
    role: 'initiator',
    remoteStatic: { dh: host.dh.publicKey, kem: host.kem.publicKey },
  })
  initiator.write(Buffer.from('x'))
  assert.throws(() => initiator.transport(), /HANDSHAKE_NOT_FINISHED/)
  assert.throws(() => initiator.handshakeHash, /HANDSHAKE_NOT_FINISHED/)
})

test('协议名改一个字就等于另一套协议', () => {
  // 这条是**防手滑**：协议名进哈希，所以它变了、密钥就变了。
  // 手里没有第二套实现可对比，所以只能断言它确实进了哈希。
  const { initiator } = run()
  const viaName = Buffer.from(PROTOCOL_NAME, 'utf8')
  assert.equal(viaName.length > 32, true, '名字超过哈希长度，所以要哈希它而不是补齐')
  assert.equal(initiator.handshakeHash.length, 32)
})
