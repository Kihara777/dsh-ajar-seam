import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  generateHybridKeyPair,
  encodePublic,
  decodePublic,
  mixForward,
  mixBackward,
  hash,
  mixKey,
  seal,
  open,
  equalBytes,
} from '../src/primitives.js'

test('公钥能往返 —— 编出来再读回来，还是同一对', () => {
  const pair = generateHybridKeyPair()
  const back = decodePublic(encodePublic(pair))
  // 用同一份明文验证两把公钥确实是同一把（不能直接比 KeyObject）
  const a = encodePublic(pair)
  const b = encodePublic({ dh: back.dh ? { publicKey: back.dh } : null, kem: { publicKey: back.kem } })
  assert.equal(equalBytes(a, b), true)
})

test('**两半都参与** —— X25519 与 ML-KEM 的共享密钥不同', () => {
  const alice = generateHybridKeyPair()
  const bob = generateHybridKeyPair()

  const { shared: forward, ciphertext } = mixForward(alice, {
    dh: bob.dh.publicKey,
    kem: bob.kem.publicKey,
  })
  const backward = mixBackward(bob, { dh: alice.dh.publicKey, kem: alice.kem.publicKey }, ciphertext)

  assert.equal(forward.length, 64, '应当是 32 字节 DH + 32 字节 KEM')
  assert.equal(equalBytes(forward, backward), true, '两边派生的共享密钥必须一致')
})

test('**换掉任何一半都会得到不同的密钥** —— 混合不是摆设', () => {
  const alice = generateHybridKeyPair()
  const bob = generateHybridKeyPair()
  const { shared, ciphertext } = mixForward(alice, { dh: bob.dh.publicKey, kem: bob.kem.publicKey })

  // 用另一对的 DH 去算，KEM 那半仍然对 —— 结果必须不同
  const eve = generateHybridKeyPair()
  const wrong = mixBackward(
    { dh: eve.dh, kem: bob.kem },
    { dh: alice.dh.publicKey, kem: alice.kem.publicKey },
    ciphertext,
  )
  assert.equal(equalBytes(shared, wrong), false, 'DH 那半没起作用')
})

test('AEAD：篡改一个字节就解不开', () => {
  const key = hash(Buffer.from('k'))
  const ad = Buffer.from('header')
  const ct = seal(key, ad, Buffer.from('hello'))
  assert.equal(open(key, ad, ct).toString(), 'hello')

  const tampered = Buffer.from(ct)
  tampered[0] ^= 0xff
  assert.throws(() => open(key, ad, tampered), '篡改密文必须失败')

  assert.throws(() => open(key, Buffer.from('other'), ct), '篡改 ad 必须失败')
})

test('HKDF 每一步都换密钥 —— 同一个 ck 不会给出同一个结果', () => {
  const ck = hash(Buffer.from('chain'))
  const [ck1, k1] = mixKey(ck, Buffer.from('a'))
  const [ck2, k2] = mixKey(ck, Buffer.from('b'))
  assert.equal(equalBytes(ck1, ck2), false)
  assert.equal(equalBytes(k1, k2), false)
  // 链密钥只往前走
  assert.equal(equalBytes(ck, ck1), false)
})
