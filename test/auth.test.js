import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto'
import { AUTH_CONTEXT, signedPayload, encodeAuthProof, decodeAuthProof } from '../src/auth.js'
import { hash } from '../src/primitives.js'
import { utf8Encode, concat, u64le } from '../src/bytes.js'

/** 一把 Ed25519 钥匙 —— 与浏览器那边用的是同一种。 */
function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)
  return { publicKey, privateKey, raw: new Uint8Array(raw) }
}

function prove(key, handshakeHash, seq) {
  const sig = sign(null, signedPayload(handshakeHash, seq), key.privateKey)
  return encodeAuthProof({ seq, publicKey: key.raw, signature: new Uint8Array(sig) })
}

test('**要签的东西里有三样** —— 前缀、通道、序号', () => {
  const h = hash(utf8Encode('channel'))
  const p = signedPayload(h, 7)
  assert.equal(p.length, AUTH_CONTEXT.length + 32 + 8)
  // 换个序号就是另一份
  assert.notDeepEqual(signedPayload(h, 8), p)
  // 换个通道就是另一份
  assert.notDeepEqual(signedPayload(hash(utf8Encode('other')), 7), p)
})

test('证明能往返', () => {
  const key = newKey()
  const h = hash(utf8Encode('c'))
  const got = decodeAuthProof(prove(key, h, 3))
  assert.equal(got.seq, 3)
  assert.deepEqual([...got.publicKey], [...key.raw])
  assert.equal(got.signature.length, 64)
})

test('**签名真的能验** —— 而换一字节就验不过', () => {
  const key = newKey()
  const h = hash(utf8Encode('c'))
  const proof = decodeAuthProof(prove(key, h, 1))
  assert.equal(verify(null, signedPayload(h, 1), key.publicKey, proof.signature), true)

  const bad = proof.signature.slice()
  bad[0] ^= 0xff
  assert.equal(verify(null, signedPayload(h, 1), key.publicKey, bad), false)
})

test('**换一条通道 → 同一份签名无效**（通道绑定真的起作用）', () => {
  const key = newKey()
  const mine = hash(utf8Encode('my channel'))
  const proof = decodeAuthProof(prove(key, mine, 1))
  const other = hash(utf8Encode('other channel'))
  assert.equal(verify(null, signedPayload(other, 1), key.publicKey, proof.signature), false)
})

test('**序号不许是负的或不是整数** —— 否则重放检测就靠不住', () => {
  const h = hash(utf8Encode('c'))
  for (const bad of [-1, 1.5, Number.NaN]) {
    assert.throws(() => signedPayload(h, bad), /BAD_SEQ/)
  }
})

test('截断的证明要报清楚', () => {
  const key = newKey()
  const full = prove(key, hash(utf8Encode('c')), 1)
  // **结构断了的**：解码就知道
  assert.throws(() => decodeAuthProof(full.subarray(0, 6)), /PROOF_TRUNCATED/)
  assert.throws(() => decodeAuthProof(full.subarray(0, 13)), /PROOF_TRUNCATED/)
})

test('**签名少一字节 → 结构完整，但验不过** —— 失败要关着', () => {
  const key = newKey()
  const h = hash(utf8Encode('c'))
  const full = prove(key, h, 1)
  // 砍掉签名最后一字节：长度字段还说得通，所以解码不报错
  const cut = decodeAuthProof(full.subarray(0, full.length - 1))
  assert.equal(cut.signature.length, 63)
  assert.equal(verify(null, signedPayload(h, 1), key.publicKey, cut.signature), false)
})
