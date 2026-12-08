import { test } from 'node:test'
import assert from 'node:assert/strict'
import { encodePairing, decodePairing, generateCode, CODE_ALPHABET, CODE_LENGTH } from '../src/pairing.js'

test('配对请求能往返，且码归一成大写', () => {
  const key = new Uint8Array([1, 2, 3, 4])
  const got = decodePairing(encodePairing({ code: 'abc23456', publicKey: key }))
  assert.equal(got.code, 'ABC23456')
  assert.deepEqual([...got.publicKey], [1, 2, 3, 4])
})

test('**码里的字符不会看错** —— 没有 0/O、1/I/l', () => {
  for (const bad of ['0', 'O', '1', 'I', 'l']) {
    assert.equal(CODE_ALPHABET.includes(bad), false, `字母表里有 ${bad}`)
  }
})

test('生成的码：长度对，字符都在字母表里', () => {
  for (let i = 0; i < 50; i++) {
    const c = generateCode()
    assert.equal(c.length, CODE_LENGTH)
    for (const ch of c) assert.ok(CODE_ALPHABET.includes(ch), `不在字母表里：${ch}`)
  }
})

test('**两次生成的码不一样** —— 它不是常量', () => {
  const seen = new Set()
  for (let i = 0; i < 20; i++) seen.add(generateCode())
  assert.equal(seen.size, 20)
})

test('截断的请求要报清楚', () => {
  assert.throws(() => decodePairing(new Uint8Array([5, 65])), /PAIRING_TRUNCATED/)
  assert.throws(() => decodePairing(new Uint8Array([])), /PAIRING_TRUNCATED/)
})

test('空码、空公钥都要拒', () => {
  assert.throws(() => encodePairing({ code: '', publicKey: new Uint8Array([1]) }), /BAD_CODE/)
  assert.throws(() => encodePairing({ code: 'ABC', publicKey: new Uint8Array([]) }), /BAD_PUBLIC_KEY/)
})
