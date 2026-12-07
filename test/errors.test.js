import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ERRORS, describe, explain, errorBody } from '../src/errors.js'

test('**每个码都要能回答三件事**', () => {
  for (const [code, entry] of Object.entries(ERRORS)) {
    assert.ok(typeof entry.who === 'string' && entry.who !== '', `${code} 没说谁发`)
    assert.ok(entry.certainty === 'certain' || entry.certainty === 'unclear', `${code} 没说确定程度`)
    assert.ok(typeof entry.next === 'string' && entry.next !== '', `${code} 没说下一步`)
  }
})

test('**不确定的码不许伪装成确定的**', () => {
  // 这一条是旧实现的教训：中继回一个模糊的拒绝，而那一端把它
  // 说成「你的钥匙失效了」—— 那是在替用户下一个我们不知道的结论。
  assert.equal(ERRORS.REJECTED.certainty, 'unclear')
  assert.match(ERRORS.REJECTED.next, /不知道原因/)
  assert.match(ERRORS.UNREACHABLE.next, /连不上/)
})

test('**未知码不外推** —— 返回 null，由调用方按 REJECTED 处理', () => {
  assert.equal(describe('SOMETHING_NEW'), null)
  assert.match(explain('SOMETHING_NEW'), /未定义/)
  assert.match(explain('SOMETHING_NEW'), /不知道原因/)
})

test('errorBody：未知码降级成 REJECTED，而**原始码留着**', () => {
  const body = errorBody('SOMETHING_NEW', 'detail here')
  assert.equal(body.ok, false)
  assert.equal(body.code, 'REJECTED')
  assert.equal(body.raw, 'SOMETHING_NEW', '原始码丢了 —— 查日志时看不到对方真正说了什么')
  assert.equal(body.detail, 'detail here')
})

test('errorBody：已知码原样传，不带 raw', () => {
  const body = errorBody('CREDENTIAL_REVOKED')
  assert.equal(body.code, 'CREDENTIAL_REVOKED')
  assert.equal(body.raw, undefined)
})

test('表是冻结的 —— 运行时改不动', () => {
  assert.throws(() => { ERRORS.NEW_ONE = {} }, TypeError)
})
