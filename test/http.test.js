import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  encodeHttpRequest, decodeHttpRequest,
  encodeHttpResponse, decodeHttpResponse,
  MAX_META_BYTES,
} from '../src/http.js'
import { utf8Encode, utf8Decode, concat } from '../src/bytes.js'

test('请求能往返，载荷是原始字节', () => {
  const body = new Uint8Array([0, 1, 255, 128])
  const wire = encodeHttpRequest({
    method: 'post',
    path: '/api/sessions?x=1',
    headers: { host: 'dsh.g41.moe', 'content-type': 'application/json' },
    body,
  })
  const got = decodeHttpRequest(wire)
  assert.equal(got.method, 'POST', '方法应当大写归一')
  assert.equal(got.path, '/api/sessions?x=1')
  assert.equal(got.headers.host, 'dsh.g41.moe')
  assert.deepEqual([...got.body], [0, 1, 255, 128], '载荷不是原始字节')
})

test('回应能往返', () => {
  const wire = encodeHttpResponse({
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: utf8Encode('<h1>hi</h1>'),
  })
  const got = decodeHttpResponse(wire)
  assert.equal(got.status, 200)
  assert.equal(utf8Decode(got.body), '<h1>hi</h1>')
})

test('**没有载荷时也是一个完整的形状** —— 不能和"截断"混', () => {
  const wire = encodeHttpRequest({ method: 'GET', path: '/' })
  const got = decodeHttpRequest(wire)
  assert.equal(got.body.length, 0)
})

test('**path 必须是 origin-form** —— 不接受绝对 URL', () => {
  // 接受绝对 URL 就等于允许这一层发起任意外连 —— 那不是隧道该有的能力
  assert.throws(() => encodeHttpRequest({ method: 'GET', path: 'https://evil.test/' }), /BAD_PATH/)
  assert.throws(() => decodeHttpRequest(
    concat((() => { const m = utf8Encode('{"method":"GET","path":"https://evil.test/"}'); const l = new Uint8Array(4); new DataView(l.buffer).setUint32(0, m.length, true); return concat(l, m) })()),
  ), /BAD_PATH/)
})

test('**方法不许空** —— 空的方法到了对面无从判断要不要 body', () => {
  assert.throws(() => encodeHttpRequest({ method: '', path: '/' }), /BAD_METHOD/)
})

test('**状态码必须在 100..599** —— 不是"看起来像个数"就行', () => {
  for (const bad of [0, 99, 600, 200.5]) {
    assert.throws(() => encodeHttpResponse({ status: bad }), /BAD_STATUS/)
  }
})

test('截断的元信息要报清楚 —— 不是"读不到"', () => {
  const wire = encodeHttpRequest({ method: 'GET', path: '/' })
  assert.throws(() => decodeHttpRequest(wire.subarray(0, 2)), /META_TRUNCATED/)
  assert.throws(() => decodeHttpRequest(wire.subarray(0, wire.length - 1)), /META_TRUNCATED/)
})

test('**元信息超大要拒** —— 头再多也不该到这个量级', () => {
  const huge = { 'x-pad': 'a'.repeat(MAX_META_BYTES + 10) }
  assert.throws(() => encodeHttpRequest({ method: 'GET', path: '/', headers: huge }), /META_TOO_LARGE/)
})
