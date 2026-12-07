import { test } from 'node:test'
import assert from 'node:assert/strict'
import { encodeChunk, ChunkReader, iterateWebReadable, MAX_CHUNK_BYTES } from '../src/stream.js'

/** 把一组 Buffer 变成一个异步可迭代 —— 模拟一条流。 */
async function* from(chunks) {
  for (const c of chunks) yield c
}

import { utf8Decode } from '../src/bytes.js'

test('**块能一块一块读回来**', async () => {
  const wire = Buffer.concat([
    encodeChunk(Buffer.from('one')),
    encodeChunk(Buffer.from('two')),
    encodeChunk(Buffer.alloc(0)),
  ])
  const r = new ChunkReader(from([wire]))
  assert.equal(utf8Decode(await r.readChunk()), 'one')
  assert.equal(utf8Decode(await r.readChunk()), 'two')
  assert.equal((await r.readChunk()).length, 0, '空块要能区分于"没有块"')
  assert.equal(await r.readChunk(), null, '流结束要返回 null')
})

test('**一次到达的字节被切开** —— 流不保证边界', async () => {
  const wire = Buffer.concat([encodeChunk(Buffer.from('aaa')), encodeChunk(Buffer.from('bbb'))])
  // 故意一个字节一个字节地喂
  const r = new ChunkReader(from([...wire].map((b) => Buffer.from([b]))))
  assert.equal(utf8Decode(await r.readChunk()), 'aaa')
  assert.equal(utf8Decode(await r.readChunk()), 'bbb')
  assert.equal(await r.readChunk(), null)
})

test('**半块就断 → CHUNK_TRUNCATED**，不是"没有块"', async () => {
  const whole = encodeChunk(Buffer.from('hello'))
  const r = new ChunkReader(from([whole.subarray(0, 6)]))
  await assert.rejects(() => r.readChunk(), /CHUNK_TRUNCATED/)
})

test('**超大块被拒** —— 一个长度字段不该能让进程吃满内存', async () => {
  const head = Buffer.alloc(4)
  head.writeUInt32LE(MAX_CHUNK_BYTES + 1, 0)
  const r = new ChunkReader(from([head]))
  await assert.rejects(() => r.readChunk(), /CHUNK_TOO_LARGE/)

  assert.throws(() => encodeChunk(Buffer.alloc(MAX_CHUNK_BYTES + 1)), /CHUNK_TOO_LARGE/)
})

test('Web Streams 的 reader 也能当异步可迭代用', async () => {
  const readable = new ReadableStream({
    start(c) { c.enqueue(new TextEncoder().encode('web')); c.close() },
  })
  const got = []
  for await (const chunk of iterateWebReadable(readable)) got.push(Buffer.from(chunk))
  assert.equal(Buffer.concat(got).toString(), 'web')
})
