/**
 * 在一条**字节流**上分出块。
 *
 * ```
 * 块 = u32le(长度) + 内容
 * ```
 *
 * ## 为什么需要它
 *
 * 握手是两条消息，之后是一条条帧 —— 而流只保证字节顺序，不保证边界。
 * 所以要么在消息自己里带长度，要么在流上分块。**分块更干净**：
 * 握手与帧都不用知道自己在流里。
 *
 * ## 两端用的是同一份
 *
 * clicker 那边是 Web Streams，hatch 那边是 Node 流 —— 但**块的定义是一样的**。
 * 所以这里只给「编码」与「从一个异步可迭代里取出块」，
 * 不给「怎么读那条流」：那是各自的方言，不该被抹平。
 */

/** 一块。**上限 8 MiB** —— 与消息层的上限一致，免得两边对不上。 */
export const MAX_CHUNK_BYTES = 8 * 1024 * 1024

export function encodeChunk(bytes) {
  const body = Buffer.from(bytes)
  if (body.length > MAX_CHUNK_BYTES) throw new Error('CHUNK_TOO_LARGE')
  const head = Buffer.alloc(4)
  head.writeUInt32LE(body.length, 0)
  return Buffer.concat([head, body])
}

/**
 * 从一个**异步可迭代**里逐块读。
 *
 * Node 流本身是异步可迭代的；Web Streams 的 reader 包一层也行 ——
 * 两份实现会漂，所以这里只认那一个形状。
 */
export class ChunkReader {
  #iterator
  #buf = Buffer.alloc(0)
  #ended = false

  /** @param {AsyncIterable<Uint8Array>} source */
  constructor(source) {
    this.#iterator = source[Symbol.asyncIterator]()
  }

  /**
   * 下一块。**流干净结束时返回 null**。
   *
   * 半块之后流就断了 → 抛 `CHUNK_TRUNCATED`。
   * 那不是"没读到"，是**读到一半断了**，两者处置不同。
   */
  async readChunk() {
    for (;;) {
      if (this.#buf.length >= 4) {
        const len = this.#buf.readUInt32LE(0)
        if (len > MAX_CHUNK_BYTES) throw new Error('CHUNK_TOO_LARGE')
        if (this.#buf.length >= 4 + len) {
          const out = Buffer.from(this.#buf.subarray(4, 4 + len))
          this.#buf = this.#buf.subarray(4 + len)
          return out
        }
      }
      if (this.#ended) {
        if (this.#buf.length === 0) return null
        throw new Error('CHUNK_TRUNCATED')
      }
      const { value, done } = await this.#iterator.next()
      if (done) {
        this.#ended = true
        continue
      }
      this.#buf = Buffer.concat([this.#buf, Buffer.from(value)])
    }
  }
}

/** 把一个 Web Stream 的 reader 包成异步可迭代 —— 给浏览器那边用。 */
export async function* iterateWebReadable(readable) {
  const reader = readable.getReader()
  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (done) return
      yield value
    }
  } finally {
    try { reader.releaseLock() } catch { /* 已经释放 */ }
  }
}
