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
 * ## 长度是**小端**
 *
 * 这条与 `frame.js` 的序号、`bytes.js` 的工具一致。写错字节序的症状是
 * 「对方读出一个天文数字的长度」—— 实测过一次（大端写成了小端）。
 *
 * ## 这一份是运行时无关的
 *
 * 不用 `Buffer`：clicker 跑在浏览器里，而块的定义两端必须一模一样。
 */
import { concat, u32le, readU32le } from './bytes.js'

/** 一块。**上限 8 MiB** —— 与消息层的上限一致，免得两边对不上。 */
export const MAX_CHUNK_BYTES = 8 * 1024 * 1024

export function encodeChunk(bytes) {
  if (bytes.length > MAX_CHUNK_BYTES) throw new Error('CHUNK_TOO_LARGE')
  return concat(u32le(bytes.length), bytes)
}

/**
 * 从一个**异步可迭代**里逐块读。
 *
 * Node 流本身是异步可迭代的；Web Streams 的 reader 包一层也行（见下）——
 * 两份实现会漂，所以这里只认那一个形状。
 */
export class ChunkReader {
  #iterator
  #buf = new Uint8Array(0)
  #ended = false
  #log
  #waitingLen = -1

  /** @param {AsyncIterable<Uint8Array>} source */
  constructor(source, log = () => {}) {
    this.#iterator = source[Symbol.asyncIterator]()
    this.#log = log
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
        const len = readU32le(this.#buf, 0)
        if (len > MAX_CHUNK_BYTES) throw new Error('CHUNK_TOO_LARGE')
        if (this.#buf.length >= 4 + len) {
          const out = this.#buf.slice(4, 4 + len)
          this.#buf = this.#buf.slice(4 + len)
          this.#log(`chunk 出：len=${len} 剩=${this.#buf.length}`)
          return out
        }
        if (len !== this.#waitingLen) {
          this.#waitingLen = len
          this.#log(`chunk 等：len=${len} buf=${this.#buf.length} 还差=${4 + len - this.#buf.length}`)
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
      this.#buf = concat(this.#buf, value)
    }
  }
}

/** 把一个 Web Stream 的 reader 包成异步可迭代 —— 给浏览器那边用。 */
export async function* iterateWebReadable(readable, log = () => {}) {
  const reader = readable.getReader()
  try {
    for (;;) {
      log('read 等')
      const { value, done } = await reader.read()
      log('read 回 ' + (done ? 'done' : value.length))
      if (done) return
      yield value
    }
  } finally {
    try { reader.releaseLock() } catch { /* 已经释放 */ }
  }
}
