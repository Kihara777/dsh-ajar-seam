/**
 * 帧 —— 握手之后，两端之间每一句话的外形。
 *
 * ```
 * 帧 = u64le(序号) | AEAD(k, nonce=序号, ad=握手哈希||序号, 明文)
 *                                └──────────┬──────────┘
 *                          序号也进认证数据 —— 改它就解不开
 * ```
 *
 * ## 为什么序号放在明文里
 *
 * 它必须**可见**，否则收方无法用它做窗口判断（乱序到达时要能算出该用哪个 nonce）。
 * 而它同时进了 AAD，所以**改一位就解密失败** —— 可见不等于可改。
 *
 * ## 为什么两个方向用不同的密钥
 *
 * 那让「把 A 发的帧原样回给 B」天然无效 —— 两个方向的密钥不同，解不开。
 * 所以不需要额外的方向字段。
 *
 * ## 这一份是运行时无关的
 *
 * 不用 `Buffer`：clicker 跑在浏览器里，而帧的定义两端必须一模一样。
 */
import { ReplayWindow } from './replay.js'
import { concat, u64le, readU64le, u32le } from './bytes.js'

const SEQ_BYTES = 8

/** 序号 → 12 字节 nonce（4 字节零 + 8 字节小端）。与 Noise 的形状一致。 */
export function nonceOf(seq) {
  return concat(u32le(0), u64le(seq))
}

/** AAD = 握手哈希 || 序号。**通道绑定 + 防改序号**，一步到位。 */
function additionalData(handshakeHash, seq) {
  return concat(handshakeHash, u64le(seq))
}

export class RecordLayer {
  #sendKey
  #receiveKey
  #handshakeHash
  #sendSeq = 0
  #window = new ReplayWindow()
  #crypto

  /**
   * @param {object} options
   * @param {*} options.send         这个方向发出去用的密钥（后端相关的句柄）
   * @param {*} options.receive      这个方向收进来用的密钥
   * @param {Uint8Array} options.handshakeHash  来自握手 —— **通道绑定**
   * @param {object} options.backend 原语后端（浏览器与 Node 各一份）
   */
  constructor({ send, receive, handshakeHash, backend }) {
    if (backend === undefined) throw new Error('BACKEND_REQUIRED')
    if (!(handshakeHash instanceof Uint8Array) || handshakeHash.length !== 32) {
      throw new Error('BAD_HANDSHAKE_HASH')
    }
    this.#sendKey = send
    this.#receiveKey = receive
    this.#handshakeHash = handshakeHash
    this.#crypto = backend
  }

  /** 下一个要用的发送序号 —— 诊断用。 */
  get nextSeq() { return this.#sendSeq }
  get highestReceived() { return this.#window.highest }

  /**
   * 把一条明文封成一帧。
   *
   * **先占号再 await** —— 2026-12-25 实测：`seq` 在 await 之后才 `+= 1`，
   * 两条并发的 `seal`（roundTrip 并发）会读到同一个 `#sendSeq`，发出两个
   * 同号帧；对端的 replay 窗口判 `REPLAY`，然后那条连接断。
   * 占号提前：`#sendSeq += 1` 在 await 之前（跳号在窗口里允许，MAX_SKIP=1024）。
   */
  async seal(plaintext) {
    const seq = this.#sendSeq
    this.#sendSeq += 1
    const body = await this.#crypto.seal(
      this.#sendKey, additionalData(this.#handshakeHash, seq), plaintext, nonceOf(seq),
    )
    return concat(u64le(seq), body)
  }

  /**
   * 开一帧。
   *
   * **顺序是「先 check，认证通过后才 commit」** —— 反过来会让伪造帧推前窗口。
   */
  async open(frame) {
    if (frame.length < SEQ_BYTES) throw new Error('FRAME_TRUNCATED')
    const seqBig = readU64le(frame, 0)
    if (seqBig > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('SEQ_TOO_LARGE')
    const seq = Number(seqBig)

    const verdict = this.#window.check(seq)
    if (verdict !== 'ok') {
      // **四种拒法各有自己的码** —— 「过期」和「重复」给人的下一步不同。
      if (verdict === 'replay') throw new Error('REPLAY')
      if (verdict === 'stale') throw new Error('STALE_FRAME')
      throw new Error('SEQ_AHEAD')
    }

    const ad = additionalData(this.#handshakeHash, seq)
    // 认证失败会抛 —— 那一步之前**任何状态都没动**。
    const plaintext = await this.#crypto.open(
      this.#receiveKey, ad, frame.subarray(SEQ_BYTES), nonceOf(seq),
    )
    this.#window.commit(seq)
    return plaintext
  }
}
