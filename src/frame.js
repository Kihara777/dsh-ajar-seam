/**
 * 帧 —— 握手之后，两端之间每一句话的外形。
 *
 * ```
 * 帧 = u64le(seq) | AEAD(k, nonce=seq, ad=握手哈希||seq, 明文)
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
 */
import { seal, open } from './primitives.js'
import { ReplayWindow } from './replay.js'

const SEQ_BYTES = 8

/** 序号 → 12 字节 nonce（4 字节零 + 8 字节小端）。与 Noise 的形状一致。 */
export function nonceOf(seq) {
  const n = Buffer.alloc(12)
  n.writeBigUInt64LE(BigInt(seq), 4)
  return n
}

/** AAD = 握手哈希 || 序号。**通道绑定 + 防改序号**，一步到位。 */
function additionalData(handshakeHash, seq) {
  const s = Buffer.alloc(SEQ_BYTES)
  s.writeBigUInt64LE(BigInt(seq), 0)
  return Buffer.concat([handshakeHash, s])
}

export class RecordLayer {
  #sendKey
  #receiveKey
  #handshakeHash
  #sendSeq = 0
  #window = new ReplayWindow()

  /**
   * @param {object} options
   * @param {Buffer} options.send     这个方向发出去用的密钥
   * @param {Buffer} options.receive  这个方向收进来用的密钥
   * @param {Buffer} options.handshakeHash  来自握手 —— **通道绑定**
   */
  constructor({ send, receive, handshakeHash }) {
    if (!Buffer.isBuffer(send) || send.length !== 32) throw new Error('BAD_SEND_KEY')
    if (!Buffer.isBuffer(receive) || receive.length !== 32) throw new Error('BAD_RECEIVE_KEY')
    if (!Buffer.isBuffer(handshakeHash) || handshakeHash.length !== 32) {
      throw new Error('BAD_HANDSHAKE_HASH')
    }
    this.#sendKey = send
    this.#receiveKey = receive
    this.#handshakeHash = handshakeHash
  }

  /** 下一个要用的发送序号 —— 诊断用。 */
  get nextSeq() { return this.#sendSeq }
  get highestReceived() { return this.#window.highest }

  /** 把一条明文封成一帧。 */
  seal(plaintext) {
    const seq = this.#sendSeq
    const body = seal(this.#sendKey, additionalData(this.#handshakeHash, seq), plaintext, nonceOf(seq))
    this.#sendSeq += 1
    const head = Buffer.alloc(SEQ_BYTES)
    head.writeBigUInt64LE(BigInt(seq), 0)
    return Buffer.concat([head, body])
  }

  /**
   * 开一帧。
   *
   * **顺序是「先 check，认证通过后才 commit」** —— 反过来会让伪造帧推前窗口。
   */
  open(frame) {
    if (frame.length < SEQ_BYTES) throw new Error('FRAME_TRUNCATED')
    const seqBig = frame.readBigUInt64LE(0)
    const seq = Number(seqBig) // 超过安全整数的连接不存在；下面会挡
    if (!Number.isSafeInteger(seq)) throw new Error('SEQ_TOO_LARGE')

    const verdict = this.#window.check(seq)
    if (verdict !== 'ok') {
      // **四种拒法各有自己的码** —— 「过期」和「重复」给人的下一步不同。
      if (verdict === 'replay') throw new Error('REPLAY')
      if (verdict === 'stale') throw new Error('STALE_FRAME')
      throw new Error('SEQ_AHEAD')
    }

    const ad = additionalData(this.#handshakeHash, seq)
    // 认证失败会抛 —— 那一步之前**任何状态都没动**。
    const plaintext = open(this.#receiveKey, ad, frame.subarray(SEQ_BYTES), nonceOf(seq))
    this.#window.commit(seq)
    return plaintext
  }
}
