/**
 * 那条握手 —— `PQNoise_NK_mlkem768-x25519_ChaChaPoly_BLAKE2s`
 *
 * ## 与标准 Noise 的差别只有两处
 *
 *     原语     mlkem768-x25519 混合,代替裸 25519
 *     模式     **NK**,不是 IK
 *
 * ## 为什么是 NK 而不是 IK
 *
 * IK 要求**发起方也有静态密钥**，而按设计客户端首次连接时没有：
 *
 *     首次            客户端不持任何长期密钥
 *     勾了自动登录    才有一个**有时效的**签名密钥
 *         ↓
 *     **而那个密钥不属于 Noise —— 它在应用层签名**
 *         ↓
 *     所以 Noise 这一层里，客户端是匿名的（N），主机是有身份的（K）
 *
 * 「客户端是谁」由应用层的签名回答，不由握手回答。**两件事分开，各自可验。**
 *
 * ## 这个模式给出的保证
 *
 * ```
 * 发起方  只凭主机静态公钥就能算 es
 *         ↓ **只有持有静态私钥的那一方**能算出同一个
 * 所以    msg2 能解开 ⇔ 对方真的是那台主机
 *         ↓
 * **主机在第一条回来的消息里就被认证了**（1-RTT）
 * ```
 *
 * 而客户端不被 Noise 认证 —— 那是设计，不是缺失。
 */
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
} from './primitives.js'

/** 协议名 —— **它进哈希**，所以改一个字就等于换了一套协议。 */
export const PROTOCOL_NAME = 'PQNoise_NK_mlkem768-x25519_ChaChaPoly_BLAKE2s'

/** 一条消息的布局：`u16(len(e)) e  u16(len(ct)) ct  密文…` */
function encodeMessage(ePub, kemCiphertext, payload) {
  const lenE = Buffer.alloc(2)
  lenE.writeUInt16BE(ePub.length)
  const lenCt = Buffer.alloc(2)
  lenCt.writeUInt16BE(kemCiphertext.length)
  return Buffer.concat([lenE, ePub, lenCt, kemCiphertext, payload])
}

function decodeMessage(message) {
  let at = 0
  const take = (n) => {
    if (at + n > message.length) throw new Error('RECORD_TRUNCATED')
    const out = message.subarray(at, at + n)
    at += n
    return out
  }
  const lenE = take(2).readUInt16BE()
  const ePub = take(lenE)
  const lenCt = take(2).readUInt16BE()
  const kemCiphertext = take(lenCt)
  const payload = message.subarray(at)
  return { ePub, kemCiphertext, payload }
}

/**
 * 一次握手。
 *
 * ```
 * const initiator = Handshake.initiator({ remoteStatic })
 * const msg1 = initiator.write(Buffer.from('…'))
 *
 * const responder = Handshake.responder({ staticKeyPair })
 * const theirPayload = responder.read(msg1)
 * const msg2 = responder.write(Buffer.from('…'))
 *
 * const ours = initiator.read(msg2)
 * // 两边现在都有 initiator.transport()
 * ```
 */
export class Handshake {
  #role
  #staticPair        // 只有响应方有
  #remoteStatic      // 只有发起方有
  #e             = null
  #remoteE       = null
  #chainKey
  #handshakeHash
  #finished      = false
  #transport     = null

  constructor({ role, staticKeyPair, remoteStatic }) {
    if (role !== 'initiator' && role !== 'responder') throw new Error('BAD_ROLE')
    if (role === 'initiator' && remoteStatic === undefined) {
      // **发起方必须预先知道主机的静态公钥** —— 那是 NK 的全部前提。
      throw new Error('REMOTE_STATIC_REQUIRED')
    }
    if (role === 'responder' && staticKeyPair === undefined) {
      throw new Error('STATIC_KEY_REQUIRED')
    }
    this.#role = role
    this.#staticPair = staticKeyPair
    this.#remoteStatic = remoteStatic

    // Noise 的初始化：协议名进哈希。名字比 32 字节长，所以**哈希它**而不是补齐。
    const h = hash(Buffer.from(PROTOCOL_NAME, 'utf8'))
    this.#handshakeHash = h
    this.#chainKey = h
  }

  get role() { return this.#role }
  get finished() { return this.#finished }

  /**
   * 握手的最终哈希 —— **通道绑定**。
   *
   * 应用层要签的那份请求应该把它带上：这样签名只在这一条通道上有效，
   * 换一条通道（或中间人重放）就验不过。
   */
  get handshakeHash() {
    if (!this.#finished) throw new Error('HANDSHAKE_NOT_FINISHED')
    return Buffer.from(this.#handshakeHash)
  }

  /** 两条方向密钥。发起方发的是第一条，响应方反过来。 */
  transport() {
    if (this.#transport === null) throw new Error('HANDSHAKE_NOT_FINISHED')
    return this.#transport
  }

  #mixHash(data) {
    this.#handshakeHash = hash(this.#handshakeHash, data)
  }

  #mixKey(input) {
    const [ck, k] = mixKey(this.#chainKey, input)
    this.#chainKey = ck
    return k
  }

  /** 走到最后：把链密钥切成两条方向密钥。**切完就不能再用了。** */
  #split() {
    const [a, b] = mixKey(this.#chainKey, Buffer.alloc(0))
    if (this.#role === 'initiator') {
      this.#transport = { send: a, receive: b }
    } else {
      this.#transport = { send: b, receive: a }
    }
    this.#finished = true
  }

  /**
   * 写一条消息。发起方写第一条，响应方写第二条。
   *
   * **响应方写完第二条就完事了** —— 那是 NK 的最后一条。
   * 所以它在 `write` 里 split，而发起方在 `read` 里 split。
   * （第一版漏了这一处：响应方永远没走到 split，
   *  于是两边派生的方向密钥对不上，而症状只是"解不开"。）
   */
  write(payload = Buffer.alloc(0)) {
    if (this.#role === 'initiator') return this.#writeFirst(payload)
    const message = this.#writeSecond(payload)
    this.#split()
    return message
  }

  /** 读对方那条。 */
  read(message) {
    if (this.#role === 'responder') return this.#readFirst(message)
    const out = this.#readSecond(message)
    this.#split()
    return out
  }

  // ── 发起方：`-> e, es` ────────────────────────────────────
  #writeFirst(payload) {
    if (this.#e !== null) throw new Error('ALREADY_STARTED')
    this.#e = generateHybridKeyPair()

    const ePub = encodePublic(this.#e)
    this.#mixHash(ePub)

    // es：发起方的临时密钥 × 响应方的静态密钥
    const { shared, ciphertext } = mixForward(this.#e, this.#remoteStatic)
    const k = this.#mixKey(shared)
    this.#mixHash(ciphertext)

    const body = seal(k, this.#handshakeHash, payload)
    this.#mixHash(body)
    return encodeMessage(ePub, ciphertext, body)
  }

  // ── 响应方：读 `-> e, es`，写 `<- e, ee` ──────────────────
  #readFirst(message) {
    const { ePub, kemCiphertext, payload } = decodeMessage(Buffer.from(message))
    this.#remoteE = decodePublic(ePub)
    this.#mixHash(ePub)

    const shared = mixBackward(this.#staticPair, this.#remoteE, kemCiphertext)
    const k = this.#mixKey(shared)
    this.#mixHash(kemCiphertext)

    // **这一步同时是认证** —— 只有持有静态私钥的一方能算出同一个 k。
    const body = open(k, this.#handshakeHash, payload)
    this.#mixHash(payload)
    return body
  }

  #writeSecond(payload) {
    if (this.#remoteE === null) throw new Error('READ_FIRST')
    this.#e = generateHybridKeyPair()

    const ePub = encodePublic(this.#e)
    this.#mixHash(ePub)

    // ee：双方临时密钥之间
    const { shared, ciphertext } = mixForward(this.#e, this.#remoteE)
    const k = this.#mixKey(shared)
    this.#mixHash(ciphertext)

    const body = seal(k, this.#handshakeHash, payload)
    this.#mixHash(body)
    return encodeMessage(ePub, ciphertext, body)
  }

  // ── 发起方：读 `<- e, ee` ────────────────────────────────
  #readSecond(message) {
    if (this.#e === null) throw new Error('WRITE_FIRST')
    const { ePub, kemCiphertext, payload } = decodeMessage(Buffer.from(message))
    this.#remoteE = decodePublic(ePub)
    this.#mixHash(ePub)

    const shared = mixBackward(this.#e, this.#remoteE, kemCiphertext)
    const k = this.#mixKey(shared)
    this.#mixHash(kemCiphertext)

    // **解不开就说明对方不是那台主机** —— 不做"看起来成功"的降级。
    const body = open(k, this.#handshakeHash, payload)
    this.#mixHash(payload)
    return body
  }
}
