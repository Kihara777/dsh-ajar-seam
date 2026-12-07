/**
 * 那条握手 —— `PQNoise_NK_mlkem768-x25519_ChaChaPoly_SHA256`
 *
 * ## 这一份是**运行时无关**的
 *
 * 它不 import 任何 Node 的东西，也不假设有 `Buffer`。
 * 原语由一个 `backend` 参数给进来 —— Node 给 `nodeBackend`，浏览器给 `browserBackend`。
 *
 * **状态机只能有一份** —— 两份实现一定会漂，而漂了之后症状只是「解不开」。
 *
 * ## 模式是 NK，不是 IK
 *
 * IK 要求发起方也有静态密钥，而客户端首次连接时没有：
 *
 *     首次            客户端不持任何长期密钥
 *     勾了自动登录    才有一个**有时效的**签名密钥
 *         ↓
 *     **而那个密钥不在 Noise 这一层 —— 它在应用层签名**
 *
 * 所以 Noise 里客户端是匿名的（N），主机是有身份的（K）。
 * 「客户端是谁」由应用层的签名回答 —— **两件事分开，各自可验。**
 *
 * ## 它给出的保证
 *
 * ```
 * 发起方只凭主机静态公钥就能算 es
 *         ↓ **只有持有静态私钥的那一方**能算出同一个
 * 所以   msg2 能解开 ⇔ 对方真的是那台主机
 *         ↓
 * **主机在第一条回来的消息里就被认证了**（1-RTT）
 * ```
 */

/** 协议名 —— **它进哈希**，所以改一个字就等于换了一套协议。 */
export const PROTOCOL_NAME = 'PQNoise_NK_mlkem768-x25519_ChaChaPoly_SHA256'

const EMPTY = new Uint8Array(0)

/** 一条消息的布局：`u16(len(e)) e  u16(len(ct)) ct  密文…` */
function encodeMessage(ePub, kemCiphertext, payload) {
  const out = new Uint8Array(4 + ePub.length + kemCiphertext.length + payload.length)
  out[0] = (ePub.length >> 8) & 0xff
  out[1] = ePub.length & 0xff
  out.set(ePub, 2)
  out[2 + ePub.length] = (kemCiphertext.length >> 8) & 0xff
  out[3 + ePub.length] = kemCiphertext.length & 0xff
  out.set(kemCiphertext, 4 + ePub.length)
  out.set(payload, 4 + ePub.length + kemCiphertext.length)
  return out
}

function decodeMessage(message) {
  const m = message instanceof Uint8Array ? message : new Uint8Array(message)
  let at = 0
  const take = (n) => {
    if (at + n > m.length) throw new Error('RECORD_TRUNCATED')
    const out = m.subarray(at, at + n)
    at += n
    return out
  }
  const lenE = (take(1)[0] << 8) | take(1)[0]
  const ePub = take(lenE)
  const lenCt = (take(1)[0] << 8) | take(1)[0]
  const kemCiphertext = take(lenCt)
  const payload = m.subarray(at)
  return { ePub, kemCiphertext, payload }
}

/**
 * 一次握手。
 *
 * ```
 * const i = await new Handshake({ role: 'initiator', remoteStatic, backend }).init()
 * const msg1 = await i.write(...)
 *
 * const r = await new Handshake({ role: 'responder', staticKeyPair, backend }).init()
 * const theirs = await r.read(msg1)
 * const msg2 = await r.write(...)
 *
 * const ours = await i.read(msg2)
 * // 两边现在都有 transport()
 * ```
 */
export class Handshake {
  #role
  #staticPair
  #remoteStatic
  #backend
  #e = null
  #remoteE = null
  #chainKey
  #handshakeHash
  #finished = false
  #transport = null

  /**
   * @param {object} options
   * @param {'initiator'|'responder'} options.role
   * @param {object} options.backend               原语后端（必填）
   * @param {object} [options.staticKeyPair]       响应方必须有
   * @param {object} [options.remoteStatic]        发起方必须有 —— NK 的全部前提
   */
  constructor({ role, backend, staticKeyPair, remoteStatic }) {
    if (role !== 'initiator' && role !== 'responder') throw new Error('BAD_ROLE')
    if (backend === undefined) throw new Error('BACKEND_REQUIRED')
    if (role === 'initiator' && remoteStatic === undefined) {
      throw new Error('REMOTE_STATIC_REQUIRED')
    }
    if (role === 'responder' && staticKeyPair === undefined) {
      throw new Error('STATIC_KEY_REQUIRED')
    }
    this.#role = role
    this.#backend = backend
    this.#staticPair = staticKeyPair
    this.#remoteStatic = remoteStatic
  }

  /**
   * 初始化 —— **因为哈希是异步的**（WebCrypto 全是 Promise），
   * 所以它不在构造函数里。用完 `await` 之后再收发。
   */
  async init() {
    if (this.#chainKey !== undefined) return this
    // 协议名比 32 字节长，所以**哈希它**而不是补齐。
    const h = await this.#backend.hash(new TextEncoder().encode(PROTOCOL_NAME))
    this.#handshakeHash = h
    this.#chainKey = h
    return this
  }

  get role() { return this.#role }
  get finished() { return this.#finished }

  /**
   * 握手的最终哈希 —— **通道绑定**。
   *
   * 应用层要签的那份请求应该把它带上：签名只在这一条通道上有效。
   */
  get handshakeHash() {
    if (!this.#finished) throw new Error('HANDSHAKE_NOT_FINISHED')
    return this.#handshakeHash
  }

  /** 两条方向密钥。发起方发第一条，响应方反过来。 */
  transport() {
    if (this.#transport === null) throw new Error('HANDSHAKE_NOT_FINISHED')
    return this.#transport
  }

  async #mixHash(data) {
    this.#handshakeHash = await this.#backend.hash(this.#handshakeHash, data)
  }

  async #mixKey(input) {
    const [ck, k] = await this.#backend.mixKey(this.#chainKey, input)
    this.#chainKey = ck
    return k
  }

  /** 走到最后：把链密钥切成两条方向密钥。**切完就不能再用了。** */
  async #split() {
    // **用专门的 split，而不是重用 mixKey**
    // 后者返回「链密钥 + 一条消息密钥」，而这里需要两条方向密钥。
    const [a, b] = await this.#backend.split(this.#chainKey)
    this.#transport = this.#role === 'initiator'
      ? { send: a, receive: b }
      : { send: b, receive: a }
    this.#finished = true
  }

  /**
   * 写一条消息。发起方写第一条，响应方写第二条。
   *
   * **响应方写完第二条就完事了** —— 那是 NK 的最后一条。
   * 所以它在 write 里 split，而发起方在 read 里 split。
   */
  async write(payload = EMPTY) {
    if (this.#role === 'initiator') return this.#writeFirst(payload)
    const message = await this.#writeSecond(payload)
    await this.#split()
    return message
  }

  /** 读对方那条。 */
  async read(message) {
    if (this.#role === 'responder') return this.#readFirst(message)
    const out = await this.#readSecond(message)
    await this.#split()
    return out
  }

  // ── 发起方：`-> e, es` ────────────────────────────────────
  async #writeFirst(payload) {
    if (this.#e !== null) throw new Error('ALREADY_STARTED')
    this.#e = await this.#backend.generate()

    const ePub = await this.#backend.encodePublic(this.#e)
    await this.#mixHash(ePub)

    // es：发起方的临时密钥 × 响应方的静态密钥
    const { shared, ciphertext } = await this.#backend.mixForward(this.#e, this.#remoteStatic)
    const k = await this.#mixKey(shared)
    await this.#mixHash(ciphertext)

    const body = await this.#backend.seal(k, this.#handshakeHash, payload)
    await this.#mixHash(body)
    return encodeMessage(ePub, ciphertext, body)
  }

  // ── 响应方：读 `-> e, es`，写 `<- e, ee` ──────────────────
  async #readFirst(message) {
    const { ePub, kemCiphertext, payload } = decodeMessage(message)
    this.#remoteE = await this.#backend.decodePublic(ePub)
    await this.#mixHash(ePub)

    const shared = await this.#backend.mixBackward(this.#staticPair, this.#remoteE, kemCiphertext)
    const k = await this.#mixKey(shared)
    await this.#mixHash(kemCiphertext)

    // **这一步同时是认证** —— 只有持有静态私钥的一方能算出同一个 k。
    const body = await this.#backend.open(k, this.#handshakeHash, payload)
    await this.#mixHash(payload)
    return body
  }

  async #writeSecond(payload) {
    if (this.#remoteE === null) throw new Error('READ_FIRST')
    this.#e = await this.#backend.generate()

    const ePub = await this.#backend.encodePublic(this.#e)
    await this.#mixHash(ePub)

    // ee：双方临时密钥之间
    const { shared, ciphertext } = await this.#backend.mixForward(this.#e, this.#remoteE)
    const k = await this.#mixKey(shared)
    await this.#mixHash(ciphertext)

    const body = await this.#backend.seal(k, this.#handshakeHash, payload)
    await this.#mixHash(body)
    return encodeMessage(ePub, ciphertext, body)
  }

  // ── 发起方：读 `<- e, ee` ────────────────────────────────
  async #readSecond(message) {
    if (this.#e === null) throw new Error('WRITE_FIRST')
    const { ePub, kemCiphertext, payload } = decodeMessage(message)
    this.#remoteE = await this.#backend.decodePublic(ePub)
    await this.#mixHash(ePub)

    const shared = await this.#backend.mixBackward(this.#e, this.#remoteE, kemCiphertext)
    const k = await this.#mixKey(shared)
    await this.#mixHash(kemCiphertext)

    // **解不开就说明对方不是那台主机** —— 不做"看起来成功"的降级。
    const body = await this.#backend.open(k, this.#handshakeHash, payload)
    await this.#mixHash(payload)
    return body
  }
}
