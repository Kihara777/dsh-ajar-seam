/**
 * 原语 —— **全部来自 node:crypto，没有一个依赖。**
 *
 * ## 为什么坚持标准库
 *
 * 这一层要陪这套东西活很多年。每多一个依赖，就多一个会被弃维护、
 * 被投毒、被换掉的机会。而 Node 24 原生就有这四样：
 *
 *     X25519              generateKeyPairSync('x25519')
 *     ML-KEM-768          generateKeyPairSync('ml-kem-768') + encapsulate/decapsulate
 *     ChaCha20-Poly1305   createCipheriv('chacha20-poly1305')
 *     SHA-256             createHash('sha256') / hkdfSync('sha256')
 *
 * **它们是不是"最好"的实现不重要 —— 重要的是它们不需要被信任。**
 */
import {
  createHash,
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  createPrivateKey,
  diffieHellman,
  encapsulate,
  decapsulate,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto'

/** 线上传输用的编码。DER SPKI 比裸字节大一点，但省掉一堆前缀手工拼接。 */
const WIRE = { type: 'spki', format: 'der' }

/**
 * 一组**混合**密钥 —— X25519 那半和 ML-KEM 那半。
 *
 * 两半都要通过才算数。任何一半被破，另一半还在。
 */
export function generateHybridKeyPair() {
  return {
    dh: generateKeyPairSync('x25519'),
    kem: generateKeyPairSync('ml-kem-768'),
  }
}

/** 把一对混合公钥摊成线上可传的字节（两段 DER 拼起来）。 */
export function encodePublic(pair) {
  const dh = pair.dh.publicKey.export(WIRE)
  const kem = pair.kem.publicKey.export(WIRE)
  // 前置两个长度，这样解码时不需要知道各自多长 —— 而以后换参数集也不会破。
  return Buffer.concat([
    Buffer.from([dh.length >> 8, dh.length & 0xff]),
    dh,
    kem,
  ])
}

/** 反序列化 —— 与 encodePublic 严格对称。 */
export function decodePublic(bytes) {
  const n = Buffer.from(bytes)
  if (n.length < 2) throw new Error('public: too short')
  const dhLen = (n[0] << 8) | n[1]
  if (n.length < 2 + dhLen) throw new Error('public: truncated dh')
  const dh = createPublicKey({ key: n.subarray(2, 2 + dhLen), format: 'der', type: 'spki' })
  const kem = createPublicKey({ key: n.subarray(2 + dhLen), format: 'der', type: 'spki' })
  return { dh, kem }
}

/**
 * 一次混合密钥协商 —— **X25519 与 ML-KEM 各出一半，拼起来**。
 *
 * 两种方向：
 *
 *     发起方  DH 它自己的私钥与对方的公钥
 *     接收方  也一样（DH 是对称的）
 *     而 KEM  只能单向：一方 encapsulate，另一方 decapsulate
 *
 * 所以协商被拆成两步，中间那句 ciphertext 要上线：
 *
 *     const { shared, ciphertext } = dhHalf(everyone, peerPublic)
 *     const shared2 = dhHalfBack(privPair, ciphertext, peerPublic)
 */
export function mixForward(ownPair, peerPublic) {
  const dh = diffieHellman({ privateKey: ownPair.dh.privateKey, publicKey: peerPublic.dh })
  const { ciphertext, sharedKey } = encapsulate(peerPublic.kem)
  return {
    // **顺序即约定** —— 两端必须一致，否则派生出的密钥不同而症状只是"解不开"。
    shared: Buffer.concat([dh, sharedKey]),
    ciphertext,
  }
}

export function mixBackward(ownPair, peerPublic, ciphertext) {
  const dh = diffieHellman({ privateKey: ownPair.dh.privateKey, publicKey: peerPublic.dh })
  const kemShared = decapsulate(ownPair.kem.privateKey, ciphertext)
  return Buffer.concat([dh, kemShared])
}

/**
 * SHA-256 —— Noise 里的 HASH。
 *
 * ## 原来是 BLAKE2s，2026-12-07 换成 SHA-256
 *
 * 理由只有一个，而它足够硬：**浏览器里没有 BLAKE2s。**
 *
 *     WebCrypto    SHA-1/256/384/512 ✓    BLAKE2s ✗
 *     Node         SHA-256 ✓              BLAKE2s ✓
 *         ↓
 *     而 clicker 跑在浏览器里
 *         ↓
 *     用 BLAKE2s 就要往浏览器里塞一份 JS 实现 ——
 *     **而那是这一层最不该自己写的东西。**
 *
 * 换掉它之后，握手的四个原语在 Node 与浏览器里**都是原生的**：
 * X25519 · ML-KEM-768 · ChaCha20-Poly1305 · SHA-256。
 *
 * 而 `SHA256` 本来就是 Noise 的标准哈希名 —— 这一换也更贴规范。
 */
export function hash(...parts) {
  const h = createHash('sha256')
  for (const p of parts) h.update(p)
  return h.digest()
}

/**
 * HKDF —— Noise 里的 MixKey。
 *
 * 返回 `[新的链密钥, 这一条消息的密钥]`。
 * **链密钥只往前走**：过去的密钥不可能由它推出来。
 */
/** 派生的标签。**它们进 KDF 的 info，两端必须一字不差。** */
export const LABEL_CHAIN = 'ajar-chain'
export const LABEL_MESSAGE = 'ajar-message'
export const LABEL_I2R = 'ajar-initiator-to-responder'
export const LABEL_R2I = 'ajar-responder-to-initiator'

/**
 * 把链密钥切成两条方向密钥。
 *
 * **不能复用它 `mixKey` 的产物** —— 那个返回的是「链密钥 + 一条消息密钥」，
 * 而握手结束时需要的是**两条各自方向的**消息密钥。
 *
 * 这在 Node 里曾经"恰好能用"（两边都是 32 字节裸密钥，拿链密钥去加密也能跑），
 * 而浏览器里立刻炸：`deriveKey` 只产出 CryptoKey，而链密钥是字节。
 * **一个被两个运行时的巧合掩盖的错误。**
 */
export function splitKeys(chainKey) {
  return [
    Buffer.from(hkdfSync('sha256', Buffer.alloc(0), chainKey, Buffer.from(LABEL_I2R), 32)),
    Buffer.from(hkdfSync('sha256', Buffer.alloc(0), chainKey, Buffer.from(LABEL_R2I), 32)),
  ]
}

export function mixKey(chainKey, input) {
  // **两次派生，两个标签** —— 而不是一次取 64 字节再劈开。
  //
  // 原因是浏览器那边：`ChaCha20-Poly1305` **不支持 `importKey('raw')`**（实测），
  // 只能由 HKDF 直接 `deriveKey` 出来。而一次 deriveKey 只能出一样东西，
  // 所以链密钥与消息密钥必须分成两个派生。
  //
  // 标签进 KDF 的 info，两边必须一字不差 —— 不同就是不同的密钥。
  const ck = Buffer.from(hkdfSync('sha256', input, chainKey, Buffer.from(LABEL_CHAIN), 32))
  const k = Buffer.from(hkdfSync('sha256', input, chainKey, Buffer.from(LABEL_MESSAGE), 32))
  return [ck, k]
}

/**
 * AEAD 加密。
 *
 * nonce 固定 12 字节，形如 Noise：**前 4 字节全零 + 8 字节小端计数**。
 * 每条消息一个**新密钥**，所以计数恒为 0 —— 用不到计数器。
 * 而形状留着，以后要一条密钥加密多条时不用改协议。
 */
export function seal(key, ad, plaintext, nonce = null) {
  // **nonce 可以给** —— 帧层要用序号当 nonce；握手每条消息一把新密钥，恒为 0。
  // 同一个实现、同一个形状，**两份实现一定会漂**。
  const n = nonce ?? Buffer.alloc(12)
  const cipher = createCipheriv('chacha20-poly1305', key, n, { authTagLength: 16 })
  cipher.setAAD(ad)
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()])
  // **tag 拼在尾部** —— 与 Noise 的 wire 格式一致（密文 + 16 字节 tag）。
  return Buffer.concat([body, cipher.getAuthTag()])
}

/** 解密。**认证失败一律抛** —— 调用方不该有机会"忽略返回值继续"。 */
export function open(key, ad, ciphertext, nonce = null) {
  if (ciphertext.length < 16) throw new Error('open: too short')
  const body = ciphertext.subarray(0, ciphertext.length - 16)
  const tag = ciphertext.subarray(ciphertext.length - 16)
  const n = nonce ?? Buffer.alloc(12)
  const decipher = createDecipheriv('chacha20-poly1305', key, n, { authTagLength: 16 })
  decipher.setAAD(ad)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(body), decipher.final()])
}

/** 定长比较 —— 比较密钥或 tag 时不许用时序泄露信息。 */
export function equalBytes(a, b) {
  const x = Buffer.from(a)
  const y = Buffer.from(b)
  if (x.length !== y.length) return false
  return timingSafeEqual(x, y)
}

/** 随机字节 —— 只在需要填充或 nonce 时用，密钥一律走 generateKeyPairSync。 */
export function random(n) {
  return randomBytes(n)
}
