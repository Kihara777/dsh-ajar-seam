/**
 * 连接时的身份 —— **客户端向主机证明「我是我」**。
 *
 * ## 它和 Noise 各管一半
 *
 * ```
 * Noise NK    主机向客户端证明「我是那台主机」   ← 握手时
 * 这一层       客户端向主机证明「我是这个客户端」 ← 握手之后立刻
 * ```
 *
 * **两半都要有。** 少了这一半，谁拿到主机公钥都能连上去。
 *
 * ## 签什么
 *
 * ```
 * "ajar-connect" || 握手哈希 || 序号(u64le)
 * ```
 *
 * 三样各有各的用：
 *
 * ```
 * 固定前缀    防止这份签名被拿到别处当签名用（域分离）
 * 握手哈希    **通道绑定** —— 这份签名只在这一条通道上有效
 * 序号        **防重放** —— 见下
 * ```
 *
 * ## 为什么非要序号，握手哈希不够吗
 *
 * 不够。如果将来用 0-RTT 恢复，**握手上下文可能重复**，
 * 那时哈希就不再新鲜了。序号由客户端单调递增，主机记住见过的最大那个 ——
 * 于是同一条签名第二次出现时会被拒。
 *
 * **而它不用时钟** —— 时钟会说谎，序号不会。
 */
import { concat, u64le, readU64le, u32le, readU32le } from './bytes.js'

/** 域分离前缀。**换它等于换一套协议。** */
export const AUTH_CONTEXT = 'ajar-connect'

const CONTEXT_BYTES = new TextEncoder().encode(AUTH_CONTEXT)

/** 要签的那串字节。**两端必须一字不差地算它。** */
export function signedPayload(handshakeHash, seq) {
  if (!(handshakeHash instanceof Uint8Array) || handshakeHash.length !== 32) {
    throw new Error('BAD_HANDSHAKE_HASH')
  }
  if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('BAD_SEQ')
  return concat(CONTEXT_BYTES, handshakeHash, u64le(seq))
}

/**
 * 一份证明。`u64le(序号) | u32le(公钥长度) | 公钥 | 签名`
 *
 * 公钥也带在里面 —— 主机按它去查「这把钥匙被授权过吗」。
 * **但主机不能只凭它认人**：签名必须用同一把钥匙验过。
 */
export function encodeAuthProof({ seq, publicKey, signature }) {
  if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('BAD_SEQ')
  if (!(publicKey instanceof Uint8Array) || publicKey.length === 0) throw new Error('BAD_PUBLIC_KEY')
  if (!(signature instanceof Uint8Array) || signature.length === 0) throw new Error('BAD_SIGNATURE')
  return concat(u64le(seq), u32le(publicKey.length), publicKey, signature)
}

export function decodeAuthProof(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new Error('BAD_PROOF')
  if (bytes.length < 12) throw new Error('PROOF_TRUNCATED')
  const seqBig = readU64le(bytes, 0)
  if (seqBig > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('BAD_SEQ')
  const pkLen = readU32le(bytes, 8)
  if (pkLen === 0 || bytes.length < 12 + pkLen) throw new Error('PROOF_TRUNCATED')
  const publicKey = bytes.subarray(12, 12 + pkLen)
  const signature = bytes.subarray(12 + pkLen)
  if (signature.length === 0) throw new Error('PROOF_TRUNCATED')
  return { seq: Number(seqBig), publicKey, signature }
}
