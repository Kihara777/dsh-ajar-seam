/**
 * 绑定 —— **把一个客户端的公钥，放上主机的名单。**
 *
 * ## 它为什么需要一个码
 *
 * 名单就是权限。而任何「自己把自己加进去」的设计都是没有门。
 * 所以要先有一样**只有能碰到主机的人拿得到**的东西：
 *
 * ```
 * 主机本机跑一次，得到一个码（短命、一次性）
 *         ↓
 * 客户端把「码 + 自己的公钥」一起送过来
 *         ↓
 * 主机核对码 → 有效就把公钥写上名单，同时把码作废
 * ```
 *
 * 那道门不是密码学，是**位置**：只有坐在主机前面的人才看得见那个码。
 *
 * ## 码长什么样
 *
 * 8 个字符，取自 32 个不会看错的字符（去掉了 0/O、1/I/l）。
 * 它是给人念的、抄的、打字的 —— 所以「不易混」比「熵大」更重要。
 * 38 位熵够用，因为**它只活几分钟而且只能用一次**。
 */
import { concat, utf8Encode, utf8Decode } from './bytes.js'

/** 不会看错的 32 个字符。**改它等于改协议。** */
export const CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'

/** 码的长度。8 个字符 = 40 位熵（字母表 32，8×5）。 */
export const CODE_LENGTH = 8

/** 一条配对请求：`u8(码长) | 码 | 公钥` */
export function encodePairing({ code, publicKey }) {
  if (typeof code !== 'string' || code.length === 0 || code.length > 64) throw new Error('BAD_CODE')
  if (!(publicKey instanceof Uint8Array) || publicKey.length === 0) throw new Error('BAD_PUBLIC_KEY')
  const c = utf8Encode(code.toUpperCase())
  return concat(new Uint8Array([c.length]), c, publicKey)
}

export function decodePairing(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new Error('BAD_PAIRING')
  if (bytes.length < 2) throw new Error('PAIRING_TRUNCATED')
  const len = bytes[0]
  if (len === 0 || bytes.length < 1 + len + 1) throw new Error('PAIRING_TRUNCATED')
  return {
    code: utf8Decode(bytes.subarray(1, 1 + len)),
    publicKey: bytes.subarray(1 + len),
  }
}

/** 生成一个码。**用 `crypto.getRandomValues`** —— 那在两边都有。 */
export function generateCode() {
  const bytes = new Uint8Array(CODE_LENGTH)
  globalThis.crypto.getRandomValues(bytes)
  let out = ''
  for (const b of bytes) out += CODE_ALPHABET[b % CODE_ALPHABET.length]
  return out
}
