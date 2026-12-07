/**
 * Node 的原语后端 —— **握手只说它要什么，不说谁来给。**
 *
 * ## 为什么要这一层
 *
 * clicker 跑在浏览器里，原语是 WebCrypto；hatch 跑在 Node 里，原语是
 * `node:crypto`。而**握手的状态机只能有一份** —— 两份实现一定会漂。
 *
 * 所以握手通过这个接口取原语，两个运行环境各给一份实现。
 *
 * ## 接口都是 async
 *
 * Node 这边原本是同步的，包一层 async 看起来是浪费。
 * 但**让浏览器那边同步是不可能的**（WebCrypto 全是 Promise），
 * 而让两边的形状一致，比省几个微秒重要得多。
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
  splitKeys,
} from './primitives.js'

export const nodeBackend = Object.freeze({
  async generate() { return generateHybridKeyPair() },
  async encodePublic(pair) { return encodePublic(pair) },
  async decodePublic(bytes) { return decodePublic(bytes) },
  async mixForward(own, peer) { return mixForward(own, peer) },
  async mixBackward(own, peer, ct) { return mixBackward(own, peer, ct) },
  async hash(...parts) { return hash(...parts) },
  async mixKey(chainKey, input) { return mixKey(chainKey, input) },
  async split(chainKey) { return splitKeys(chainKey) },
  async seal(key, ad, plaintext, nonce) { return seal(key, ad, plaintext, nonce) },
  async open(key, ad, ct, nonce) { return open(key, ad, ct, nonce) },
})
