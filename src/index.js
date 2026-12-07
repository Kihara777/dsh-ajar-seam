/**
 * `ajar` 那一套的共用约定。
 *
 * ```
 * ajar      门虚掩着        ← 整套东西的状态
 * seam      接缝            ← 这一份：两端共同遵守的那套约定
 * lodge     门口那间小屋    中继
 * hatch     从里面看的小口  主机
 * clicker   你手里那个东西  客户端
 * ```
 *
 * 现在导出的是**握手**（见 docs/WIRE.md）。帧与错误码还没写。
 */
export { Handshake, PROTOCOL_NAME } from './handshake.js'
export {
  generateHybridKeyPair,
  encodePublic,
  decodePublic,
  equalBytes,
} from './primitives.js'
