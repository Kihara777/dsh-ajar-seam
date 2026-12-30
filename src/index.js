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
 * 现在有：**握手 · 帧 · 防重放 · 错误码**（见 docs/WIRE.md）。
 */

// 握手 —— PQNoise_NK，主机在第一条回来的消息里就被认证
export { Handshake, PROTOCOL_NAME } from './handshake.js'

// Node 的原语后端 —— 浏览器那边给的是另一份
export { nodeBackend } from './backend-node.js'

// 原语 —— 全部靠 node:crypto，零依赖
export {
  generateHybridKeyPair,
  encodePublic,
  decodePublic,
  equalBytes,
  hash,
  seal,
  open,
  mixKey,
  mixForward,
  mixBackward,
} from './primitives.js'

// 帧 —— 序号在明文里（可见不等于可改，它进了认证数据）
export { RecordLayer, nonceOf } from './frame.js'

// 防重放 —— 序号 + 窗口，两个层次两种保证
export { ReplayWindow, WINDOW, MAX_SKIP } from './replay.js'

// 错误码 —— 两端共用，**不许替对方下一个我们不知道的结论**
export { ERRORS, describe, explain, errorBody } from './errors.js'

// 块 —— 在一条字节流上分出握手与帧

export { encodeChunk, ChunkReader, iterateWebReadable, MAX_CHUNK_BYTES } from './stream.js'

// 消息 —— 帧里面那句话：一个请求，或一个回应
export {
  encodeRequest,
  encodeResponse,
  decode as decodeMessage,
  jsonBody,
  parseJsonBody,
  MESSAGE_VERSION,
  MAX_MESSAGE_BYTES,
  KIND,
} from './message.js'

// HTTP —— 把整个 webui 塞进我们的通道（中继看不见内容）
export {
  encodeHttpRequest, decodeHttpRequest,
  encodeHttpResponse, decodeHttpResponse,
  MAX_META_BYTES,
} from './http.js'

// 字节工具 —— 运行时无关
export {
  concat, isBytes, utf8Encode, utf8Decode,
  base64Encode, base64Decode,
  u32le, readU32le, u64le, readU64le,
} from './bytes.js'

// 连接时的身份 —— 客户端向主机证明「我是我」
export {
  AUTH_CONTEXT, signedPayload, encodeAuthProof, decodeAuthProof,
} from './auth.js'

// 绑定 —— 一个短命的一次性码，换一个位置在名单上
export {
  CODE_ALPHABET, CODE_LENGTH, encodePairing, decodePairing, generateCode,
} from './pairing.js'

// WebSocket —— 三条小消息
export {
  encodeWsOpen, decodeWsOpen, encodeWsFrame, decodeWsFrame,
  encodeWsClose, decodeWsClose,
} from './ws.js'

// WS 多路复用 —— 一条 WebSocket 上开多条流（hatch↔lodge 换 TCP 用）
export { MUX_OP, encodeMuxFrame, decodeMuxFrame, createWsSession } from './ws-mux.js'
