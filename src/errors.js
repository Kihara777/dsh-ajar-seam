/**
 * 错误码表 —— **两端共用的那套。**
 *
 * ## 一条纪律：不许替对方下一个我们不知道的结论
 *
 * 这个教训是旧的实现里踩出来的：中继回一个含义模糊的拒绝，而那一端
 * 把它说成「你的钥匙失效了」。**那是在替用户下一个我们不知道的结论。**
 *
 * 所以每个码都要能回答：**谁发的、确定到什么程度、下一步做什么。**
 * 答不出的，就用 `REJECTED` —— 它诚实地说「对方拒了，而我不知道为什么」。
 */

/**
 * @typedef {object} ErrorEntry
 * @property {'lodge'|'hatch'|'clicker'|'seam'} who  谁发这个码
 * @property {'certain'|'unclear'} certainty          我们对原因有多确定
 * @property {string} next                            用户下一步该做什么
 */

/** @type {Readonly<Record<string, ErrorEntry>>} */
export const ERRORS = Object.freeze({
  // ── 握手与帧 ────────────────────────────────────────────
  PROTOCOL_MISMATCH: {
    who: 'seam', certainty: 'certain',
    next: '两端版本不一致 —— 升级其中一端。',
  },
  BAD_FRAME: {
    who: 'seam', certainty: 'certain',
    next: '这一帧结构不对 —— 通常是版本不一致，而不是网络问题。',
  },
  REPLAY: {
    who: 'seam', certainty: 'certain',
    next: '同一帧到达了两次 —— 这可能是网络重传，也可能是有人在重放。**不重试**。',
  },
  STALE_FRAME: {
    who: 'seam', certainty: 'certain',
    next: '这一帧太旧，已经出了重放窗口 —— 丢弃即可。',
  },
  SEQ_AHEAD: {
    who: 'seam', certainty: 'certain',
    next: '序号跳得太远 —— 丢弃；若持续出现，说明某一端状态坏了。',
  },

  // ── 身份 ────────────────────────────────────────────────
  CREDENTIAL_REVOKED: {
    who: 'hatch', certainty: 'certain',
    next: '这把钥匙在这台机器上已作废 —— 重新绑定，或换一把。',
  },
  CREDENTIAL_PENDING: {
    who: 'hatch', certainty: 'certain',
    next: '这把钥匙还没在这台机器上启用 —— 去面板上点「启用」。',
  },
  NO_ACTIVE_CREDENTIAL: {
    who: 'hatch', certainty: 'certain',
    next: '这台机器上没有可用的钥匙 —— 先绑一把。',
  },
  CREDENTIAL_STALE_IDENTITY: {
    who: 'hatch', certainty: 'certain',
    next: '这把钥匙属于更早的一个身份 —— 重新绑定。',
  },
  VERIFICATION_FAILED: {
    who: 'hatch', certainty: 'certain',
    next: '签名没验过 —— 再碰一次钥匙；若反复如此，检查时钟与这把钥匙本身。',
  },
  NO_HOST_KEY: {
    who: 'clicker', certainty: 'certain',
    next: '还没有拿到这台主机的公钥 —— 先绑定。',
  },

  // ── 通道 ────────────────────────────────────────────────
  UNREACHABLE: {
    who: 'lodge', certainty: 'unclear',
    next: '连不上对端 —— 检查网络、地址，或那台机器是否在线。',
  },
  REJECTED: {
    who: 'lodge', certainty: 'unclear',
    next: '对方拒了，而**我们不知道原因** —— 不要把它当成「钥匙失效」。',
  },

  // ── 内部 ────────────────────────────────────────────────
  INTERNAL: {
    who: 'seam', certainty: 'unclear',
    next: '我们这边出了错 —— 带上诊断信息报告。',
  },
})

/**
 * 查一个码。
 *
 * **不认识的码不外推** —— 返回 `null`，由调用方按 `REJECTED` 处理。
 * 把未知码四舍五入成某个已知含义，是这一层最容易犯的错。
 */
export function describe(code) {
  return Object.hasOwn(ERRORS, code) ? ERRORS[code] : null
}

/**
 * 给人看的一句话。**未知码走 `REJECTED` 的说法。**
 */
export function explain(code) {
  const entry = describe(code)
  if (entry === null) return `未定义的码 ${code} —— ${ERRORS.REJECTED.next}`
  return `${code}：${entry.next}`
}

/** 一条错误响应 —— 帧层载荷的最小形状。 */
export function errorBody(code, detail) {
  const entry = describe(code)
  return {
    ok: false,
    code: entry === null ? 'REJECTED' : code,
    // **原始码留着** —— 否则查日志时看不到对方真正说了什么。
    ...(entry === null ? { raw: code } : {}),
    ...(detail === undefined ? {} : { detail }),
  }
}
