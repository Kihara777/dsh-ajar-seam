/**
 * 防重放 —— **序号 + 窗口**，站在 QUIC 肩上。
 *
 * ## 两个层次，两种保证
 *
 * ```
 * 连接内    序号单调 + 一个窗口,窗口外的一律丢
 * 跨连接    每次握手都是**新密钥** —— 旧帧在新密钥下解不开
 * ```
 *
 * **没有一个层次需要记住"用过哪些"。** 「禁止重放」听起来像要一个无限集合，
 * 而它实际只需要一个滑动窗口。
 *
 * ## 两条纪律
 *
 * 1. **先 check，认证通过后才 commit。** 反过来会让攻击者用伪造帧把窗口推前。
 * 2. **窗口大小是缓冲参数，不是安全边界。** 安全边界是「单调递增」那一条，
 *    而它不允许任何例外。
 */

/** 窗口多宽。**缓冲参数** —— 决定能容忍多少乱序，不决定安全性。 */
export const WINDOW = 64

/** 太大的跳跃直接拒 —— 否则一个伪造的巨额序号能把窗口推到天上。 */
export const MAX_SKIP = 1024

export class ReplayWindow {
  #highest = -1
  /** 收到过的序号，只保留窗口内的 —— **那不是"记住用过哪些"，是窗口本身**。 */
  #seen = new Set()

  /** 最高已接受的序号。-1 表示一条都还没收。 */
  get highest() { return this.#highest }

  /**
   * 这条序号**可不可以**接受。**不改任何状态。**
   *
   * @returns {'ok'|'replay'|'stale'|'ahead'}
   */
  check(seq) {
    if (!Number.isSafeInteger(seq) || seq < 0) return 'replay'
    if (seq > this.#highest + MAX_SKIP) return 'ahead'
    if (this.#seen.has(seq)) return 'replay'
    if (this.#highest >= 0 && seq + WINDOW <= this.#highest) return 'stale'
    return 'ok'
  }

  /**
   * 记下这条序号。**只在认证通过之后调。**
   *
   * 顺序反了的话，一个伪造的帧就能把窗口推前，而真正的帧会被当成过期丢掉 ——
   * 那是一条**不需要密钥就能打断连接**的路。
   */
  commit(seq) {
    if (this.check(seq) !== 'ok') {
      // **不静默接受** —— 调用方搞错了顺序，应当当场炸。
      throw new Error('REPLAY_COMMIT_WITHOUT_CHECK')
    }
    this.#seen.add(seq)
    if (seq > this.#highest) this.#highest = seq
    // 只保留窗口内的。这条清理让「记住」这件事保持有界。
    const floor = this.#highest - WINDOW
    for (const s of this.#seen) {
      if (s <= floor) this.#seen.delete(s)
    }
  }
}
