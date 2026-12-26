# dsh-ajar-seam

> **接缝** —— 构件相接的那条线，而它本身也是最薄的那条。

这是 `ajar` 那一套里**共用约定**的那一份：握手、帧、错误码。
另外三个仓库都引用它，而它不引用任何一方。

| 仓库 | 一句话 |
|---|---|
| **dsh-ajar-seam** | 四个词里唯一不属于任何一侧的那一个 |
| [dsh-ajar-lodge](https://github.com/Kihara777/dsh-ajar-lodge) | 门口那间小屋 —— 中继 |
| [dsh-ajar-hatch](https://github.com/Kihara777/dsh-ajar-hatch) | 从里面看的那个小口 —— 主机 |
| [dsh-ajar-clicker](https://github.com/Kihara777/dsh-ajar-clicker) | 你手里那个东西 —— 客户端 |

## 名字的来处

```
ajar     门虚掩着 —— 家族名,也是整套东西的状态
seam     接缝
lodge    门口那间小屋:既在林中,也在门内
hatch    从里面看的那个小口
door     你手里那个东西
        ↓
**后四个都是门上的东西,而 ajar 是它们共同的状态。**
```

**`ajar` 与 `door` 连起来是一句完整的话：`the door is ajar`。**

## 它装什么

```
PQNoise_IK 握手          见 docs/WIRE.md
帧格式                   请求 / 响应的外形
那条 301 的载荷编解码
错误码表                 两端共用的那套
```

**它不装**：任何一端的业务逻辑、任何密钥材料。

## 先读

- [`docs/WIRE.md`](docs/WIRE.md) —— 握手形状、防重放、安全边界。**那是约束，不是描述。**
- [`docs/MIGRATION.md`](docs/MIGRATION.md) —— 从旧的 `dsh-webauthn-*` 迁过来时留下的账

## 状态

**骨架期。** 这里的代码从零开始写，旧的那三个仓库冻结不动。

## 许可

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

[MITNC-1.1](LICENSE)（MIT + No Capture License）
