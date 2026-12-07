# 从 dsh-webauthn-* 迁过来

> **这一份是账，不是历史。** 每一项都要能回答「谁还欠着」。

## 旧的那三个：冻结，但**还不能删**

2026-12-07 起，`dsh-webauthn-{server,host,client}` **不再演进**。
但**现在还不能删远端仓库**，因为它们仍在被使用：

```
NixKits/packages/dsh-webauthn-host.nix
        fetchFromGitHub { owner = "Kihara777"; repo = "dsh-webauthn-host" }
        ↓
**每次 nixos-rebuild 都去 GitHub 取整棵树**
        ↓
删了 → 下一次 rebuild 直接 404
        ↓
而 /etc/nixos 里 dsh 插件用的就是它

中继镜像同理 —— ghcr.io/kihara777/dsh-webauthn-server
由那个仓库的 GitHub Actions 构建:镜像本身在,但以后建不出来
```

### 待办：什么时候能删

**等新的一套接上并且部署稳定之后。** 具体是这三件都成立：

1. `dsh-ajar-hatch` 能作为 dsh 插件装进 `/etc/nixos`，且比旧的稳
2. `dsh-ajar-lodge` 能替代中继的部署
3. 旧的 `dsh-webauthn-*` 从 `NixKits` 与 `/etc/nixos` 里摘干净

**那时才删远端。** 在那之前，**归档可以，删除不行** ——
`fetchFromGitHub` 是匿名取，转私有同样会断。

## 本机留档

```
~/archive/dsh-webauthn-server-2026-12-07.bundle    17M
~/archive/dsh-webauthn-host-2026-12-07.bundle     1.2M
~/archive/dsh-webauthn-client-2026-12-07.bundle   6.7K
        ↓
完整的 git 历史（git clone 一个 bundle 就能拿回全部）
        ↓
**只在本机** —— 她说过「本机足矣,毕竟还在开发中途」
```

**所以：本机 bundle 是备份，云端仓库是**部署依赖**。两者作用不同，不能互相替代。**

## 旧代码里值得留的东西

不是代码，是**那几次踩坑的形状**（见日记 2026-12-07）：

```
put 里写了 session.server,而 session 没存            → undefined
传了 server: base,而 create() 的参数列表里没收它      → 字段被丢掉
handleConnectReturn 完全正确,而**没人调用**          → 跳回来没反应
DeviceStore.set(device),而调用处是 set(id, device)    → key 写成 "undefined"
```

**四种形态，同一个动作：改了「我以为对的那一层」，没检查它和下一层的接口。**

**新的这一套里，每一次跨层传递都要有一条判据盯着。**
