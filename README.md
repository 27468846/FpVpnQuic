# FpVpnQuic

原始 FpVpn（用户上传的 `FpVpn.tar.gz`，本地转发 VpnService）在 CI 中自动打补丁，
新增**上游 SOCKS5 隧道**能力：TCP 不再直连目标，而是先连本地/远程 SOCKS5，再发 CONNECT。

配合 `yunyou-client`（QUIC + ALPN `yunyou-quic/1` + pin 校验）即可复现灵宝链路：

```
App 流量 -> FpVpn(TUN) -> 127.0.0.1:1080 (yunyou-client) -> QUIC/UDP 2025 -> 中继 -> 目标
```

## 下载 APK
Actions 跑完后到 Releases 拿 `FpVpn-debug.apk`（每次 run 一个 tag）。

## 用法
1. 装 APK、给 VPN 权限。
2. 手机先起 `yunyou-client -listen 127.0.0.1:1080`（Termux）。
3. App 里勾「TCP 走上游 SOCKS5 隧道」，上游填 `127.0.0.1:1080`，保存后重连 VPN。
4. UDP 仍为直连（yunyou 的 UDP 走服务端主动开流，本客户端未实现 UDP ASSOCIATE）。

## 说明
`.fp` 滤镜是改字节的工具，不建链路；隧道效果来自这一层 + yunyou-client。
