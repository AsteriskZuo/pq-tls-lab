# pq-tls-lab

临时实验项目：实测 iOS、Android 系统 TLS 和 BoringSSL 对后量子密钥交换（X25519MLKEM768）与 ML-DSA 证书的支持程度。

> 测试日期 2026-12-04（iOS 27.2 为 2026-12-05）。iOS 和 Android 都是**模拟器**结果；真机结果可能有差异。

## 测试方法

- **服务端**：OpenSSL 4.1 `s_server -trace`，每个场景一个端口。日志会解码客户端的 ClientHello，所以能直接看到客户端声明了哪些密钥交换组（`supported_groups`）和签名算法（`signature_algorithms`）。
- **证书**：每种算法各一套自签名 CA + 服务器证书，CA 和服务器证书算法相同（ML-DSA 场景是纯 ML-DSA 证书链）。
- iOS 27 需要 Xcode 27：`DEVELOPER_DIR=/Applications/Xcode27.2.app/Contents/Developer ios/run.sh "iPhone 18 Pro" 27.2`
- **客户端**都把对应的自签名 CA 设为唯一信任根，排除"根证书不受信任"的干扰，只测算法本身：
  - iOS：URLSession + `SecTrust` 代理（与 SDK 的 `EMHTTPRequestManager` 同一套系统 API）
  - Android：`HttpsURLConnection` + 自定义 `TrustManager`，通过 `app_process` 运行（与 SDK 的 HTTP 同一套系统 API）
  - BoringSSL：C++ 探测程序，用法和 SDK 的 msync 相同（`TLS_client_method` + 校验 CA 文件）。两种模式：
    - `default`：库的默认配置，即 SDK 现状
    - `pq`：显式设置 `SSL_CTX_set1_groups_list("X25519MLKEM768:X25519:P-256:P-384")`；头文件里有 ML-DSA 常量时，再用 `SSL_CTX_set_verify_algorithm_prefs` 加上 ML-DSA（同时也加上 P-521）

| 端口 | 场景 | 证书 | 服务端限制 |
|---|---|---|---|
| 8443 | rsa2048 | RSA-2048 | — |
| 8444 | p256 | ECDSA P-256 | — |
| 8445 | p521-tls13 | ECDSA P-521 | 只允许 TLS 1.3 |
| 8446 | p521-tls12 | ECDSA P-521 | 只允许 TLS 1.2 |
| 8447–8449 | mldsa44 / 65 / 87 | ML-DSA | TLS 1.3（ML-DSA 只能用于 TLS 1.3） |
| 8450 | pqkex-only | RSA-2048 | 只接受 `X25519MLKEM768` |

## BoringSSL 版本说明

SDK 里的 BoringSSL 头文件（`emclient-linux/3rd_party/boringssl/include`）是 `BORINGSSL_API_VERSION 32`，而 `0.20250311.0` 实际是 API 35。逐个比对后，SDK 头文件与 **`0.20241024.0`** 一致（`ssl.h`、`base.h`、`x509.h`、`evp.h`、`mlkem.h`、`mldsa.h` 完全相同，`crypto.h` 只差一处空格）。

另外，SDK 静态库（iOS `ios_build/include/openssl/libssl.a`、Android `arm64-v8a/libssl.a`）里有 `SSL_get0_peer_delegation_algorithms`，这个符号在 `0.20241024.0` 的头文件里没有。所以静态库的实际版本可能比头文件略新，但仍早于 `0.20250311.0`：后者新增的其余 25 个导出函数，静态库里都没有。

因此这里测了三个版本：`0.20241024.0`（与 SDK 头文件一致）、`0.20250311.0`（之前认为 SDK 用的版本）、`0.20261105.0`（最新发布版）。

## 结果

### 总表

| 场景 | iOS 26.1 / 26.3 / 27.2 | Android 15 / 16 / 17 | BoringSSL 0.20241024.0 / 0.20250311.0 | BoringSSL 0.20261105.0 |
|---|---|---|---|---|
| RSA-2048 | 支持 | 支持 | 支持 | 支持 |
| ECDSA P-256 | 支持 | 支持 | 支持 | 支持 |
| ECDSA P-521，TLS 1.3 | 不支持 | 不支持 | default 失败，pq 成功 | default 失败，pq 成功 |
| ECDSA P-521，TLS 1.2 | 支持 | 不支持 | 两种模式都失败 | 两种模式都失败 |
| ML-DSA-44 / 65 / 87 | 不支持 | 不支持 | 两种模式都失败 | default 失败，**pq 成功** |
| 只接受 X25519MLKEM768 | 支持 | 不支持 | default 失败，pq 成功 | **default 成功**，pq 成功 |

### 客户端实际声明的内容（服务端日志）

| 客户端 | 密钥交换组 | 签名算法中有 ML-DSA 吗 | 签名算法中有 `ecdsa_secp521r1_sha512` 吗 |
|---|---|---|---|
| iOS 26.1 / 26.3 / 27.2 | GREASE, **X25519MLKEM768**, X25519, P-256, P-384, P-521 | 没有 | 没有 |
| Android 15 / 16 / 17 | X25519, P-256, P-384 | 没有 | 没有 |
| BoringSSL 0.20241024.0 / 0.20250311.0，default | X25519, P-256, P-384 | 没有 | 没有 |
| BoringSSL 0.20241024.0 / 0.20250311.0，pq | **X25519MLKEM768**, X25519, P-256, P-384 | 没有（头文件里没有常量） | 有 |
| BoringSSL 0.20261105.0，default | **X25519MLKEM768**, X25519, P-256, P-384 | 没有 | 没有 |
| BoringSSL 0.20261105.0，pq | **X25519MLKEM768**, X25519, P-256, P-384 | **有**（mldsa44/65/87） | 有 |

### 不经过 TLS 的 X.509 校验（BoringSSL `X509_verify_cert`，curl 和 libwebsockets 用的就是这套接口）

| 版本 | 解析 ML-DSA 证书 | 取出 ML-DSA 公钥 | ML-DSA 证书链校验 |
|---|---|---|---|
| 0.20241024.0 / 0.20250311.0 | 成功 | 失败 `PUBLIC_KEY_DECODE_ERROR` | 失败 `unable to decode issuer public key` |
| 0.20261105.0 | 成功 | 成功 | 成功 |

## 解读

**iOS（26.1、26.3、27.2 结果相同）**
- 后量子密钥交换：默认就提供 X25519MLKEM768，服务器只接受它时也能连上。
- ML-DSA 证书：`SecCertificate` 能解析 ML-DSA 证书，但 ClientHello 里不声明 ML-DSA 签名算法，服务器无法使用 ML-DSA 证书，握手直接失败（`-1200`），连 `SecTrust` 代理都没有被调用。App 层无法补救。
- P-521：TLS 1.3 不行（没有声明 `ecdsa_secp521r1_sha512`），TLS 1.2 可以（TLS 1.2 的 ECDSA 签名算法不绑定曲线，且客户端声明了 P-521 曲线）。

**Android（15、16、17 的 TLS 结果相同）**
- 后量子密钥交换：不支持，只声明经典组，服务器只接受 X25519MLKEM768 时握手失败。
- ML-DSA 证书：`CertificateFactory` 能解析，但 TLS 不声明 ML-DSA，握手失败。Android 17 能把 ML-DSA-65/87 的公钥识别为 `ML-DSA`（15、16 只显示 OID，ML-DSA-44 在 17 上也只显示 OID），这对应 Android 17 Keystore 新增的 ML-DSA-65/87 支持，但没有延伸到 TLS。
- P-521：TLS 1.2 和 1.3 都不行（密钥交换组里没有 P-521，签名算法里也没有对应项）。
- 系统 TLS 的默认声明与 BoringSSL 0.2024/2025 版的默认值完全一致，符合 Conscrypt 基于 BoringSSL 的事实。

**BoringSSL**
- 0.20241024.0（与 SDK 头文件一致）和 0.20250311.0 表现完全相同：
  - 已经能做 X25519MLKEM768，但要显式设置组；
  - 显式加入 `ecdsa_secp521r1_sha512` 后能用 P-521（TLS 1.3）；
  - **不支持 ML-DSA 证书**：TLS 签名算法里没有 ML-DSA，X.509 层也无法解码 ML-DSA 公钥。升级前这条路完全走不通。
- 0.20261105.0：
  - **默认就提供 X25519MLKEM768**，不改代码就能协商后量子密钥交换；
  - **支持 ML-DSA 证书**，但默认不声明，需要用 `SSL_CTX_set_verify_algorithm_prefs` 显式开启；开启后 ML-DSA-44/65/87 握手全部成功；
  - X.509 层（`X509_verify_cert`）已经能校验 ML-DSA 证书链，curl、libwebsockets 走的这套接口可以用。
- P-521 在 TLS 1.2 下，所有 BoringSSL 版本都失败：探测程序设置的组列表里没有 P-521，TLS 1.2 用 ECDSA 证书时客户端必须声明对应曲线。这不是本次关注重点，没有进一步测试。

## 运行

```bash
server/gen-certs.sh                  # 生成证书（server/certs/）
boringssl/fetch.sh <tag>             # 下载 BoringSSL 源码（分段并行下载，适合慢速网络）
boringssl/build.sh <tag ...>         # 编译 BoringSSL 和探测程序
# Android 需要已启动的模拟器；iOS 26 用 Xcode 26 + iPhone 17 Pro 模拟器，iOS 27 用 Xcode 27（见上文）
ANDROID_SERIALS="emulator-5554 emulator-5560" ./run-all.sh   # 跑全部客户端，结果写入 results/
```

单独查看服务端看到的 ClientHello：`server/run-servers.sh restart`，运行客户端，然后 `server/client-hello.py [端口]`。

## 局限

- iOS、Android 都是模拟器结果。系统 TLS 实现和真机相同，但没有在真机上验证。
- Android 17 用的是 Google APIs 镜像（API 37，安全补丁 2026-08-05，Conscrypt 模块 versionCode 370546200）。
- iOS 27.2 用 Xcode 27.2（27B52）在 macOS Tahoe 26.7.3 上测试，模拟器 iPhone 18 Pro，运行时 build 24B8117。ML-DSA 场景下 iOS 27.2 会重试一次，两次的 ClientHello 都不声明 ML-DSA。
- curl 和 libwebsockets 没有单独测试。它们底层就是 BoringSSL，能力上限由 BoringSSL 决定，但需要通过 `CURLOPT_SSL_EC_CURVES`、`CURLOPT_SSL_SIGNATURE_ALGORITHMS` 等选项传入配置。
- 测试服务器是 OpenSSL 4.1，ML-DSA 的 TLS 码点（`0x0904–0x0906`）来自仍是草案的 `draft-ietf-tls-mldsa`，以后可能变化。

## 附：主机名校验实验

见 [`hostcheck/README.md`](hostcheck/README.md)：`ConnectionTCPBase`（旧 msync 连接代码，5.2.1 中不是线上路径）不检查主机名；WebSocket 检查主机名；msync 实际使用的 Agora TCP 通道未测。
