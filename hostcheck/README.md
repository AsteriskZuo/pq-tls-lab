# hostcheck：SDK 的 TLS 通道是否检查主机名

测试日期 2026-12-06。iOS、Android 都是模拟器结果。

| 通道 | 结论 | 目录 |
|---|---|---|
| `ConnectionTCPBase::sslConnect`（旧 msync 连接代码） | **不检查主机名** | `core/`、`ios/`、`android/` |
| WebSocket（libwebsockets） | **检查主机名** | `websocket/` |
| msync 实际使用的 TCP 通道（Agora transport `EMTcpChatTransport`） | **未测** | — |

> **更正**：本目录最初把 `ConnectionTCPBase::sslConnect` 当成 msync 的连接代码。复查 `SDK_5.2.1` 后发现，msync 实际走的是 `ChatClient::createTransport` 创建的 Agora transport（TCP / AUT / WebSocket）。`ChatClient` 里的 `mConnection`（`ConnectionTCPClient`）只创建、不连接；`ConnectionTCPClient` 的另一个用处 `EMDNSManager::DownloadDNSFile` 不开 TLS。所以下面"旧 msync 连接代码"的结论成立，但它在 5.2.1 里不是线上路径。

## 旧 msync 连接代码（`ConnectionTCPBase`）

### 方法

msync 的 TLS 握手由 core 的 BoringSSL 完成，证书是否可信交给平台回调判断。实验分两层，每层都**逐字复制 SDK 源码**（只把日志调用换成 printf / NSLog / System.out）：

| 层 | 文件 | 复制自 |
|---|---|---|
| core | `core/msync_tls.cc` | `emclient-linux` `SDK_5.2.1` `protocol/emconnectiontcpbase.cpp` 的 `sslConnect`、`verify_callback` |
| iOS | `ios/Sources/SDKVerify/SDKVerify.mm` | `emclient-ios` `5.2.0` `EMConnectionListener::onVerifyServerCert` |
| Android | `android/src/HostCheck.java` | `emclient-android` `SDK_5.2.1` `EMClient.MyConnectionListener.verifyServerCert`、`EasyUtils.convertToCerts`、`EasyUtils.getSystemDefaultTrustManager` |

"冒充的服务器"用公网上持有合法证书、但域名与 msync 无关的服务器：`github.com`、`www.baidu.com`。这等价于攻击者用自己域名申请的正规证书。

1. **core**：用和 SDK 头文件一致的 BoringSSL `0.20241024.0` 编译，按 IP 连接（与 SDK 相同，不发 SNI）。平台回调替换成固定返回值，并把回调收到的证书链原样写到 `core/out/<name>/`（DER 是 iOS 收到的格式，PEM 是 Android 收到的格式）。
2. **iOS / Android**：把第 1 步抓到的证书链交给复制来的平台校验函数，`domain` 分别传 `tcp:39.107.10.65`（`ChatClient::getDomain()` 实际产生的格式）、`msync-im1.easemob.com`、`github.com`。

对照组：
- `selfsigned`：本实验的自签名证书（`server/` 的 8443 端口），不在系统信任库里，应该被拒绝。证明校验函数确实在校验证书链。
- iOS `SecPolicyCreateSSL(true, host)`、Android 系统 `OkHostnameVerifier`：检查主机名的标准做法，应该只在主机名匹配时通过。

### 结果

| 层 | 环境 | github.com / baidu.com 的证书（域名不匹配） | 自签名证书 |
|---|---|---|---|
| core | BoringSSL 0.20241024.0 | 回调返回 true 时握手成功，返回 false 时失败（`CERTIFICATE_VERIFY_FAILED`） | 同左 |
| iOS SDK 校验 | iOS 26.3.1、27.2 | **3 种 domain 全部通过** | 全部拒绝 |
| iOS 对照 `SecPolicyCreateSSL` | iOS 26.3.1 | 只有主机名匹配时通过（`-67602 SSL hostname does not match`） | 全部拒绝 |
| Android SDK 校验 | Android 12、16、17 | **3 种 domain 全部通过** | 全部拒绝（`Trust anchor for certification path not found`） |
| Android 对照 `OkHostnameVerifier` | Android 12、16、17 | 只有主机名匹配时通过 | 全部拒绝 |

原始输出见 `results/`。

**结论**：core 除了平台回调之外不做任何证书相关检查；平台回调只校验证书链是否连到系统信任的根，不校验主机名。所以任何"系统信任的 CA 签发的、任意域名的证书"都能通过这段代码的证书校验。

### 局限

- 测的是 SDK 源码的逐字复制，不是 SDK 二进制；也没有搭建真实的中间人环境连 SDK。
- Android 用 `app_process` 运行，`getSystemDefaultTrustManager()` 拿到的是 Conscrypt `TrustManagerImpl`。真实 App 里拿到的是 Network Security Config 的 `RootTrustManager`，它的 `checkServerTrusted(certs, authType, hostname)` 只用 hostname 选择对应域名的配置，然后转给同样的 `TrustManagerImpl`，也不做主机名匹配（AOSP `frameworks/base/core/java/android/security/net/config/RootTrustManager.java`）。
- 这段代码在 `SDK_5.2.1` 里不是 msync 的线上路径（见上方更正）。

## WebSocket（`websocket/`）

### 方法

`websocket/ws_tls.cc` 按 `emclient-linux` `src/emwebsocketchattransport.cpp` 的 `EMWebSocketChatTransport::connect` 写成：同样的 `lws_context_creation_info`（libevent 外部循环、`client_ssl_ca_filepath` 指向 SDK 内置 CA 证书包）、同样的 `lws_client_connect_info`（`address` = 连接 IP，`host` = SDK 传入的 `host.getAddress()`，`ssl_connection = LCCSCF_USE_SSL`），证书校验回调同样只打日志、返回 0。

这次**链接的是 SDK 随包发布的静态库**，不是复制源码：
- Android：`emclient-android/hyphenatechatsdk/libs/arm64-v8a/` 的 `libwebsockets.a`（4.5.8-v4.5.8-2-g3503093d3）、`libssl.a`、`libcrypto.a`、`libevent*.a`，NDK 交叉编译后在模拟器上用 `adb shell` 运行。
- iOS：`emclient-linux/ios_build/include/` 的同名静态库（libwebsockets 4.5.8-v4.5.8-1-g81c1346d）。arm64 切片是真机专用，所以用 x86_64 模拟器切片编译，`xcrun simctl spawn` 在模拟器里运行（Apple 芯片上走 Rosetta）。
- 头文件与 SDK 编译时相同（`3rd_party/libwebsockets/include`、`3rd_party/libevent/include`、`3rd_party/boringssl/include`），CA 证书包直接编译 `src/emembeddedcacerts.cpp`。

### 结果

Android 17（API 37）和 iOS 26.3.1 模拟器结果相同：

| 场景 | 连接 | `host` | 结果 |
|---|---|---|---|
| 真实服务器 | `im-api-v2.easemob.com` 的 IP | `im-api-v2.easemob.com` | TLS 成功（随后 WebSocket 升级返回 200，因为路径是 `/`） |
| 别的服务器的正规证书 | github.com 的 IP | `im-api-v2.easemob.com` | **失败**：`Hostname mismatch`（`X509_V_ERR` 62） |
| 同上，`host` 是 IP | github.com 的 IP | `39.107.10.65` | **失败**：`IP address mismatch`（`X509_V_ERR` 64） |
| 对照：主机名匹配 | github.com 的 IP | `github.com` | TLS 成功 |
| 自签名证书 | 本实验 8443 端口 | `localhost` | 失败：`unable to get local issuer certificate` |

原始输出：`results/websocket-android-17.txt`、`results/websocket-ios-26.3.1.txt`。

**结论**：WebSocket 通道检查主机名，也检查证书链（只信任内置 CA 证书包）。机制是 libwebsockets 在 `lws_ssl_client_bio_create` 里对 `host` 调用 `X509_VERIFY_PARAM_set1_ip_asc` / `X509_VERIFY_PARAM_set1_host`，并用它发送 SNI；SDK 没有设置 `LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK`。

### 局限

- 测试程序是按 SDK 代码重写的连接逻辑，库是 SDK 的二进制；没有跑完整的 SDK。
- `host` 取 `host.getAddress()`：DNS 配置里 WebSocket 条目带 `ip` 时校验的是 IP，此时服务器证书必须包含这个 IP，否则连不上。当前 DNS 配置的 `msync-ws` 条目只有域名。

## 运行

旧 msync 连接代码：

```bash
boringssl/build.sh 0.20241024.0      # 如果还没编译
c++ -std=c++17 -O1 -Iboringssl/src-0.20241024.0/include hostcheck/core/msync_tls.cc \
    boringssl/build-0.20241024.0/libssl.a boringssl/build-0.20241024.0/libcrypto.a -o hostcheck/core/msync_tls
server/run-servers.sh restart        # selfsigned 对照用 8443
mkdir -p hostcheck/core/out/{github,baidu,selfsigned}
hostcheck/core/msync_tls "$(dig +short github.com | head -1)" 443 hostcheck/core/out/github accept
hostcheck/core/msync_tls "$(dig +short www.baidu.com | grep -E '^[0-9.]+$' | head -1)" 443 hostcheck/core/out/baidu accept
hostcheck/core/msync_tls 127.0.0.1 8443 hostcheck/core/out/selfsigned accept
DEVELOPER_DIR=/Applications/Xcode26.2.app/Contents/Developer hostcheck/ios/run.sh "iPhone 17 Pro" 26.3.1
hostcheck/android/run.sh emulator-5554
```

WebSocket：

```bash
server/run-servers.sh restart
hostcheck/websocket/build-android.sh && hostcheck/websocket/run.sh android emulator-5554
hostcheck/websocket/build-ios-sim.sh && hostcheck/websocket/run.sh ios <simulator-udid>
```
