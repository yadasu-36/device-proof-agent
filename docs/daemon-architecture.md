# Device Proof Agent 设计与接入

## 1. 登录流程

1. 服务端验证账号密码或扫码结果，将两种入口映射到同一租户内的账号。工号按字符串处理，保留前导零。浏览器仅向本机程序转交签名挑战，不传密码、扫码令牌或会话凭据。
2. 服务端创建短期预认证事务，保存原始挑战和发起浏览器的上下文。账号尚未绑定时签发 `first_bind`，已绑定时签发 `login`。每个账号仅允许一条有效绑定。
3. 本机程序检查网页来源、接收公钥、服务端签名和时效，原子占用挑战编号。首次绑定和 `key_recovery` 会显示经签名的账号、站点和操作。默认取消，最长等待 90 秒且不超过挑战剩余时间。取消或无法显示时拒绝操作。
4. 程序调用平台密钥、采集本机硬件并为完整证明签名。普通登录只能打开既有密钥。绑定和恢复在本机确认后才允许创建缺失的密钥，不覆盖已有身份。
5. 程序用独立的服务端加密公钥封装已签名证明。浏览器将密文和事务引用通过 HTTPS 转交服务端。服务端根据原事务解密、验签、比较硬件记录，并原子消费事务。
6. 首次绑定通过唯一约束处理并发，已绑定账号不得自动改绑。只有服务端授权成功后才能创建会话、发放票据或执行单点登录跳转。前端弹窗仅用于交互。

## 2. 密钥与信任边界

| 身份 | 用途与限制 |
| --- | --- |
| 本机 TLS 密钥 | 每次新安装独立生成。私钥保存在系统凭据库，公开证书仅包含 `127.0.0.1` 和 `localhost`，只允许服务端认证。 |
| 服务端挑战签名密钥 | 本机固定信任 `challengePublicKey`。服务端签署账号、来源、动作、有效期和接收公钥指纹。 |
| 服务端证明解密密钥 | 本机只配置 `proofEncryptionPublicKey`。解密私钥仅由服务端保管，网页无权指定接收方。 |
| 设备签名密钥 | macOS 使用 Secure Enclave，密钥封装保存在 Keychain。Windows 系统服务优先通过 Microsoft Platform Crypto Provider 使用 TPM 2.0。Windows 7 SP1 或系统明确返回 `TBS_E_TPM_NOT_FOUND` 时，服务通过 Microsoft Software Key Storage Provider 使用不可导出的 ECDSA P-256 软件密钥。两种密钥独立存储。 |
| 发布清单密钥 | `releasePublicKey` 单独验证升级清单。三种服务端公钥按解析后的曲线点比较，拒绝复用。 |
| 安装包发布身份 | 系统安装器检查代码签名。测试发布身份需要通过独立渠道核对，不能据此信任设备证明。 |

macOS 系统安装使用 System Keychain，开发路径使用用户 Keychain。Windows 使用当前用户的 Credential Manager。浏览器共享同一运行实例，不依赖浏览器存储。Windows 不同系统用户使用独立身份，固定端口只允许一个实例。切换登录会话、桌面确认归属及多用户并发需单独验收。

## 3. 本机 HTTPS

程序只监听 `127.0.0.1:47321`，接受 TLS 1.2 和 1.3。客户端验证本机公开证书及主机名，禁止跳过证书验证。证书有效期为 365 天，启动时检查有效期并在剩余不足 30 天时告警。续签命令需要旧 DER 文件与凭据库中的当前证书逐字节一致，更新后由部署方重新下发信任。安装和卸载不会改写系统信任库。

所有请求都需要唯一的 `Host` 和 `Origin`。主机只接受 `127.0.0.1:47321` 或 `localhost:47321`，来源只接受 `allowedOrigins` 内的规范 HTTPS 来源。CORS 预检沿用相同限制，只允许 GET、POST 和 Content-Type。响应禁止缓存。单请求最大 16 KiB，每分钟最多 60 次，同时只处理一项设备证明。

| 接口 | 行为 |
| --- | --- |
| `GET /v1/health` | 查询进程版本与最近一次签名状态。 |
| `GET /v1/device/capabilities` | 返回平台实现、加密套件、更新与远程证明能力。 |
| `POST /v1/device/prove` | 接收 `{"challenge":{"claims":{…},"serverSignature":"…"}}`，成功只返回 `encapsulatedKey` 和 `ciphertext`。 |
| `GET /v1/update/status` | 查询当前版本、候选版本和安装状态。 |
| `POST /v1/update/check` | 检查已配置的签名清单。安装只能由本机命令显式发起。 |

HTTP 头仅用于浏览器来源限制。程序对服务端挑战独立验签。请求不接受网页提供的 MAC、硬件码、设备私钥或下载地址。

## 4. 挑战签名

字段名使用 camelCase。JSON 使用 UTF-8。签名采用 ECDSA P-256 和 SHA-256，签名字节使用 ASN.1 DER。所有二进制 JSON 字段使用无填充 Base64URL。公钥使用未压缩曲线点的 X.509 SPKI DER。摘要使用小写十六进制 SHA-256。

定义 `F(value)` 为四字节大端无符号字节长度，后接原始值。字符串取原始 UTF-8 字节，时间取八字节无符号大端 Unix 秒。域前缀末尾 `\0` 是单个零字节，不加长度。`serverSignature` 签署以下字节拼接结果。

```text
DPA-LOGIN-CHALLENGE-V1\0
F(protocolVersion as u8)
F(challengeId)
F(transactionId)
F(accountBindingHash)
F(proofKeyHash)
F(accountDisplay)
F(loginMode)
F(action)
F(nonce)
F(origin)
F(issuedAt)
F(expiresAt)
```

`protocolVersion` 固定为 1。`challengeId` 与 `transactionId` 各不超过 128 字节。`accountBindingHash` 是服务端为租户和账号生成的 64 位十六进制摘要，`proofKeyHash` 是服务端证明加密公钥 SPKI DER 的 SHA-256。`accountDisplay` 最长 256 字节。`loginMode` 为 `password` 或 `link_qr`，`action` 为 `login`、`first_bind` 或 `key_recovery`。`nonce` 使用 32 至 64 字节安全随机值的编码文本，`origin` 与实际请求来源完全一致。

有效期最长 180 秒，签发时间最多允许超前 30 秒。签名前后均检查时效。通过验签后立即消费 `challengeId`，缓存上限 1024 条，到期回收。取消和失败均需重新取挑战。进程重启会清空缓存，服务端必须共享持久化单次消费状态并校验原预认证上下文。

## 5. 设备签名和加密

程序生成 `DeviceProof`，包含 `payload` 和 `signature`。`payload.challenge` 是原始挑战字段，`deviceId` 是设备公钥 SPKI DER 的 SHA-256，`signatureAlgorithm` 固定为 `ES256_DER`。签名输入按下列顺序构造。

```text
DPA-DEVICE-PROOF-V1\0
F(challenge.canonical_bytes)
F(deviceId)
F(publicKeySpki)
F(signatureAlgorithm)
F(reportedKeyProtection)
F(hardware.platform)
optional(hardware.platformUuid)
optional(hardware.serialNumber)
F(hardware.capturedAt)
F(macAddressCount as u32 big endian)
for each address in transmitted order
    F(address)
    F(interfaceName)
    F(addressKind)
    F(source)
```

`optional(null)` 编码为 `F(0x00)`，有值时编码为 `F(0x01)` 后接 `F(value)`。程序对硬件签名做本地验签，成功后才封装整个 `DeviceProof` JSON。禁止将明文证明作为降级结果返回。

| HPKE 参数 | 取值 |
| --- | --- |
| 规范与模式 | RFC 9180 Base，单次封装，每次生成新临时密钥 |
| KEM | `0x0010` DHKEM(P-256, HKDF-SHA256) |
| KDF | `0x0001` HKDF-SHA256 |
| AEAD | `0x0002` AES-256-GCM |
| info | ASCII `DPA-SEALED-PROOF-V1` 后接单个零字节 |
| AAD | 服务端保存的完整 `ChallengeClaims::canonical_bytes()` |
| encapsulatedKey | 65 字节未压缩临时公钥的无填充 Base64URL |
| ciphertext | 密文及认证标签的无填充 Base64URL |

服务端从自己的事务记录取 AAD 和接收私钥。`SealedProof::open_and_verify` 用已绑定的可信设备公钥验证登录，拒绝以请求自带的公钥替换已绑定公钥。`open_for_enrollment` 仅用于首次绑定和恢复，验证候选公钥对签名的持有证明。该方法本身不授予绑定权限。任意持有接收公钥的人都可封装数据，服务端必须额外执行设备签名校验、本次动作授权及绑定唯一性判定。

## 6. 硬件信息与丢钥

macOS 读取 `IOPlatformExpertDevice` 的 UUID 和序列号，从内置网卡的控制器读取 `IOMACAddress`。Windows 读取 SMBIOS Type 1，使用物理以太网或无线接口的 `PermanentPhysicalAddress`。至少需要一个有效平台标识及一条有效永久 MAC。拒绝占位值、全零、广播、多播及伪作永久地址的本地管理地址。

服务端使用密钥保护的 HMAC 对规范化硬件组件生成分版本硬件码，按权限加密保存必要原值。只在受控审计中展示脱敏字段。`reportedKeyProtection` 取 `macos_secure_enclave`、`windows_tpm2` 或 `windows_legacy_cng`。软件 CNG 使用最后一种标记，必须由服务端明确允许。硬件字段签名可以发现签名后被修改的数据。恶意本机管理员或被修改的系统仍可能在采集前提供虚假信息。需要独立可信硬件证明的部署应在服务端核验平台证明或受管设备记录。当前未实现远程硬件证明。

| 场景 | 服务端处理 |
| --- | --- |
| 同一系统用户更换浏览器 | 验证原公钥和硬件记录，不新增绑定。 |
| 其他电脑登录 | 禁止自动覆盖有效绑定。更换设备需先完成经授权的解绑。 |
| 重装后原私钥丢失 | 保留原绑定，用另一种登录方式复核同一账号，核对硬件线索，签发 `key_recovery`，由本人确认。 |
| 恢复成功 | 同一事务内锁定有效绑定、撤销旧公钥、写入新一代公钥和硬件审计、消费恢复事务。 |
| 硬件冲突、二次认证失败或取消 | 拒绝登录并保留原绑定。不能只靠 UUID 或 MAC 恢复权限。 |

## 7. 升级与错误

可选的 `updates` 对象包含 HTTPS `manifestUrl`、独立 `releasePublicKey` 和本机绝对路径 `cacheDirectory`。清单使用 `payload` 和 `signature`。签名输入为 `DPA-AGENT-UPDATE-V1\0` 后接解码出的原始 JSON 字节，签名编码与挑战相同。清单字段见 `src/updates.rs` 的 `ReleaseManifest`。

服务每日检查一次。下载只允许 HTTPS，最低 TLS 1.2，禁止重定向。程序校验清单签名、时间、版本、目标系统和架构、协议范围、安装包大小与 SHA-256。禁止降级或重复安装当前版本。只有本机显式执行安装命令后才会打开安装器。下载和启动安装器成功后仍需检查实际安装结果。

| HTTP 状态 | 处理 |
| --- | --- |
| 400 / 401 | 字段、时效、接收公钥指纹或签名错误。核对服务端协议与部署公钥。 |
| 403 | 来源不符、主机头异常或用户取消。 |
| 409 | 挑战已消费，向服务端申请新挑战。 |
| 413 / 415 / 422 | 请求过大、类型错误、缺失字段、重复字段或未知字段。 |
| 429 | 触发限频、签名忙或防重放缓存已满。 |
| 502 / 503 | 更新服务异常、配置缺失、密钥不可用、硬件缺失、确认或加密失败。不得绕过授权。 |

## 8. 验收边界

自动化检查覆盖挑战验签、时效、重放、加密往返、密文和硬件字段篡改、错误公钥、证书有效期、明文拒绝、来源限制、固件解析和更新清单。实体 Mac 检查使用临时 Secure Enclave 密钥，不触发用户绑定。仍需在目标系统验证实际安装升级卸载、浏览器证书信任、系统确认弹窗、双入口登录、跨浏览器、异机拒绝和系统重装恢复。仓库不包含生产服务端和发布服务。
