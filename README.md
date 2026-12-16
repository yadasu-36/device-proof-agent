# Device Proof Agent

供网页登录使用的本机设备证明服务，采用 [MIT 许可证](LICENSE)。Rust 负责协议、HTTPS 和升级，macOS 通过 Swift 调用 CryptoKit 与 IOKit，Windows 通过系统 API 调用 TPM 和网卡接口。

## Windows v0.1.9

从 [Windows 发布页](https://github.com/yadasu-36/device-proof-agent/releases/tag/v0.1.9) 下载 `DeviceProofAgent-0.1.9-windows.exe` 和对应的 SHA-256 校验文件。安装包自动选择 x64 或 x86，不支持 ARM64。最低支持 Windows 7 SP1，需要通用 C 运行库和 SHA-2 签名支持。请以管理员身份安装，静默安装可传入 `/S`。安装完成后可用 `sc.exe query DeviceProofAgent` 查看服务状态，在安装目录运行 `device-proof-agent.exe --check-running` 检查服务。无需浏览器扩展。

统一安装包和内部组件均使用自签名测试证书。外层 EXE 对应 `DeviceProofAgent-windows-bundle-Installer.cer`，内置安装器、服务程序和卸载程序对应 `DeviceProofAgent-windows-Installer.cer`。请用统一包对应的 SHA-256 校验下载文件。

Windows 8 及以上优先使用 TPM 2.0。系统明确报告找不到 TPM 时，服务使用 Windows 自带的软件 CNG 密钥，无需安装额外组件。Windows 7 SP1 沿用软件 CNG。服务端必须明确允许 `windows_legacy_cng` 才能接受软件密钥签名。TPM 查询异常、模拟器和 TPM 1.2 不会触发自动切换。若已绑定的设备改用另一种密钥，需按服务端的设备恢复流程处理。

此包内置配对公钥，供配套服务端联调。支持本机回环 HTTP 入口和内网 IPv4 的 HTTP 端口 `8012`、`19080`，站点须通过签名验证。固定站点列表为空，原有固定 HTTPS 入口不可用。已有固定站点配置的安装不能直接覆盖升级，请保留原配置和设备身份，先核对迁移方案。

构建窗口版时，先用 `python3 -B browser/window.py deployment.json window.json` 生成公开配置。仅使用动态内网地址时将 `allowedOrigins` 设为空数组，指定 `privateHttpPorts`、登录路径和配对公钥。按顺序执行以下命令，第二步校验并原样封装两个已签名安装器。

```sh
DPA_PACKAGE_CONFIG="$PWD/window.json" python3 packaging/sign-package.py windows --arch all
DPA_OUTPUT_DIR="$PWD/dist/universal" python3 packaging/sign-package.py windows-bundle "$PWD/dist"
```

## v0.1.0 旧版 HTTPS 直连说明

下文仅适用于 [v0.1.0 的源码与安装包](https://github.com/yadasu-36/device-proof-agent/releases/tag/v0.1.0)。

网页把服务端签名的短期挑战交给 `https://127.0.0.1:47321`。程序先验签，再用设备密钥签署挑战和硬件信息，最后用服务端专用公钥加密。网页只转交密文，无法从响应读取明文序列号、UUID 或 MAC。首次绑定和恢复需要本机确认。

## 安装

| 系统 | 安装包 | 运行方式与要求 |
| --- | --- | --- |
| macOS | `dist/DeviceProofAgent-0.1.0-macos-universal2.pkg` | Intel 和 Apple Silicon 通用，安装到 `/Library/Application Support/Device Proof Agent`，由 LaunchDaemon 启动。设备签名需要可用的 Secure Enclave。 |
| Windows | `dist/DeviceProofAgent-0.1.0-windows-x64.exe` | x64，安装到 `%LOCALAPPDATA%\Programs\Device Proof Agent`，按当前用户启动。设备签名需要支持 P-256 的 TPM 2.0。 |

这些是自签名测试包。先从可信渠道核对发布证书指纹和安装包 SHA-256。系统可能提示发布者不受信任。安装包签名证书、本机 HTTPS 证书、设备签名公钥、服务端挑战公钥、证明加密公钥、升级清单公钥分别管理。不要把发布证书当作本机 HTTPS 证书。

## 配置与启用

1. 安装会生成本机 TLS 凭据及公开的 `loopback.cer`。浏览器需通过受管策略或经核验的本机证书信任配置接受这张证书。程序不会静默修改系统根信任。按实际使用的浏览器逐一验证。
2. 在安装目录的 `config.json` 中填写 `allowedOrigins`、`challengePublicKey` 和 `proofEncryptionPublicKey`。默认模板留空，未配置时服务不会启动。公钥必须是不同的 P-256 X.509 SPKI DER，使用无填充 Base64URL。仅配置精确的 HTTPS 来源，例如 `https://login.example.test`，不要带末尾斜杠。
3. 用安装目录下的程序执行 `--config <配置路径> --check-config`，成功后重新运行同一安装包以登记启动项。覆盖安装保留已配置的 `config.json`。如需预配置安装包，macOS 构建前设置 `DPA_PACKAGE_CONFIG`，Windows 原生构建使用 `-Configuration`。
4. 通过配置内的网页来源访问 `/v1/health` 和 `/v1/device/capabilities`。浏览器可能还需要本地网络访问授权。首次使用时 `deviceSigningReady` 为 `false`，最近一次成功完成签名和加密后才变为 `true`。

首次部署和恢复需要配套的服务端。设备签名证明本机密钥参与签署，仍需服务端独立核验硬件来源、账号绑定、事务时效和一次性消费。当前未接入远程硬件证明，`productionReady` 固定为 `false`。

## 维护

- 在相同运行身份下执行 `--init-tls <loopback.cer 路径>` 可重新导出当前公开证书。证书有效期 365 天，临近到期时停服务，核对原证书并加 `--renew-tls` 生成新证书。重新核验指纹、部署信任、重启服务，按原指纹撤销旧信任。签名密钥保持不变。
- 可选 `updates` 配置启用每日清单检查。使用 `--config <配置路径> --check-updates` 检查，使用 `--config <配置路径> --install-update` 验签并打开安装器。网页不能启动安装。完成安装后重新查询版本。
- macOS 运行安装目录的 `Uninstall Device Proof Agent.command`。Windows 通过系统已安装应用或 `Uninstall.exe` 卸载。卸载移除启动项、程序、配置、回环 TLS 凭据及导出的证书，保留设备签名身份以供同机重装。部署方另外撤销手动或策略登记的证书信任。服务端解绑与本地卸载分开处理。

## 构建与检查

需要 Rust 2024 工具链。macOS 需要 Xcode、Swift、两个 macOS Rust 目标及签名身份。Windows 原生构建需要 MSVC、Windows SDK 和 NSIS 3。

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked enclave_reopens -- --ignored
```

最后一条仅在具备安全硬件的 Mac 上运行。临时密钥仅用于本机自检，不会绑定账号或打印硬件标识。

```sh
python3 packaging/macos/create-signing-identity.py --certificate dist/DeviceProofAgent-macOS-Publisher.cer
bash packaging/macos/build-package.sh
python3 packaging/sign-package.py windows
```

macOS 可通过 `DPA_INSTALLER_IDENTITY` 指定安装器身份，默认测试签名依赖 `DPA_RCODESIGN` 或 `target/signing-tools/bin/rcodesign`。交叉构建 Windows 需要 MinGW、NSIS、OpenSSL 3 和 `osslsigncode`。测试打包会生成新的临时发布身份，正式升级应配置稳定的发布身份。Windows 原生构建运行 `packaging/windows/build-package.ps1`。

开发时可用 `DPA_ALLOWED_ORIGINS`、`DPA_CHALLENGE_PUBLIC_KEY`、`DPA_PROOF_ENCRYPTION_PUBLIC_KEY` 代替配置文件。先执行 `cargo run --locked -- --init-tls loopback.cer`，再执行 `cargo run --locked`。开发身份清理用 `cargo run --locked -- --remove-tls`，另行移除导出的文件和已登记的信任。

[查看通信协议、绑定恢复流程与验证边界](docs/daemon-architecture.md)
