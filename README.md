# Device Proof Agent

供网页登录使用的本机设备证明服务，采用 [MIT 许可证](LICENSE)。Rust 负责协议、HTTPS 和升级，macOS 通过 Swift 调用 CryptoKit 与 IOKit，Windows 通过系统 API 调用 TPM 和网卡接口。

0.1.17 配合新版 NCC 登录页，内网 HTTP 登录只在原页显示验证进度。使用账号密码或确认扫码后，浏览器通过本机的无界面验证页接入设备服务。请在运行浏览器的电脑上安装或覆盖升级组件，旧组件无法处理内网登录页发起的页内验证。无需导入 IP 或端口表。

服务先核对站点和签名挑战，再用本机密钥签署硬件信息并加密。网页只转交加密结果。有效登录挑战可以在新电脑上初始化本机身份，账号绑定仍需用户在 NCC 确认并由服务端核验。设备码来自设备公钥摘要，网卡列表可以为空。使用同一设备密钥时，MAC 变化不改变设备码。系统重装丢失密钥时，新设备须按账号上限重新确认绑定。

## 安装

| 系统 | 安装包 | 运行方式与要求 |
| --- | --- | --- |
| macOS | `DeviceProofAgent-macos-latest.pkg` | macOS 11 起，Intel 和 Apple Silicon 通用，由系统 LaunchDaemon 启动。设备签名需要可用的 Secure Enclave。 |
| Windows | `DeviceProofAgent-windows-latest.exe` | 统一包自动选择 x64 或 x86，注册 `DeviceProofAgent` 系统服务。最低支持 Windows 7 SP1，需通用 C 运行库及 SHA-2 签名支持。 |

正式 Release 的安装包文件名采用固定的 `-latest` 后缀，版本号仍保留在 Release 标签、标题和安装包内部元数据中。

开发包可能使用测试签名，macOS 本地联调包的外层 PKG 可能未签名。分发前核对发布者、安装包签名及 SHA-256。正式 macOS 发布还需 Developer ID 签名和公证。安装包发布身份和设备签名身份分别管理。

## 新装和覆盖升级

直接运行与操作系统匹配的安装包，按系统提示完成安装授权。保留原安装，升级期间组件会短暂重启。

- 新装自动生成一份 `config.json`，启用 `window.signedIntranet`。标准 NCC 登录路径和本地开发路径都可使用。内网 HTTP 不用登记 IP 或端口。新装不会默认信任任何 HTTPS 来源。
- 升级旧窗口版先核验原配对关系，保留环境名、原有 HTTPS 入口和登录路径，移除固定 HTTP 入口、端口列表及内置公钥的重复副本。服务仍使用原设备密钥。若发现配置损坏或配对不匹配，停止升级并保留原配置。
- 安装器先暂存新配置，再替换生效文件。服务启动并通过自检后，删除安装器创建的旧程序和配置备份。重复覆盖不会追加新配置项。遇到启动失败时恢复原程序和配置。遇到中断或恢复失败时保留必要的恢复文件供排查。
- macOS 将配置保存在 `/Library/Application Support/Device Proof Agent/config.json`，Windows 保存在服务安装目录。设备密钥由系统保管，配置不包含设备私钥。升级无需清理钥匙串、删除设备绑定或卸载原服务。
- macOS 安装器先停止旧服务，保留原设备密钥及其访问控制列表（ACL）。新服务在接受请求前，用原设备密钥完成一次签名和验签。首次安装没有设备密钥时，仍由有效登录挑战触发创建。
- 新服务禁用交互后读取原条目。若系统要求交互，安装器核验公司签名、程序标识和授权路径后，最多迁移一次该条目的读取 ACL。若系统仅返回授权失败（`-25293` 或 `-2147416032`），还须确认受信任应用列表确实为空，已有授权不会被此分支覆盖。系统钥匙串可能单独要求确认。迁移后由同一服务进程重新读取、签名和验签。正常读取、硬件签名失败及失败回滚均不写 ACL。
- 迁移或自检失败时，安装器停止服务并恢复原程序和配置。已经迁移给公司签名程序的授权会保留。请勿删除原钥匙串条目，换钥会改变设备 ID。
- NCC 登录接口也需要启用相同配对公钥对应的动态签名策略。客户端安装成功后还需验证实际网页入口及业务登录。

macOS 窗口版安装完成后执行 `"/Library/Application Support/Device Proof Agent/bin/device-proof-agent" --check-running`。输出的 `service_pid` 对应当前系统服务，`installation_key=verified` 表示该进程在本次安装中已用原条目签署随机挑战并通过公钥验签。新装无密钥或服务已重启时显示 `not_checked`。它与实际业务请求后的 `deviceSigningReady` 分开记录。

独立诊断命令 `--check-existing-device-key` 只在调用者的安全会话内验证系统钥匙串已有条目，不创建密钥、不申请授权、不修改 ACL。该命令不接受待签名内容。它不能代替安装时系统服务的验签结果或 NCC 配对验证。

## 系统服务

安装、维护和卸载由管理员操作。程序不提供自启开关。Windows 使用 `DeviceProofAgent` 服务和专用虚拟账户，普通用户保留查询权限。macOS 使用 `system/org.deviceproof.agent`，文件归 `root:wheel`。在受管 Mac 上通过 MDM 下发 [后台项目管理模板](packaging/macos/ManagedLoginItem.mobileconfig)。单独安装 PKG 无法保证所有版本的系统设置开关都被锁定。

组件只监听 `127.0.0.1:47322`。内网 HTTP 登录页在原地址通过 `/bridge` 和专用消息通道发起检查。使用堡垒机转发时，签名包含浏览器地址栏中的站点和端口。使用远程桌面时，组件须安装在实际运行浏览器的系统上，验证该系统的设备身份。运行安装目录中的 `device-proof-agent --check-running` 可检查系统服务版本和能力，业务验收还要核对登录结果和服务端绑定。独立开发模式可在运行时用 `DPA_NATIVE_PROFILE` 传入窗口配置并执行 `--development-window`。它在 Mac 用户钥匙串使用专用测试身份，无法代替系统服务完成旧账号的设备验证。

Windows 8 及以上优先使用 TPM 2.0。仅 Windows 7 SP1 和系统明确报告无 TPM 的设备使用软件 CNG 密钥，需要服务端显式接受 `windows_legacy_cng`。查询异常不会自动切换到软件密钥。已有密钥沿用原算法。版本和密钥来源字段不能独立证明硬件真实性。旧版按用户安装的密钥不可直接转交系统服务，发现旧版用户自启时安装会停止，需先核对迁移和恢复方式。

### 本机日志

安装程序和系统服务共用按天生成的 JSON 行日志。管理员排查时按故障发生时的本机日期查找文件。

| 系统 | 默认日志文件 |
| --- | --- |
| macOS | `/Library/Logs/DeviceProofAgent/agent-YYYY-MM-DD.log` |
| Windows | `C:\Program Files\Device Proof Agent\Logs\agent-YYYY-MM-DD.log` |

Windows 实际位置跟随安装目录。每天第一条事件创建当日文件，同一天重启或覆盖安装继续追加。保留当天和之前 29 个自然日。服务空闲时每分钟检查日期，停机后在下次写日志时补清。卸载后保留已有日志，旧版 macOS 的 `agent.log` 不再写入，也不参与自动清理。

先查 `operation`、`result` 和 `code`。例如 `config.prepare / staged` 表示已生成待启用的配置，`install / registration_failed` 表示服务注册失败，`window.bind / address_in_use` 表示窗口端口已被占用。无 TPM 时，`tpm / absent_using_cng` 表示系统已明确报告无 TPM 并选用软件密钥。设备证明成功只表示本地处理完成，登录是否获准以 NCC 为准。

日志只记录时间、版本、系统、进程号、预定义操作与结果码，部分事件包含耗时和系统错误号。账号、站点地址、路径、设备标识、MAC 地址、序列号、密钥、令牌、签名及请求响应正文均不写入。安装包在程序能运行前就被系统拦截时，请查看 macOS 的 `/var/log/install.log` 或 Windows 的安装提示及系统事件。

## 从 release 分支自动发布

推送到 `release` 会触发 [正式发布工作流](.github/workflows/release.yml)。开发分支和 PR 不触发发布。发新版时先修改 `Cargo.toml` 的数字版本并更新 `Cargo.lock`，确认改动和测试后推送 `release`。可以在 GitHub Desktop 上完成推送。不要在发布提交里使用 `[skip ci]`。

- 新版由私有签名工作流在 GitHub 托管 Mac 上编译当前 `release` 提交，专用 Mac 使用公司 Developer ID Application 和 Installer 身份签名，提交 Apple 公证并装订票据。公开工作流按调度返回的运行 ID 下载同一提交的 PKG，核对公司 Team ID、双架构、可信时间戳、公证票据和 Gatekeeper。任何一步失败都会停止发布。
- Windows x64 和 x86 子安装器、统一 EXE 及两份 NCC 下载清单继续使用原固定发布身份。macOS 的 SHA-256 和清单基于装订后的最终 PKG 生成，两个 macOS 公开证书直接从包中提取。
- 工作流检查双架构、证书、两个清单的签名、文件名、版本、大小和 SHA-256，在隔离的 Mac 上启动包内服务，再用同一份 EXE 在 Windows Server 2022 和 2025 上测试新装、覆盖、重启、日志与卸载。全部通过后发布 GitHub Release 并回读附件。
- GitHub Packages 保存相同的 9 个公开文件，包括两个安装包、两个 SHA-256、两个签名清单和三份公开证书。通过 `oras pull ghcr.io/yadasu-36/device-proof-agent:latest` 下载。带 v 的版本号、纯版本号和 `latest` 指向同一摘要。
- 已有版本只允许同步当前最新正式版。构建输入必须与版本标签一致。同版本推送只验证现有附件，手动取消勾选 `verify_build` 后才会尝试补同步 Packages。工作流拒绝覆盖内容不同的版本或把 `latest` 回退到旧版。

### 首次配置 GitHub Actions 签名

在原签名 Mac 上用具有仓库管理权限的 GitHub CLI 登录，运行 `python3 -B .github/release/signing.py configure`。这一步读取钥匙串中已有的发布身份，先与 `packaging/publisher.pem` 核对，再由 GitHub CLI 通过标准输入加密写入 `device-proof-release` 环境的 `DPA_PUBLISHER_KEY_B64` 和 `DPA_PUBLISHER_PASSWORD`。环境只允许 `release` 分支部署。限制能够推送和合并到该分支的人员，并审查所有签名、构建和工作流改动。勿将签名材料复制到文件、命令行参数或聊天。

跨仓库调度使用环境 Secret `DPA_SIGNER_ACTIONS_TOKEN`。细粒度令牌只授权私有签名仓库的 Actions 读写及默认的 Metadata 只读。轮换时通过 GitHub CLI 的隐藏输入更新同一环境，避免在命令行中传递令牌。私有仓库只允许签名管理员写入。专用 Runner 仅注册到私有仓库，保持登录、联网和钥匙串可用。Apple 证书私钥和 `dpa-notary` 公证凭据只配置在签名机上。

配置后在 Actions 中选择 **Release Device Proof Agent**，选择 `release` 分支并勾选 `verify_build`，即可演练完整构建、真实 Apple 公证与安装验证，不修改 Git 标签、Release 或 Packages。托管 Mac 验证首次安装和重新安装，已绑定设备的钥匙串访问需在实体 Mac 上单独验收。

## 无扩展窗口版构建

通用安装包仅选择窗口服务模式。构建时不需要连接业务系统或提供环境配置。macOS 默认只生成一个通用包。Windows 原生构建使用 `packaging/windows/build-package.ps1`，无需传入 `-Configuration`。

```sh
unset DPA_PACKAGE_CONFIG DPA_NATIVE_PROFILE
export DPA_OUTPUT_DIR="$PWD/dist/v0.1.17"
bash packaging/macos/build-package.sh
python3 packaging/sign-package.py windows --arch all
```

请为每个版本使用单独的输出目录。保留旧命令传入窗口版配置时，构建脚本只校验配置。旧扩展和 HTTPS 直连的专用构建仍携带各自的部署文件，须与通用安装包分开存放。

### 固定发布公钥和 NCC 升级

`packaging/publisher.pem` 保存发布者公开证书。本地发布身份保存在签名机当前用户的 macOS 钥匙串。云端签名使用上述受限 GitHub Actions 环境。安装包不能恢复私钥。首次建立独立发布身份才运行 `python3 -B packaging/publisher.py initialize`。仓库已有公开证书时禁止重复初始化。密钥丢失或不匹配会终止签名。使用受控方式备份钥匙串，迁移签名机时先恢复原身份，并核对公钥指纹。

固定的 RSA-3072 发布密钥用于 Windows 的 x64 和 x86 子安装器、服务程序、卸载程序与统一 EXE，也用于 NCC 下载清单。macOS 本地自签测试包可使用该身份。正式发布分别核对 Developer ID 签名、Apple 公证与下载清单签名。未签名的本地调试包不会生成下载清单。

每次正式更换文件都要递增版本号。打包脚本对最终文件计算 SHA-256，并在同一目录生成 `DeviceProofAgent-macos.json` 与 `DeviceProofAgent-windows.json`。签名覆盖专用用途前缀、系统、版本、文件名、字节数和 SHA-256。NCC 用固化的公钥验签，公钥不从下载目录获取。发布者密钥与登录密码加密、挑战签名、设备签名和自动更新协议的密钥相互独立。仅轮换发布公钥时才需要重新分发登录页的信任配置。

在配套 NCC 的前端源码目录，首次使用 `node config/deviceDistribution.js "$DPA_OUTPUT_DIR" 0.1.17 "$STAGE" --profile-dir "$PUBLIC_DIR" --build`。后续在已有受控暂存目录执行 `node config/deviceDistribution.js "$DPA_OUTPUT_DIR" --refresh "$STAGE"`，先分发对应版本的安装包，最后替换 `uap/public/DeviceProofAgent/DeviceProofAgent-downloads.json`。不需要重新构建登录页。仅发布一个系统时，输入目录只放该平台的安装包及签名清单。

### NCC 网页构建用的公开配置

此文件供网页打包和管理员校验使用，终端安装时自动生成本地配置。部署输入包含 `environment`、`allowedOrigins`、`loginPaths` 及可选的 `signedIntranet` 或旧版 `privateHttpPorts`。可以用旧版 `window.json` 作输入。生成器只导出这些站点设置，不复制公钥。升级时，旧文件里已有的任一公钥与内置值不符都会拒绝启用。每个环境使用独立目录，文件不得写入公开构建产物目录。

```sh
python3 -B browser/window.py "$DEPLOYMENT_JSON" "$PROFILE_DIR/window.json"
(cd "$PROFILE_DIR" && shasum -a 256 window.json > window.json.sha256)
```

窗口版统一连接本机 `127.0.0.1:47322`。`window.signedIntranet: true` 启用后，内网 HTTP 不需要预先登记网页 IP 或网页端口。`allowedOrigins` 可为空，或仅列出原有的精确 HTTPS 来源。`loginPaths` 仍须包含完整登录路径。组件使用浏览器实际提供的来源、路径及本次上下文核验 NCC 签名。默认 HTTP 端口在来源里省略，自定义端口自动参与签名。更换网段或外部端口不需要重装。

### 配对公钥与轮换

通用窗口版读取内置的 [加密公钥文件](packaging/window-pairing.bin)。三把公钥分别用于验证服务端挑战签名、加密设备证明和配对登录加密。服务启动时在内存中还原并校验公钥，之后复用已解析的配置。外部环境配置不能指定其他密钥。只有使用同一组配对公钥的服务端才能共用这个包。

离线加密避免公钥以明文出现在包内。程序本身具备还原能力，不能用此方法保存私钥、口令或令牌。发布时还需验证安装包签名。设备证明通过原有 HPKE 协议单独加密，接收端只需要配对私钥及原登录挑战，无需读取安装包内的公钥文件。

更换配对关系时，从可信渠道取得三把公钥，使用旧版公钥配置或含 `challengePublicKey`、`proofEncryptionPublicKey`、`loginPublicKey` 的 JSON。以下命令只生成候选文件，不覆盖现有配对。

```sh
cargo run --locked --example seal-pairing -- "$PUBLIC_KEYS_JSON" "$PROFILE_DIR/window-pairing.bin"
```

由部署负责人单独核对输出的公钥组 SHA-256，确认角色和接收方后再替换 `packaging/window-pairing.bin` 和 `src/native.rs` 的 `APPROVED_PAIRING_SHA256`，重新构建并签名。轮换前需要协调服务端和仍保存旧公钥的终端。更换主机或端口不需要重建公钥文件。

## 兼容已有扩展部署

`browser/offline.py` 从公开部署配置生成 `native.json`、签名 CRX3、更新清单及企业策略片段。配置包含 `environment`、`allowedOrigins`、`loginPaths`、`manifestKey`、`extensionIds`、`challengePublicKey` 和 `proofEncryptionPublicKey`。HTTP 入口另需 `loginPublicKey`。仅登记实际站点和精确登录路径。

签名机需要 JDK 和 Python 3。`EXTENSION_KEYSTORE` 指向独立 JCEKS 文件，其中 `extension` 为 RSA 签名密钥别名。使用控制台输入口令或从凭据管理器经标准输入提供。密钥库只用于构建，随包分发的配置仅含公钥。`manifestKey` 是这个密钥的 SPKI 公钥经标准 Base64 编码的结果，`extensionIds` 只包含由该公钥计算的一个 ID。升级时保留签名密钥并递增版本号。

- 安装器在系统服务的 `Browser` 子目录放置 `extension.crx`、`updates.xml` 和核对用的 `extension.zip`。本地更新无需单独搭建站点。内网模式拒绝同时配置其他扩展来源。
- IT 按系统选择 `macos-policy.json` 或 `windows-policy.json`，将其中的扩展条目分别合入受管 Chrome 和 Edge 的 `ExtensionSettings`。`normal_installed` 允许用户禁用，`override_update_url` 保持从本机更新。安装包不写入企业策略。非受管电脑无法保证扩展自动启用。
- Windows 默认按 `C:\Program Files` 生成本地清单和策略地址。如目标计算机的系统程序目录不同，构建时追加 `--windows-program-files 'D:\Program Files'`。更新时核对本地文件路径、扩展 ID、版本和实际连接。卸载时由管理端撤回本扩展的策略。

```sh
python3 -B browser/offline.py "$DEPLOYMENT_JSON" "$EXTENSION_KEYSTORE" "$BUNDLE"
export DPA_PACKAGE_CONFIG="$BUNDLE/native.json"
bash packaging/macos/build-package.sh
python3 packaging/sign-package.py windows --arch all
```

上述命令用于自签测试。正式 macOS 包另设 `DPA_RELEASE=1`、`DPA_SIGNING_IDENTITY`、`DPA_INSTALLER_IDENTITY` 和 `DPA_NOTARY_PROFILE`。正式 Windows 包使用 `packaging/windows/build-package.ps1` 的 `-Release`、`-TimestampUrl`、`-Configuration`、`-CertificateThumbprint` 和 `-Architecture`。通过签名、时间戳及公证验证后再分发。每次升级都需复核原设备身份和重启后服务状态。

## 旧版 HTTPS 直连

1. 仅旧版直连部署需要 `https://127.0.0.1:47321` 和本机专属 `loopback.cer`。安装后按目标浏览器分别确认系统信任。macOS 授权中断时打开应用程序里的 Device Proof Agent Setup 继续。
2. 构建前提供 `allowedOrigins`、`challengePublicKey` 和 `proofEncryptionPublicKey`。公钥必须是不同的 P-256 X.509 SPKI DER，使用无填充 Base64URL。只配置精确 HTTPS 来源。空模板不能打包。
3. 使用 `--config <配置路径> --check-config` 检查配置，`--config <配置路径> --check-service <证书路径>` 验证默认信任、运行版本及每个站点的响应。
4. 部署时可从配置内的网页来源访问 `/v1/health` 和 `/v1/device/capabilities`。首次使用时 `deviceSigningReady` 为 `false`，登录页不能用它阻止首次绑定。要做到登录过程无额外操作，部署时需提前完成本机证书信任及浏览器要求的本地网络权限配置。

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

macOS 可通过 `DPA_INSTALLER_IDENTITY` 指定安装器身份，默认测试签名依赖 `DPA_RCODESIGN` 或 `target/signing-tools/bin/rcodesign`。交叉构建 Windows 需要 MinGW、NSIS、OpenSSL 3 和 `osslsigncode`。以上两个打包命令默认输出到 `dist`，可用 `DPA_OUTPUT_DIR` 指定单独的版本目录，保留前一版的公开证书。已固定发布身份，构建机必须能访问匹配的签名密钥。Windows 原生构建运行 `packaging/windows/build-package.ps1`。

开发时可用 `DPA_ALLOWED_ORIGINS`、`DPA_CHALLENGE_PUBLIC_KEY`、`DPA_PROOF_ENCRYPTION_PUBLIC_KEY` 代替配置文件。先执行 `cargo run --locked -- --init-tls loopback.cer`，再执行 `cargo run --locked`。开发身份清理用 `cargo run --locked -- --remove-tls`，另行移除导出的文件和已登记的信任。

[查看通信协议、绑定恢复流程与验证边界](docs/daemon-architecture.md)
