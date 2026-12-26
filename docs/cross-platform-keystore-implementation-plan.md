# 跨平台设备密钥安装实现清单

## 当前 macOS 实现与验收

1. `preinstall`在写入安装包文件前停服并调用`device-key-access`清除旧授权。检查同版本、同签名、开发包转正式包和卸载后重装。
2. `managed-postinstall`和`postinstall`通过`device-access.sh`核对旧授权已清空，随后调用新程序进行交互授权和非交互签名验签。仅确认无密钥时允许走首次登录初始化流程。
3. 核对拒绝授权、超时、钥匙串不可用、密钥消失、临时授权、服务自检失败时均返回失败。解绑后不恢复旧授权或启动旧服务。重新运行安装包应再次要求授权。
4. 在已绑定的测试 Mac 上核对重装前后设备公钥一致，重启服务后仍可签名，并通过 NCC 登录验收。Windows 的 CNG 工作计划单独保留。

> 以下为早期设计草案。涉及 macOS 的多策略选择、按签名继承授权和恢复旧授权的步骤已废止，以本页开头和现行安装脚本为准。

## 1. 文档定位

本文把 [跨平台设备密钥存储安装设计](cross-platform-keystore-install-design.md) 拆成具体实现任务。当前只完成清单和验收定义，不修改 Rust、Swift、Shell、NSIS 和 PowerShell 实现。

实现目标是让 macOS 和 Windows 的覆盖安装具备以下能力：

- 同一设备身份跨正式版本复用
- 安装失败时恢复上一个成功版本
- 显式回退到多个已保留版本
- 安装中断后根据事务日志恢复
- Keychain ACL 和 Windows CNG 使用各自正确的处理方式
- 安装成功必须经过真实设备密钥读取、签名和本地验签
- 不删除、导出或重建已有设备私钥

## 2. 当前实现基线

| 区域 | 当前文件 | 当前状态 |
| --- | --- | --- |
| macOS 设备密钥 | `src/platform/macos.rs` | 通过 Keychain 读取 Secure Enclave 封装数据，尚无 ACL 迁移 |
| Windows 设备密钥 | `src/platform/windows.rs` | 通过 CNG Provider 和固定密钥名打开 TPM 或软件密钥 |
| 共同自检 | `src/installation.rs` | 校验服务、证书、协议和能力，尚无安装专用真实设备签名验签入口 |
| macOS 安装 | `packaging/macos/preinstall`、`postinstall`、`managed-postinstall` | 有单次文件和 TLS 回滚，尚无版本化事务日志 |
| macOS 辅助程序 | `packaging/macos/Setup.swift` | 处理本机 TLS 信任，尚无设备密钥 ACL helper |
| Windows 安装 | `packaging/windows/installer.nsi` | 有服务、文件和 TLS 回滚，尚无多版本回退记录 |
| Windows 服务 | `src/service.rs` | 处理本机 TLS 证书信任，不能承载设备 CNG 迁移逻辑 |
| 包构建 | `packaging/macos/build-package.sh`、`packaging/windows/build-package.ps1` | 生成签名包，尚无统一安装策略元数据 |

## 3. 实现边界

### 3.1 允许的变化

- 增加安装事务 journal 和版本记录
- 增加 macOS 一次性 ACL helper
- 增加设备密钥真实自检命令
- 增加 macOS ACL 迁移、解绑和恢复编排
- 增加 Windows CNG Provider、密钥名、服务 SID 和保护模式校验
- 增加显式版本回退入口
- 增加安装中断恢复逻辑

### 3.2 固定不变的内容

- macOS `org.deviceproof.agent.signing`
- macOS `enclave-v1`
- Windows TPM 密钥名 `org.deviceproof.agent.signing.v1`
- Windows 软件 CNG 密钥名 `org.deviceproof.agent.legacy.v1`
- Windows 系统服务账户 `NT SERVICE\\DeviceProofAgent`
- 设备私钥不导出、不复制、不通过安装包传输
- 正式包签名不会自动触发错误的密钥重建
- 方向一和方向二不串联执行

## 4. 公共安装事务改动

### 4.1 新增 `src/install_state.rs`

负责跨平台的事务状态、版本记录和摘要校验。该模块不直接操作 Keychain 或 CNG，只负责受保护的安装状态文件。

#### 需要实现的内容

- `InstallJournal`
- `ReleaseRecord`
- 事务阶段枚举
- 原子写入临时文件并 rename 提交
- journal 读取和字段完整性校验
- 版本记录读取和摘要校验
- 当前版本指针读取
- 历史版本保留和清理
- 未完成事务检测
- 事务恢复动作的状态判定

#### journal 必须包含

```text
transactionId
sourceVersion            # 首次安装为 null
targetVersion
sourcePackageSha256     # 首次安装为 null
targetPackageSha256
installPolicy
stage
backupId                 # 首次安装为 null
devicePublicKeySha256    # 首次密钥自检前为 null
transportIdentitySha256  # 首次传输身份建立前为 null
protectionMode           # 首次平台探测前为 null
serviceAccount
startedAt
updatedAt
```

#### 验收点

- 任何阶段写入中断都不会产生半截 JSON
- journal 摘要不匹配时拒绝继续安装
- journal 能区分未提交事务和已提交事务
- 多个安装进程同时运行时，后启动的进程拒绝接管事务
- 恢复后 journal 进入明确的 `rolled_back` 或 `manual_recovery_required` 状态

### 4.2 修改 `src/installation.rs`

#### 需要实现的内容

- 增加统一安装自检入口
- 增加设备密钥真实自检调用
- 校验设备公钥摘要
- 校验保护模式
- 校验服务版本和包版本一致
- 校验服务端口、配置、TLS 证书和浏览器注册
- 返回机器可读的阶段错误码

#### 设备密钥自检顺序

1. 打开现有设备密钥
2. 读取公钥
3. 比较版本记录中的公钥摘要
4. 对固定消息签名
5. 使用同一公钥本地验签
6. 验证修改消息后签名失败

#### 验收点

- 只有 Keychain 或 CNG 条目存在时不能通过
- 只有服务端口存在时不能通过
- 签名失败时自检返回非零
- 公钥变化时自检返回身份不一致
- 自检失败时安装脚本不写成功 receipt

### 4.3 修改 `src/main.rs`

#### 需要实现的内容

增加受安装器调用的明确命令，命令不得开放任意密钥路径和任意回退文件路径。建议命令包括：

```text
--check-device-key
--check-install-state
--write-release-record
--recover-install
```

这些命令只读取安装目录中的受保护 manifest 和 journal，目标路径由平台固定计算。命令不能删除设备密钥，不能修改 Keychain ACL，不能修改 Windows CNG 安全描述符。

#### 验收点

- 命令参数不能指定任意 Keychain service 或 CNG key name
- 命令参数不能指定任意回退目录
- 服务正常运行路径不调用安装恢复逻辑
- 未完成事务存在时，普通启动和安装命令得到不同的明确错误码

### 4.4 新增安装包策略 manifest

新增文件：

```text
packaging/installer-manifest.schema.json
```

包构建脚本生成的 manifest 至少包含：

```text
platform
architecture
version
packageSha256
binarySha256
keystorePolicy
rollbackSupported
minimumRollbackVersion
configSchemaVersion
```

合法策略为：

```text
macos-acl-unbind
macos-signature-migration
windows-cng-reuse
```

策略必须由包构建阶段写入，并在安装开始时校验。安装器不能根据运行时错误自动更换策略。

#### 验收点

- manifest 缺失、字段错误或策略不合法时拒绝安装
- manifest 版本与包版本、二进制版本一致
- manifest 摘要与实际包摘要一致
- macOS 和 Windows 使用各自允许的策略集合

## 5. macOS 具体改动

### 5.1 新增 `packaging/macos/KeychainPolicy.swift`

这是安装期间使用的一次性 signed helper。它不注册 LaunchDaemon，不进入 Device Proof Agent 常驻进程树，安装阶段结束后不保留为可调用的特权组件。

#### 只提供以下操作

```text
inspect
snapshot
unbind
migrate
restore
```

#### 固定目标

```text
Keychain: System.keychain
service: org.deviceproof.agent.signing
account: enclave-v1
```

#### `unbind` 行为

- 校验目标条目属于 System Keychain
- 校验设备条目专用于 Device Proof Agent
- 校验目标 ACL 能表达为无 trusted application 的解绑策略
- 保存 ACL 快照
- 清空目标敏感访问的程序信任关系
- 不删除条目
- 不读取或输出设备密钥明文

#### `migrate` 行为

- 校验旧二进制和新二进制代码身份
- 为旧二进制和新二进制生成 trusted application 数据
- 定位唯一旧信任项
- 替换旧信任项为新信任项
- 保留 owner、操作授权、描述和其他合法信任项
- 写回后重新读取 ACL 验证结果

#### `restore` 行为

- 只接受本次事务生成的受保护 ACL 快照
- 校验快照版本、目标 service、account 和 ACL 摘要
- 恢复完整 ACL
- 返回恢复前后摘要

#### 验收点

- helper 拒绝任意 service、account 和 Keychain 路径
- helper 拒绝删除 Keychain 条目
- helper 拒绝导出设备密钥
- helper 拒绝同时执行 `unbind` 和 `migrate`
- 其他未确认归属的 trusted application 存在时停止
- ACL 写入失败时可以恢复写入前快照
- helper 完成后退出，系统中没有新增常驻服务

### 5.2 修改 `src/platform/macos.rs`

#### 需要实现的内容

- 增加现有设备密钥读取入口
- 返回设备公钥和封装数据摘要
- 增加固定消息签名自检
- 增加签名本地验签
- 将 Keychain 读取错误区分为缺失、拒绝、交互未完成和密钥损坏
- 保持现有 service、account 和开发窗口隔离逻辑

#### 验收点

- 读取同一封装数据得到同一设备公钥
- 旧 ACL 未授权时返回明确授权错误
- 正常授权后签名和验签成功
- 修改签名消息后验签失败
- 不能因为自检失败而创建新设备密钥

### 5.3 修改 `src/transport.rs`

#### 需要实现的内容

- 为当前 TLS 轮换增加事务状态摘要
- 将现有 `loopback-previous` 备份纳入 install journal
- 失败时恢复旧证书和旧凭据
- 成功后清理临时备份
- 不把 TLS 私钥明文写入版本目录

应用版本回退默认复用当前 TLS 身份。TLS 续期属于独立的凭据事务，只有在本次安装确实触发续期时才纳入本次回滚。

#### 验收点

- TLS 续期失败时恢复旧证书和凭据
- 应用版本回退不会误删当前有效 TLS 身份
- 证书和凭据不匹配时服务自检失败
- 版本目录中没有 TLS 私钥明文

### 5.4 修改 `packaging/macos/build-package.sh`

#### 需要实现的内容

- 生成并校验安装 manifest
- 根据发布类型写入 `macos-acl-unbind` 或 `macos-signature-migration`
- 编译 KeychainPolicy helper
- 对 helper 做 Developer ID 签名和严格校验
- 将 helper 放入 pkg scripts 临时目录
- 不把 helper 安装成常驻组件
- 对包内二进制、Setup.app、helper 统一记录摘要

#### 验收点

- 正式包包含合法 manifest
- helper 签名主体符合发布包
- helper 不出现在最终安装目录的常驻服务列表
- unsigned 本地包明确标记为本地测试包
- 构建失败时不生成看似可发布的回退包

### 5.5 修改 `packaging/macos/preinstall`

#### 需要实现的内容

- 建立或校验版本目录
- 检查未完成 journal
- 保存当前版本 manifest、配置、服务状态和浏览器注册
- 调用 helper 保存 ACL 快照
- 保存设备公钥、TLS 凭据摘要和保护模式
- 不复制设备密钥明文
- 不覆盖已有未完成回退材料

#### 验收点

- 已有未完成事务时拒绝新安装
- 当前版本所有回退材料生成成功后才允许覆盖文件
- ACL 快照失败时不停止旧服务，不改写新版本
- 目录权限和所有者符合要求

### 5.6 修改 `packaging/macos/postinstall`

#### 需要实现的内容

- 读取 manifest 和 install policy
- 写入 journal 阶段
- 停止旧服务
- 调用 `acl-unbind` 或 `signature-migration`
- 替换程序、配置和 LaunchDaemon
- 启动新服务
- 调用 `--check-device-key`
- 调用统一服务自检
- 生成 release record
- 提交成功后清理临时状态
- 失败时按 journal 恢复旧文件、ACL、TLS 和服务状态

#### 验收点

- `acl-unbind` 和 `signature-migration` 不会在同一次安装中同时执行
- ACL 操作成功但设备签名失败时可以完整回滚
- 服务启动成功但版本或公钥不匹配时可以完整回滚
- 成功 receipt 只在 release record 写入后产生
- 失败后旧服务可以恢复启动

### 5.7 修改 `packaging/macos/managed-postinstall`

#### 需要实现的内容

- 复用同一套 journal 和版本记录
- 保留现有浏览器注册回滚
- 将设备密钥自检加入 `--check-running` 之后的强校验
- 在窗口模式和扩展模式下使用同一套提交条件
- 失败时同时恢复浏览器注册、配置、服务和密钥状态

#### 验收点

- 窗口模式和扩展模式都生成一致的版本记录
- 浏览器注册成功不能掩盖设备密钥自检失败
- 任一注册文件失败时服务和 ACL 都能回滚

### 5.8 修改 `packaging/macos/Setup.swift`

#### 需要实现的内容

- 增加安装授权状态显示
- 展示目标版本、包摘要和设备密钥条目标识
- 不直接承担 ACL 解析
- 不直接导出设备密钥
- 通过一次性 helper 或安装器回传结果展示授权成功、拒绝和回滚

#### 验收点

- 用户拒绝授权后安装器返回非零并恢复旧安装
- Setup.app 不会把“服务正在运行”显示成“设备密钥已授权”
- 授权成功前不提交成功 receipt

### 5.9 修改 `packaging/macos/uninstall.command`

#### 需要实现的内容

- 卸载默认停止服务和清理程序版本目录
- 保留设备签名密钥和服务端设备绑定
- 清理 TLS 信任材料时遵守现有策略
- 有未完成 journal 时先进入恢复或阻断，不直接删除现场
- 提供显式的“删除设备身份”流程时再处理设备密钥

#### 验收点

- 普通卸载后设备密钥仍然存在
- 卸载不会误删未完成事务的恢复材料
- 卸载不会留下可运行的旧服务

## 6. Windows 具体改动

### 6.1 修改 `src/platform/windows.rs`

#### 需要实现的内容

- 返回当前 CNG Provider
- 返回持久化密钥名称
- 返回保护模式
- 返回服务 SID 或期望服务账户摘要
- 返回设备公钥摘要
- 增加固定消息签名和本地验签自检
- 检查密钥不可导出策略
- 区分 TPM 不存在、TPM 查询失败、Provider 错误和密钥缺失

#### 验收点

- TPM 2.0 使用 `org.deviceproof.agent.signing.v1`
- 软件 CNG 使用 `org.deviceproof.agent.legacy.v1`
- Provider 变化时安装失败，不创建替代密钥
- 服务账户变化时安装失败
- 密钥不存在时只允许首装创建，覆盖升级不得创建新密钥
- 固定消息签名和本地验签成功

### 6.2 修改 `packaging/windows/installer.nsi`

#### 需要实现的内容

- 读取并校验 Windows manifest
- 建立 `install-journal.json`
- 保存当前版本文件、配置、服务注册和目录 ACL
- 记录 CNG Provider、密钥名、服务 SID、保护模式和公钥摘要
- 停止旧服务
- 替换程序和配置
- 保持服务账户为 `NT SERVICE\\DeviceProofAgent`
- 启动服务并执行设备密钥真实自检
- 生成 release record
- 失败时恢复旧文件、配置、服务注册、目录 ACL 和 TLS 文件
- 增加显式目标版本回退入口

#### 验收点

- 正式包升级不删除 CNG 密钥
- 正式包降级不删除 CNG 密钥
- `ObjectName` 变化时安装阻断
- Provider 或密钥名变化时安装阻断
- 服务启动成功但设备签名失败时完整回滚
- 安装失败后 `DeviceProofAgent` 服务状态恢复为安装前状态
- 用户安装启动项存在时继续阻断系统服务安装

### 6.3 修改 `packaging/windows/build-package.ps1`

#### 需要实现的内容

- 生成 Windows manifest
- 写入 `windows-cng-reuse`
- 记录架构、版本、二进制摘要和回退范围
- 对安装器和二进制签名结果做构建时校验
- 为回退版本保留可验证包摘要

#### 验收点

- x64 和 x86 manifest 与实际包匹配
- 安装器和二进制签名校验都通过
- manifest 不允许指定 macOS ACL 策略
- 包摘要变化时发布流程失败

### 6.4 修改 `src/deployment.rs`

#### 需要实现的内容

- 将版本化配置路径和 journal 路径纳入受保护目录检查
- 保持当前配置只从管理员控制目录读取
- 继续拒绝符号链接和不受保护的安装路径
- 不把设备密钥材料放进配置目录

#### 验收点

- 版本目录不可被普通用户修改
- 配置、journal 和 manifest 的所有者和 ACL 正确
- 服务不能从用户可写目录加载版本和配置

### 6.5 保持 `src/service.rs` 的职责边界

`src/service.rs` 继续负责 Windows 本机 TLS 证书信任，不增加 CNG 设备密钥迁移逻辑。CNG 设备身份校验放在 `src/platform/windows.rs`，安装编排放在 `packaging/windows/installer.nsi`。

#### 验收点

- `--service-trust` 只处理 TLS 证书
- 不新增删除或重建 CNG 密钥的命令
- TLS 证书回滚和设备 CNG 密钥回滚分别记录结果

## 7. 版本回退具体改动

### 7.1 新增回退目录管理

在 `src/install_state.rs` 中实现版本目录操作，在两个安装器中调用：

```text
list-retained
verify-target
prepare-rollback
commit-rollback
discard-staging
```

回退目标只能来自版本记录，不接受用户任意输入路径作为目标。

### 7.2 macOS 回退文件

修改：

- `src/install_state.rs`
- `src/platform/macos.rs`
- `packaging/macos/KeychainPolicy.swift`
- `packaging/macos/postinstall`
- `packaging/macos/managed-postinstall`
- `packaging/macos/uninstall.command`

需要恢复：

- 目标二进制
- 目标配置
- 目标 LaunchDaemon
- 目标 ACL 快照或反向 trusted application 关系
- 本次事务涉及的 TLS 状态
- 浏览器注册

### 7.3 Windows 回退文件

修改：

- `src/install_state.rs`
- `src/platform/windows.rs`
- `packaging/windows/installer.nsi`
- `packaging/windows/build-package.ps1`
- `src/deployment.rs`

需要恢复：

- 目标二进制
- 目标配置
- 目标服务注册
- 目标目录 ACL
- 本次事务涉及的 TLS 文件和信任记录

不恢复：

- CNG 私钥文件
- CNG 私钥导出数据
- 另一种 Provider 的替代密钥

### 7.4 回退验收点

- 可以从当前版本回退到最近一个成功版本
- 可以跳过一个版本回退到更早保留版本
- 回退失败时恢复回退前版本
- 回退到目标版本后设备公钥不变
- macOS ACL 或 Windows CNG 状态与目标版本匹配
- 回退后的服务、配置、端口和 TLS 自检全部通过
- 回退完成后原当前版本仍然保留为新的回退点

## 8. 测试和验收任务

### 8.1 公共自动化测试

新增或修改：

- `tests/install_state.rs`
- `src/installation.rs` 单元测试
- `src/platform/macos.rs` 实体 Mac 测试
- `src/platform/windows.rs` 实体 Windows 测试

覆盖：

- journal 原子写入
- journal 损坏
- 摘要不匹配
- 重复安装锁
- 多版本保留和清理
- 回退目标不存在
- 回退中断恢复
- 设备公钥变化
- 保护模式变化
- 签名消息篡改

### 8.2 macOS 实机验收

必须在实体 Mac 上验证：

1. 首次正式包安装
2. 正式包升级到下一正式版本
3. 正式包回退到上一正式版本
4. 正式包跳过一个版本回退
5. 本地未签名包升级到正式包
6. 用户拒绝 ACL 重新授权
7. ACL 外部变化后升级
8. 服务启动失败后的自动恢复
9. 安装中途强制结束后的下次恢复
10. Secure Enclave 读取、签名和验签

### 8.3 Windows 实机验收

必须在实体 Windows 环境验证：

1. TPM 2.0 首次系统服务安装
2. TPM 2.0 正式包升级
3. TPM 2.0 正式包回退
4. 软件 CNG 首次安装
5. 软件 CNG 正式包升级和回退
6. TPM 不存在的精确回退路径
7. TPM 查询失败时阻断安装
8. Provider 变化时阻断安装
9. 用户安装存在时阻断系统服务安装
10. 服务启动失败后的文件、服务和 CNG 身份检查

### 8.4 包验收

每个平台至少验证：

- 包签名
- 二进制签名
- manifest 摘要
- 安装后版本记录
- 回退包摘要
- 安装失败没有成功 receipt
- 安装成功保留上一版本回退材料
- 卸载不会误删设备身份

## 9. 实现顺序和交付拆分

### 第 1 批，公共事务基础

- 新增 `src/install_state.rs`
- 新增 manifest schema
- 修改 `src/main.rs`
- 修改 `src/installation.rs`
- 增加 journal 和版本记录自动化测试

验收结果：可以在不接入 Keychain 和 CNG 改动的情况下，验证事务创建、提交、失败恢复和多版本保留。

### 第 2 批，macOS 密钥和安装

- 新增 `packaging/macos/KeychainPolicy.swift`
- 修改 `src/platform/macos.rs`
- 修改 `packaging/macos/build-package.sh`
- 修改 `packaging/macos/preinstall`
- 修改 `packaging/macos/postinstall`
- 修改 `packaging/macos/managed-postinstall`
- 修改 `packaging/macos/Setup.swift`
- 修改 `src/transport.rs`

验收结果：完成 macOS 首装、解绑、签名迁移、失败回滚和正式包降级。

### 第 3 批，Windows 密钥和安装

- 修改 `src/platform/windows.rs`
- 修改 `packaging/windows/installer.nsi`
- 修改 `packaging/windows/build-package.ps1`
- 修改 `src/deployment.rs`
- 保持 `src/service.rs` 的 TLS 职责不变

验收结果：完成 Windows CNG 复用、服务账户校验、保护模式阻断和正式版本回退。

### 第 4 批，多版本回退

- 接入 macOS ACL 版本快照
- 接入 Windows CNG 元数据记录
- 增加显式目标版本回退
- 增加安装中断恢复
- 增加历史版本清理保护

验收结果：当前版本、上一版本和更早保留版本可以分别回退，失败时恢复回退前版本。

### 第 5 批，实体平台故障验收

- 断电
- 强制结束安装器
- 服务无法启动
- ACL 外部变化
- Keychain 用户拒绝
- TPM 查询错误
- CNG Provider 变化
- 配置摘要变化
- 包签名不匹配

验收结果：每种失败都有明确状态，不能出现“安装器显示成功但设备密钥不可用”的结果。


## 9.1 第 2 批 macOS 实施前详细清单

本节是进入第 2 批代码实现前的执行清单。第 2 批只改 macOS 相关代码和 macOS 安装脚本，Windows 文件不改，当前也不生成或安装 pkg。

### 9.1.1 固定策略边界

每个安装包只能携带一个 `keystorePolicy`，安装运行时不得根据错误自动切换策略。

| 策略 | 适用场景 | 本事务允许做的事 | 本事务禁止做的事 |
| --- | --- | --- | --- |
| `macos-acl-unbind` | 本地未签名包升级到正式签名包 | 保存 ACL 快照，解除旧程序对同一设备密钥的程序信任限制，完成授权后验签 | 不迁移旧 trusted application，不删除或重建设备密钥 |
| `macos-signature-migration` | 正式包升级到下一正式包或回退到已保留正式包 | 保存 ACL 快照，把唯一旧程序信任项替换为目标版本程序信任项，完成验签 | 不执行 ACL 解绑，不把旧密钥导出到文件 |

两个策略都必须以同一设备身份为目标：

```text
Keychain: System.keychain
service: org.deviceproof.agent.signing
account: enclave-v1
```

同一事务内的顺序固定为：预检、备份和 ACL 快照、停止服务、替换文件、执行一个策略、启动服务、真实设备签名自检、TLS 和服务自检、写入 release record、提交事务。ACL 解绑和签名迁移不能串联。

### 9.1.2 文件改动与验收点

#### A. 设备密钥自检接口

**修改文件**

- `src/platform/macos.rs`
- `src/main.rs`
- `src/installation.rs`

**具体改动**

- `src/platform/macos.rs` 增加只读设备密钥自检接口，固定打开已有 Keychain 条目，不允许创建替代密钥。
- 自检返回设备公钥、封装数据摘要和固定测试消息的签名结果。
- 使用同一公钥做本地验签，并确认篡改测试消息后验签失败。
- 把 Keychain 错误分类为条目缺失、访问拒绝、用户授权未完成、数据损坏和系统不可用。
- `src/main.rs` 增加 `--check-device-key`，不接受 service、account、Keychain 路径、私钥路径或回退目录参数。
- `src/installation.rs` 把设备公钥摘要和真实签名验签加入安装自检，保留现有证书、端口、Origin、协议和服务版本检查。
- 只有设备密钥自检、TLS 自检和服务自检都通过时，才允许进入 `self-check-passed`。

**验收点**

- 只有 Keychain 条目存在不能通过，必须完成读取、签名和本地验签。
- 设备密钥缺失时返回明确错误，不创建新密钥。
- ACL 未授权时返回访问拒绝或授权未完成，不被服务端口健康状态掩盖。
- 设备公钥变化时返回身份不一致。
- 固定消息签名失败或篡改消息仍能验签时返回非零。
- 正式服务不会误用开发窗口的独立 Keychain service。

#### B. 一次性 Keychain ACL helper

**新增文件**

- `packaging/macos/KeychainPolicy.swift`

**具体改动**

- 只实现 `inspect`、`snapshot`、`unbind`、`migrate`、`restore` 五个操作。
- 固定目标 Keychain、service 和 account，拒绝外部传入替代目标。
- `snapshot` 保存 ACL 恢复所需的数据和摘要，不保存设备密钥明文。
- `unbind` 只处理目标设备条目的程序信任关系。
- `migrate` 只替换经过代码签名验证且唯一匹配的旧 trusted application。
- `restore` 只接受本次事务创建的受保护快照。
- helper 由 pkg 脚本在安装期间调用，执行结束后退出，不注册 LaunchDaemon，不安装到常驻目录。

**验收点**

- 任意 service、account、Keychain 路径或快照路径不符合固定事务目录时立即拒绝。
- helper 不能删除 Keychain 条目、导出 Secure Enclave 私钥或生成替代密钥。
- `unbind` 和 `migrate` 不能由同一次调用组合执行。
- 存在无法确认归属的其他 trusted application 时停止写入。
- ACL 写入失败可以用同一快照恢复，恢复前后摘要一致。
- helper 执行完毕后没有新增常驻进程、LaunchDaemon 或可调用的安装目录权限入口。

#### C. 包构建和 manifest

**修改文件**

- `packaging/macos/build-package.sh`
- `packaging/installer-manifest.schema.json` 仅在 schema 确有缺口时修改

**具体改动**

- 从发布参数生成唯一的 `macos-acl-unbind` 或 `macos-signature-migration` 策略。
- 编译 universal2 `KeychainPolicy.swift`，使用与正式 `device-proof-agent` 一致的签名主体签名并执行严格验证。
- 将 helper 放入 pkg scripts 临时区域，不放进最终安装目录。
- 为 pkg、主二进制、Setup.app 和 helper 记录 SHA-256 摘要。
- 构建阶段校验 manifest 策略、版本、架构、包摘要和二进制摘要一致。
- 构建失败时不输出可被误认成正式发布包的产物。

**验收点**

- helper 是 universal2，签名主体和主二进制符合预期。
- `codesign --verify --strict`、pkg 签名和 manifest 摘要校验通过。
- pkg scripts 内有 helper，最终安装目录没有常驻 ACL helper。
- `macos-acl-unbind` 与 `macos-signature-migration` 包的策略不会混写。
- 本地未签名包只能标记为本地测试包，不能标记为正式签名迁移包。

#### D. 安装事务脚本

**新增文件**

- `packaging/macos/install-transaction.sh`

**修改文件**

- `packaging/macos/preinstall`
- `packaging/macos/postinstall`
- `packaging/macos/managed-postinstall`

**具体改动**

- 把两个 postinstall 共有的 journal 阶段写入、失败回滚、ACL helper 调用、release record 提交和临时材料清理抽到共享脚本函数。
- `preinstall` 只做 manifest、路径、未完成事务、服务状态、版本材料和 ACL 快照预检，不停止旧服务，不改 ACL。
- `postinstall` 和 `managed-postinstall` 读取同一策略并执行同一事务阶段。
- `postinstall` 在 `macos-acl-unbind` 下启动授权流程，在 `macos-signature-migration` 下直接进入服务启动和自检。两个分支都必须调用 `--check-device-key`。
- 把现有 TLS 备份、配置、LaunchDaemon、浏览器注册和 ACL 快照纳入同一个回滚顺序。
- 删除当前“写入 `pending-authorization` 后返回成功”的成功路径。授权未完成必须失败并回滚，或停在明确的人工恢复状态，不能写成功 receipt。

**验收点**

- 未完成 journal 存在时新安装阻断，不能覆盖旧安装现场。
- ACL 快照失败时旧服务仍保持运行，安装未进入覆盖阶段。
- 每个事务只调用一个 ACL 策略，journal 中的策略与 manifest 一致。
- ACL 已写入但设备签名失败时，ACL、文件、配置、TLS 和服务状态都能恢复。
- 服务已启动但版本、公钥、证书或 Origin 不匹配时仍然回滚。
- `release record` 和成功 receipt 只在真实设备签名、TLS、服务自检全部通过后写入。
- `postinstall` 和 `managed-postinstall` 使用相同阶段名称、提交条件和恢复语义。

#### E. Setup.app 授权界面

**修改文件**

- `packaging/macos/Setup.swift`

**具体改动**

- 增加设备密钥授权状态展示，展示目标版本、包摘要、固定 service 和 account。
- Setup.app 只启动已签名的 `device-proof-agent --check-device-key`，不直接读取 Keychain，不解析 ACL，不导出密钥。
- 用户拒绝授权、授权超时或自检失败时返回非零，让安装事务回滚。
- 保留现有 TLS 证书信任流程，但将 TLS 授权结果和设备密钥授权结果分开显示和记录。

**验收点**

- 服务正在运行不能单独显示为设备密钥授权成功。
- 用户拒绝授权后没有成功 receipt，旧版本可以恢复。
- Setup.app 不会作为设备服务主体写入设备密钥 ACL。
- 设备密钥自检结果可在 journal 和安装日志中对应到同一事务。

#### F. TLS 事务关联

**修改文件**

- `src/transport.rs`

**具体改动**

- 将 `loopback-previous` 备份状态和前后证书摘要写入 install journal。
- TLS 续期失败或后续设备自检失败时恢复旧凭据和公开证书。
- 应用版本回退默认复用当前 TLS 身份，只有本次事务实际续期时才回滚 TLS。
- 不把 TLS 私钥明文复制到版本目录。

**验收点**

- TLS 续期失败时旧证书、凭据和服务状态恢复。
- 设备签名失败时不会遗留半完成的 TLS 轮换。
- 证书、Keychain 凭据和服务端证书不匹配时安装失败。
- 普通应用回退不会误删当前有效 TLS 身份。

#### G. 卸载边界

**修改文件**

- `packaging/macos/uninstall.command`

**具体改动**

- 卸载前读取 journal，存在未完成事务时先阻断或恢复，不静默删除恢复现场。
- 普通卸载停止服务并清理程序文件，但保留设备签名 Keychain 条目和服务端设备绑定。
- 设备身份删除只能由后续显式操作触发，不能由普通卸载隐式完成。

**验收点**

- 普通卸载后设备密钥仍可被重新安装的正式包读取和验签。
- 未完成事务的 journal、ACL 快照和回滚材料不会被直接清理。
- 卸载后没有可运行的旧 LaunchDaemon 和 ACL helper。

### 9.1.3 实施顺序和停线点

按以下顺序实现和验收，每个阶段未通过时停止进入下一阶段：

1. 先实现并测试 `src/platform/macos.rs`、`src/main.rs`、`src/installation.rs` 的设备密钥自检接口。
2. 再实现 `KeychainPolicy.swift`，先做 `inspect`、`snapshot`、`restore`，然后分别实现 `unbind` 和 `migrate`。
3. 接入包构建和 manifest，确认 helper 只存在于 pkg scripts 临时目录。
4. 接入 `preinstall`、共享事务脚本、`postinstall` 和 `managed-postinstall`，先验证失败回滚，再验证成功提交。
5. 接入 Setup.app 的授权显示和设备自检触发，不把 UI 健康状态作为提交条件。
6. 接入 TLS journal 和卸载阻断逻辑。
7. 在实体 macOS 上分别执行两条独立路径：`macos-acl-unbind` 和 `macos-signature-migration`。不得用一次测试同时证明两条路径。

### 9.1.4 第 2 批验收矩阵

#### 静态和自动化验收

- Rust `cargo fmt --all -- --check`、`cargo test --locked --all-targets` 和 `cargo clippy --locked --all-targets -- -D warnings` 通过。
- `bash -n` 通过 `preinstall`、`postinstall`、`managed-postinstall` 和 `install-transaction.sh`。
- Swift helper 和 Setup.app 在目标 macOS 版本上编译，签名和严格验证通过。
- manifest 的策略、版本、架构和摘要与实际包一致。
- helper 不出现在最终安装目录，不注册 LaunchDaemon。
- Windows 文件、Windows manifest 策略和 Windows 安装器没有改动。

#### 实体 macOS 验收

- 首次正式包安装后，设备密钥读取、固定消息签名和本地验签通过。
- 本地未签名包升级正式包时只执行 `macos-acl-unbind`，用户拒绝授权后完整回滚。
- 正式包升级正式包时只执行 `macos-signature-migration`，升级后设备公钥摘要不变。
- 正式包回退到上一成功版本时只执行目标包声明的单一策略，旧版本可以重新签名验签。
- ACL 被外部修改、trusted application 不唯一、代码签名不匹配时安装阻断且不写成功 receipt。
- 服务启动成功但设备签名失败、TLS 续期失败或安装被强制结束时，根据 journal 恢复旧版本。
- 回滚后旧服务、配置、TLS 身份、ACL 状态和设备公钥都与安装前一致。

### 9.1.5 本批明确不做

- 不修改 `src/platform/windows.rs`、`packaging/windows/*`、`src/deployment.rs` 或 `src/service.rs`。
- 不把 ACL helper 放入 root 常驻守护进程。
- 不删除、重建、导出或复制 Secure Enclave 私钥。
- 不把两个 Keychain 策略串成一条自动流程。
- 不生成正式 pkg，不操作本机 Keychain，不宣称实体 macOS 验收已通过。

## 10. 暂不实施的内容

- 不把 ACL 操作放入常驻服务
- 不把 CNG 私钥迁移到文件
- 不实现跨用户复制设备私钥
- 不在安装器里自动猜测版本兼容关系
- 不在迁移失败后自动切换另一种 Keychain 策略
- 不把 TLS 证书续期和应用版本回退混成一个长期密钥迁移机制
- 不在未完成公共事务层之前先实现平台密钥修改
