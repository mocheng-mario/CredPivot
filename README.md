# CredPivot

离线优先的 macOS / Android 凭据管理器，macOS 可配合 Chrome 和 Firefox 扩展使用。发布前请按验收清单验证真实设备和网站。

## 支持范围

- macOS 15+，当前发布验证目标为 Apple Silicon。
- Android 9+；系统通行密钥提供程序需要 Android 14+，具体网站与应用兼容性需真机验收。
- 登录密码、候选和历史、MFA/TOTP、Ed25519 SSH、服务器连接、恢复码及安全笔记。
- 分区、分组与折叠、回收站、应用内快捷键、深浅色及语言包导入导出。
- 实时搜索、按模块记忆排序、固定批量操作栏、Shift 连选、批量恢复及携带选择的分区迁移。
- 重复网站账密对比与确认合并，合并前生成恢复点，原记录进入回收站。
- 本地加密备份、恢复密钥、独立恢复 CLI；WebDAV 和 Google Drive 加密同步与冲突预览。Google Drive 入口需要在构建时启用。
- Chrome 和 Firefox 顶层页面的手动保存、更新与填充；通行密钥为逐站启用的预览功能。

云渠道的配置、平台入口、离线测试命令和双设备验证见 [云渠道验收](docs/cloud-channels.md)。S3 支持 AWS 和 Cloudflare R2；Dropbox 应用专属目录支持 macOS 和 Android；CloudKit 私有数据库仅在有对应签名的 macOS 可用。OneDrive Personal 是独立加密 OVB 备份与显式恢复，不是双向同步。

已解锁的 macOS 和 Android 可在「同步 → S3 → AWS」手动预览和同步加密保险库。需要已有的 AWS 商用区域通用存储桶及专用前缀；新设备可从同一前缀只读恢复：用保险库主密码验证身份和预览，确认后才在本机建立加密库；不探测云端写权限。仅支持本机尚无库的首次恢复，不覆盖已有库。不支持自定义端点、自动同步或远端清理。首次写入空前缀需要 S3 能明确区分对象不存在与无权读取；没有写权限不会回退为无条件覆盖。需要替换受保护旧版本时，先以不可覆盖的条件写将原签名入口及对应密文 OVB 保存到 `history/protected/v1/`。Rust 直接通过 HTTPS 重读两份对象，并比对预览时的当前 ETag，再允许本地变更。新入口始终有条件发布；中断后只读核实新入口和快照才会确认，不自动删除历史。这不是 S3 Object Lock，存储桶管理员和生命周期规则仍能删除对象。

HOTP、其他 SSH 私钥算法和 Chrome iframe 登录填充尚不支持。内置语言为简体中文。Chrome 通行密钥目前限制为顶层 HTTPS、同主机 RP ID 和 ES256，条件式自动填充仍由浏览器处理。

## 下载与安装

发布产物分别提供，**CLI 不在 App 包内**：

1. `CredPivot-<版本>-macos-<架构>.dmg`：打开镜像并将 CredPivot 拖入 Applications。Beta 本地签名包首次打开时可能需要在系统安全设置中明确允许。
2. `CredPivot-Chrome-<插件版本>.zip`：解压，在 `chrome://extensions` 开启开发者模式并加载目录。在 App 的浏览器设置填写扩展 ID、更新 Native Host，然后在插件重试连接。移动 App 后应重新更新 Host。
3. `CredPivot-Firefox-<插件版本>.xpi`：使用 Mozilla 签名的产物安装，再从 App 浏览器设置安装 Firefox Native Host。未提供签名包时，构建生成 `CredPivot-Firefox-<插件版本>-unsigned.zip`，解压后可在 `about:debugging` 下通过 `manifest.json` 临时加载。
4. `credpivot-cli-<版本>-macos-<架构>.tar.gz`：独立恢复工具，无须先安装 App。解压后可直接执行；恢复目标必须是空目录。
5. Android 使用正式签名的 `app-release.apk`，由 `make android-build-release` 单独构建。

macOS、CLI 和浏览器扩展打包时生成 `.sha256`。在产物所在目录执行 `shasum -a 256 -c <产物名>.sha256` 校验传输完整性。

App 版本见 `apps/macos/pubspec.yaml`，Rust Agent、Native Host 与 CLI 的包版本见根目录 `Cargo.toml`，Chrome 和 Firefox 的扩展版本见各自的 `manifest.json`。App 诊断页展示实际运行的版本、构建标识、协议、Schema 和 Native Host 安装状态。插件弹窗显示浏览器加载的插件及本机组件版本，并在需要时提供更新步骤。升级采用手动替换。

版本按受影响组件递增，不要求 App、Rust 和扩展版本数值相等。Android FFI 使用 `apps/macos/android/rust/Cargo.toml` 的独立包版本，Agent/Core 来自本仓库路径依赖；共享 Rust 改动须更新两个 Cargo 工作区的版本与锁文件，并递增共享 App 版本及构建号。仅修改插件测试、不改变扩展产物时，不递增扩展版本。

## 开始使用与备份

创建保险库时设置自己的主密码并离线保存恢复密钥；没有内置演示密码。按策略使用主密码或本机身份验证解锁。

添加真实凭据前，先导出 OVB，并在空目录分别演练主密码恢复和恢复密钥恢复。恢复密钥遗失且主密码不可用时，不能承诺找回数据。本地工作库不要放进实时云盘同步目录，跨设备使用 App 的加密同步功能。

分区不提供独立密码或加密边界，所有分区共用保险库授权、备份和同步。迁移时关联记录必须一起迁移。

WebDAV 接入应先测试，再选择远端、本地或合并策略并核对预览。当前为 Schema 14；不同 Schema 的客户端不能互相同步。开发期旧远端需保留备份后改用新的同步目录，App 不会自动删除旧远端。公开版本后续结构变更须提供明确迁移方案，不以清空用户数据作为常规升级方式。

## 独立 CLI

```bash
./credpivot-cli --version
./credpivot-cli inspect backup.ovb
./credpivot-cli verify backup.ovb
./credpivot-cli recover backup.ovb /path/to/empty-directory
./credpivot-cli recover backup.ovb /path/to/another-empty-directory --recovery
```

密码与恢复密钥在终端交互输入，不通过命令行参数传递。`export-json` 导出包含全部秘密的明文文件，仅在明确需要时使用并妥善保管。CLI 尚无 `ssh` 子命令。

## macOS 自动 SSH 连接

App 的自动连接按钮与复制的终端命令共用 `credpivot-connect`：先启动可信连接程序，再由 App 确认具体连接。命令只包含保险库和连接的公开引用，不包含会话授权凭证。

- 连接程序保持运行，使用 Mach 消息内核提供的 audit token 和私有回复端口绑定批准与后续取密；PID 字符串、环境变量或复制出来的会话编号不能代替该身份。
- Expect 脚本编译进连接程序，不再执行运行目录里的可替换脚本。密码和 OTP 只经私有继承通道传入，不写入命令、环境变量或启动文件。解释器启动脚本及注入环境被禁用；普通 PATH、终端 locale 和 SSH Agent 设置保留。依赖其他自定义环境变量的 ProxyCommand 需单独验证，不能假定所有终端配置均兼容。
- 服务器显式选择的 MFA 优先；留空时只继承关联账号的唯一 MFA，多个时必须明确选择，不猜测。继承的 MFA 在请求批准前解析并绑定到本次授权，批准期间或取码前若解析结果/关联变化则拒绝并要求重连，不在运行中切换验证器。独立服务器没有账号可供继承。
- 取消、进程退出、保险库锁定、超时或连接记录变化会阻止继续取密。旧 Unix 会话创建与 askpass 取密接口明确拒绝，不回退到旧链路。主机确认与私钥口令不自动填入账户密码。
- 自动连接要求 App 和连接程序具有同一 Team 的有效 Apple 签名；Xcode 在封装 App 前按所选身份签名连接程序。没有 Team 的 ad-hoc、自建证书或未签名构建不支持此自动取密链路；手动 SSH 入口不受此项限制。不要为通过测试而关闭身份校验。

构建并重新打开新 App 后，可只验证组件身份与通道，不申请连接授权、不读取密码：

```bash
~/.credpivot-debug/credpivot-connect --self-check  # Debug
~/.credpivot/credpivot-connect --self-check        # Release
```

上述自检不是完整登录验收。还应分别测试 App 按钮与复制命令、批准/取消、连接中锁库、密码/MFA/选定 SSH 密钥、关终端后重试。SSH-only 通道不代表已解决 Native Host/Git 的全部旧 Unix IPC 身份窗口或全局锁竞争；PTY 提示识别及具体服务器、终端配置的兼容性也需要实机验收。

## 自动化 Flutter / Dart 测试

依赖已按锁文件准备后，在仓库根目录执行：

```bash
python3 scripts/run-test-command.py --cwd apps/macos flutter test --no-pub
python3 scripts/run-test-command.py --cwd apps/macos/packages/credpivot_aws_s3 dart test
```

该入口仅在自己的进程中恢复正常的 SIGTERM 处理方式并解除 SIGTERM 屏蔽，然后 exec 原测试命令，原样保留参数、输出和退出码。它不修改 SDK、父进程、测试选择或超时，也不依据“All tests passed”文字伪造成功。普通终端可继续直接运行原命令。

某些自动化启动环境会让子进程继承忽略且屏蔽 SIGTERM 的状态；Flutter 在断言完成后向常驻编译器发送 SIGTERM，并等待它退出，因此会卡在清理阶段。若仍不退出，用 `flutter -v test` 区分测试执行与编译器清理；不能仅凭断言通过判定命令成功，也不要用强制退出绕过未完成的清理。

启动器自身的隔离回归为 `python3 scripts/test-run-test-command.py -v`，覆盖信号范围、参数/工作目录及真实失败退出码传递。

## 从源码构建

需要 Rust stable、Flutter macOS SDK 与 Xcode，依赖由开发者预先安装。本地源码门禁另需 Node.js 和 JDK；已固定的工具版本见 `mise.toml`。

```bash
make release-check  # 离线源码门禁；签名产物和真机检查另做
make macos-build-debug
make release-app
make release-cli
make release-extension
# 一次生成 macOS、CLI 和浏览器扩展产物
make release
```

打包产物与校验和输出到 `dist/`。macOS Debug 和 Release 构建均使用 App 包内的辅助程序构建产物。Android Release 需要 `apps/macos/android/key.properties`，APK 输出到 `apps/macos/build/app/outputs/flutter-apk/`。

`CREDPIVOT_DEV_SKIP_PEER_CHECK=1` 仅在 Debug 中跳过本机 IPC 对端路径、签名及摘要校验；不会直接解锁保险库。Release 忽略该开关。不要向普通用户推荐启用它。

具备 Apple Developer ID 后，可用 `scripts/notarize-macos.sh` 对构建结果签名、公证，再重新打包。Beta 的本地签名不能被描述为 Apple 公证。发布验收见 `docs/specs/Personal_Edition_Acceptance.md`。
