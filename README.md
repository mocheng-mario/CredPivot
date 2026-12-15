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
