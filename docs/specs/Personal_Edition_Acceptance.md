# Beta 发布验收（macOS、Android 和浏览器）

适用：macOS 15+ Apple Silicon（包括本地/ad-hoc 签名）、Android 9+ 签名 APK 及浏览器扩展。此清单是待执行标准，不代表已全部通过。

## 本地发布门禁（源码，不生成发布包）

在 macOS 仓库根目录执行 `make release-check`。使用已安装的 Rust、Xcode 命令行工具、JDK 21 和本地 Cargo 缓存；缺少工具或离线依赖会报错，不会安装。第一次可能需要编译 Debug 测试依赖，可用 `CARGO_TARGET_DIR` 复用自己的构建缓存。

- 自动：离线锁定解析根 Cargo 清单（Apple Silicon）和 Android 独立清单（arm64、x86_64）；以实际 Debug CLI 的 `--version` 复用发布版本核对；运行 OVB 双凭据恢复、演练中实际锁库/异常清理、AskPass 副本匹配、Android 输入大小/慢读取取消与查询时限的合成回归。每项打印 PASS，首个 FAIL 即停止。
- 不包括：Android 交叉编译、Flutter UI、最终签名、公证、打包、安装或联网。已准备好 Flutter SDK 引擎和本工作树包缓存时，可另跑 `(cd apps/macos && flutter --no-version-check --suppress-analytics test --no-pub test/ovb_rehearsal_test.dart)`；它不替代真机。
- 这是发版前的快速检查，不等于下文完整验收。正式版本仍须对**同一批签名产物**完成以下抽查，仅用专用测试库和测试账号：

| 产物 | 手工通过标准 |
| --- | --- |
| macOS 签名 App / SSH | 在无旧辅助程序的测试账户从 DMG 安装；`codesign --verify --deep --strict /Applications/CredPivot.app` 通过后，使用 App 里配置的**密码登录**连接已授权的测试 SSH 服务，不用公钥或缓存跳过密码。批准后连通，退出后重试并取消，不能连通。不要直接运行 AskPass 或记录口令。 |
| 独立 CLI | 校验下载包的 SHA-256，解压后运行 `./credpivot-cli --version`，须显示 `credpivot-cli <版本>`，版本取自根 `Cargo.toml` 的 `[workspace.package].version`，不是 App 版本。 |
| Android 签名 APK / 大 OVB | 用测试库导出的**有效加密** OVB（例如 65–80 MiB，不要给文件补字节），先记下源文件 SHA-256。选“用这份备份演练恢复”，用正确凭据完成一次；再选同一文件，在复制或演练中立即切后台。返回须重新解锁且不得显示旧成功结果。演练中强行停止 App 再启动，原备份哈希及测试库记录不变、可再演练。此项不能仅用随机大文件或桌面测试代替。 |

## 自动检查

1. Rust 分区迁移、跨分区约束、失效预览拒绝、同步快照重建通过。
2. OVB 主密码/恢复密钥恢复、篡改拒绝、本地恢复点、安全重建和改密崩溃恢复通过。
3. Release 即使设置开发绕过标志也必须校验 IPC 对端。
4. Flutter 分析无 error/warning，发布构建成功；已有 info 风格建议单独统计，不通过全局关闭规则掩盖。
5. App 包含 native-host、askpass、expect 脚本和插件资源；CLI 独立下载且版本可查。
6. 三个归档可解包、SHA-256 校验通过，Git 提交可追溯。

## 真机手工检查

- [ ] 干净机器从下载包安装，无仓库、Rust/Flutter 环境或旧辅助文件也可启动。
- [ ] 新建库，主密码和本机验证解锁；重启、锁屏、睡眠和空闲锁定符合配置，锁定期间不泄露缓存。
- [ ] App 放入 Applications 后 Chrome 可连接；更新 Native Host 后重试可恢复，不把重启浏览器作为日常修复。
- [ ] 至少一个真实网站完成密码保存、更新、填充、MFA，导航/取消后请求失效。
- [ ] SSH 签名和服务器一键连接在无开发环境的机器可用，拒绝与取消不会发放秘密。
- [ ] 分区、分组、折叠、筛选、迁移和回收站正常，关联记录一起迁移。
- [ ] OVB 在另一空目录分别以主密码和恢复密钥恢复，核对凭据、历史、分组和关联。
- [ ] 两台设备用测试 WebDAV 目录演练首次三种策略、同条记录冲突、断网重试与历史保留；不操作生产目录。
- [ ] 通行密钥预览完成目标站点注册和登录，不支持的请求可回退浏览器。
- [ ] 最低和最新系统完成覆盖升级；大字体、窄窗口、键盘和 VoiceOver 不泄露秘密。

## 分发说明

App、CLI、Chrome 扩展分别下载。无公证 Beta 必须说明安装限制；S3 和通行密钥兼容范围如实标注。公开后升级不能默认清空远端。Apple Developer ID 签名与公证未执行时，不得将本地签名校验等同公证验收。
