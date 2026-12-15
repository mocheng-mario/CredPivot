# 云渠道验收

所有联机操作都由验收者在设备上完成。请用**两个独立的测试用户环境、一份只含假记录的保险库，以及独立的测试云目录**。不要试用正在使用的库，不要把主密码、授权码、密钥或带签名的下载链接写进命令、日志、Issue 或聊天。自动测试无需云账号，不会证明供应商已接受你的 App ID、回调或签名。

| 渠道 | 入口与平台 | 能力 | 远端发生竞争时 |
| --- | --- | --- | --- |
| S3 → AWS | macOS、Android；同步配置和首次恢复 | 手动预览、同步；空设备只读恢复 | 仅条件创建快照；替换入口须匹配预览 ETag |
| S3 → Cloudflare R2 | 同上；选 R2 后填写账户 ID | 同上；默认 jurisdiction，不接受自定义端点 | 同 AWS；账户、桶、前缀和本机凭据与 AWS 隔离 |
| Dropbox → 应用专属目录 | macOS、Android；同步配置和首次恢复 | 同上；系统浏览器授权，App Folder 限制由应用注册决定 | 文件按原 `rev` 更新或严格新增，绝不自动改名或覆盖 |
| CloudKit → 私有数据库 | **仅 macOS**；同步配置和首次恢复 | 同上；只访问所签容器中当前 iCloud 用户的 private database | 只按原记录变更标签保存；不同 Apple 账户或容器不视为同一绑定 |
| OneDrive Personal → 仅备份和恢复 | macOS、Android；同步配置或空设备向导 → **打开独立备份** | 上传已有加密 OVB；下载后按普通 OVB 恢复；**不是双向同步** | 以密文 SHA-256 命名，不替换同名文件；最后一段有冲突就停止 |

### 先构建或复跑不联网的测试

在仓库根目录执行。以下构建使用项目自己的工具链和本机已有缓存；首次配置 SDK/依赖是单独的准备步骤。两条构建命令都不安装 App、不发布产物。

```sh
make macos-build-debug
make android-build-debug
```

默认产物：`apps/macos/build/macos/Build/Products/Debug/CredPivot Debug.app`、`apps/macos/build/app/outputs/flutter-apk/app-debug.apk`。批量验收时两台设备请使用同版构建。

```sh
# 如包配置尚未生成，先用本项目已缓存的官方包和既有 Flutter 配好依赖。
(cd apps/macos && flutter pub get --offline --enforce-lockfile)
(cd apps/macos && flutter test --no-pub --concurrency=1 test/cloud_channels_test.dart test/aws_s3_sync_test.dart test/webdav_write_protection_test.dart)
(cd apps/macos/packages/credpivot_aws_s3 && dart pub get --offline --enforce-lockfile && dart test)
cargo test --offline --locked -p credpivot-agent --lib s3_ -- --test-threads=1
cargo test --offline --locked -p credpivot-agent --lib ovb_rehearsal -- --test-threads=1
```

离线包缺失是环境未就绪，不算功能通过。Flutter 的 OAuth 测试只在回环端口收发合成数据；不打开真实登录页。现有 `make release-check` 是通用发布门禁，不替代上面的渠道测试、下列联机流程或真实签名验收。

### 0.1.8+127：macOS 跨解锁核对版本

WebDAV 和 Google Drive 完整核对并确认双方无变化后，本机在加密数据库保存已验证的签名 Head、传输版本标识和本地修订。重新解锁或重启后，只要同一个库、连接、同步范围、本地修订及远端版本仍匹配，保险库阶段就只读版本记录。用「本地同步监控」核对阶段为「仅核对版本」、OVB 为 0 B。没有凭据、连接或控制配置变化、数据导入/删除、恢复、待发布或远端版本变化时，需要完整同步。独立的「只读核对版本」只报告结果，完整同步仍从原入口发起。同步前恢复点、便携式备份和远端发布均不携带本机凭据。

隔离验收可运行 \`(cd apps/macos && flutter test --no-pub test/sync_idle_monitor_test.dart)\` 和 \`cargo test --offline --locked -p credpivot-agent --lib sync_idle::tests\`。模拟原位回滚时用 App 恢复入口或替换数据库文件。系统外同时回滚到完全相同的数据库文件身份、版本凭据和本机标记的情形，无法仅靠这份本机记录识别。

### 0.1.8+126：macOS 清理 HTTP 明细

「同步 → 本地同步监控」展开一次完整同步的「清理 HTTP 明细」。普通 WebDAV / Google Drive 自动清理分列目录、读取索引/元信息、读取快照正文、删除、其他写入、授权。记录固定类别的请求数、发起至收到响应头（未收到则至中断）的累计用时、响应头至结束的累计用时和正文上下行字节；授权只计时。清理总耗时是墙钟；HTTP 数字按请求累计，可能重叠，包含网络线路/代理，不能当作纯服务器处理时间。无请求与尚未采集/不适用有区别。举例：多次列表/元信息、少量字节且主要在等响应头，优先排查往返开销；快照正文实际下载很多且接收阶段占比高，优先排查传输。与顶部 OVB 业务载体计数不要相加。仅在进程内保留本次解锁最近 12 条，可手动清除；无 URL、对象名、账号、令牌、响应正文或上报，不改变清理条件和顺序。

### 0.1.8+125：普通同步使用本机「同步前」恢复点

普通同库、同控制信息合并需要改本地数据时，先在「迁移与备份 → 本地恢复点」保存可验证、可恢复的「同步前」副本，再应用；纯上传不做本机备份。定时和同步共用本机恢复点格式与已有保留设置。仅在同一次解锁、同一数据库连接、同一控制信息、相同本地版本，且两份受管文件均可重新核验时，可将已存在的本机点直接标记复用。不能证明相同时新建；不同进程或重启后不会凭时间戳或 dirty 位跳过。写入完成后新状态重新标记待保护，定时任务仍可到期执行。
本机副本从 SQLCipher 文件到文件，清除仅限本机的使用历史与同步状态，独立校验完整性后原子发布。校验已有副本或准备应用时以 64 KiB 分块核对摘要，不再为常规写前保护将整个数据库复制进内存。首次接入、不同谱系/控制面、需要保留旧分支等路径继续用可移植 OVB；手动导出、历史 OVB 与云上传流程不变。恢复点和 OVB 不合并计数，不等同于云端备份。旧版本记录如下。

### 0.1.8+124：macOS 写前备份与应用分开执行

普通同步、手动应用仍沿用原选项，自动串联独立的写前检查/备份和应用请求；只有需要保护的计划才生成本地备份。WebDAV 与 Google Drive 预览可点「单独准备本地备份」，不应用、不上传。相同计划重复准备复用已核验的副本；已锁库、计划/本地数据/控制配置变化、备份缺失或摘要变化时不能用旧收据。新备份先写入、解密核验并回读；真正应用时校验文件和 SQLite 版本，读取摘要限制每块 64 KiB。只做本地普通上传时不会产生写前 OVB；收到变更需写库时，备份的解密校验缓冲在写盘前释放，写后回读也是 64 KiB 分块。两个新请求不顺带运行定时恢复点，仍保留原任务的到期标记。历史保护仍按各云协议执行；Android 仍用原先安全的直接应用路径。不是持久发布队列：新建密文上传、CAS、结果不明后远端确认均与本地备份不同，尚未实现进程重启后从私有发件箱重发原始字节。

### 0.1.8+123：只读核对版本

WebDAV / Google Drive 已连接且保险库下载已启用时，在 **同步 → 同步操作 → 只读核对版本** 单独运行。它与「检查兼容性」及完整同步不同：只用当前解锁的已验证基线、本机变化标记和远端索引版本，不拉 OVB，不生成合并计划，不备份，不改库，不确认或重试发布，也不清远端及同步设置。冷启动或重新解锁尚无可信基线、已知有待处理工作时，可直接提示需要完整同步，而不是假报相同。断网、无权则报核对未完成。它不会暂停、提前或更改已有自动同步策略；独立的定时同步仍按原设置运行。输入、账户和路径不进入监控。

### 0.1.8+122：本地同步监控（无需新云权限）

进入 **同步 → 本地同步监控** 查看最近 12 次检查/应用的触发原因、阶段耗时、进程 RSS 的起点/采样峰值/终点和 OVB 载荷字节。macOS 的内存采样在独立队列上每 250 ms 进行；标签表示峰值被观察到的阶段，不代表整个进程的内存都归它。确实执行写库前备份时另列耗时和整个 App 的 RSS 起点 / 阶段采样峰值 / 终点；原生在打包、解密核验和写盘回读的缓冲仍存活时取样，短峰仍可能错过。这段耗时包含在“应用变更”中，不能再加一次；没有这一行代表本次没有可报告的备份样本。Android 可看备份耗时但不采进程 RSS。面板不会记录账户、路径、记录内容或密钥；不联网、不写文件，锁库、退出或手动清除即丢弃。设置同步和维护请求不算保险库快照载荷，发布载荷也不等于成功的网络写入。

用独立测试配置和假记录：先完成 WebDAV 或 Google Drive 同步，再完整检查一次未改的库以建立本次解锁的已验证基线。随后两次检查应标记“仅核对版本”、保险库 OVB 为 0 B；多次切回前台不会每次都立即重启检查。本地改一条、另一测试设备改远端、缺少可靠版本或有待发布任务时仍走原校验/恢复。锁库后旧基线和监控记录不复用。设置范围独立运行；已验证相同的保险库探测不清理远端，保留维护仅在完整同步或待发布处理后进行。无实际账号时可运行：
`(cd apps/macos && flutter test --no-pub test/sync_idle_monitor_test.dart)` 和
`cargo test --offline --locked -p credpivot-agent --lib sync_idle::tests`。

### 0.1.8+121：先验 5 个边界

**请先核对 macOS 构建身份。** 默认无团队签名的调试包可以验界面拒绝、WebDAV 和 OneDrive；AWS/R2/Dropbox 在录入密钥、浏览器登录或从云创建新库**之前**就应显示受保护钥匙串签名提示。这不是网络或桶权限错误。OneDrive 的访问令牌只在内存，不参与系统凭据迁移；CloudKit 的容器签名是另一项独立要求。

1. **Mac 受保护凭据与迁移。** 用单独的 macOS 测试账户、相同 Debug Bundle ID、自己的测试 Team 和有效的签名/描述文件。签名须具有该 Bundle 的完整应用标识 `AppIdentifierPrefix.BundleID`（macOS 的 `com.apple.application-identifier`），并能使用此标识对应的私有钥匙串组。可在本地独立签名配置中通过 Xcode Keychain Sharing 添加 `$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)`，核对签名实际生效，不必启用 iCloud。仓库没有代开 capability、填写 Team 或提供身份。只核对分发包自身：
   ```sh
   codesign -d --entitlements :- "/path/to/CredPivot Debug.app"
   codesign -dv --verbose=4 "/path/to/CredPivot Debug.app" 2>&1 | grep -E 'Identifier=|TeamIdentifier='
   ```
   先用旧同标识测试构建保存可撤销的测试凭据，再升级到新签名构建。新项只在 Data Protection Keychain，访问性为 `WhenUnlockedThisDeviceOnly`，不参与同步；旧项只有在新项同值读回后才删除。旧槽拒访、锁屏或内容不一致时必须留原值、不给旧值兜底、不覆盖新值。解锁再试；若持续冲突，先保留两个槽位、核对签名和账户，必要时在测试服务商轮换凭据。显式“清除本机数据”才会清理本构建两种存储中的云服务项；未获签名授权的构建不能确认已清除另一签名构建的受保护项。不得用生产机/真实密钥做迁移试验。
2. **Dropbox 解绑。** 同 AWS/R2：制造可确认的测试发布、保留一次尚待核对的结果，解绑应拒绝且旧 token 仍能完成确认；成功解绑才清当前设备槽位。退出/重新绑定或锁库不得清掉新槽，后续清理不明要提示清理未确认，不得重新建绑定。CloudKit 没有这种 token。
3. **只下载与没有上传的预览（AWS/R2/Dropbox/CloudKit）。** 两个测试环境：A 获取预览，B 提交新版本，然后 A 应用，A 必须重新预览，库内容不变，无历史写入或 ACK。未换版时可按预览本地应用；读取时断网或锁库也不得写入。这里用 Rust/原生读取实际账户的 head、版本和关联快照，界面不能自报已通过。没有跨设备事务：校验的是另一次真实读取见到的版本，不承诺远端之后永远不变。
4. **OneDrive Personal 下载。** 同一测试 App Folder 内 A 上传、B 列表并下载；文件必须通过 ID、eTag、大小和 SHA-256 再核对。过期或缺失临时链接须提示刷新；下载期间用测试环境更改对象须拒绝交付。客户端只向 Graph 使用 bearer，绝不将其附到下载地址，也不展示该地址。仍然只是备份/恢复文件，不是双向同步。
5. **强退后的密文暂存。** 新 CloudKit 资产及 Android OneDrive 下载暂存共享有所有权收据和 OS 租约的实现，各设备使用自己的应用专属目录。用合成数据强退再启动，废弃的本功能暂存应清掉；正常返回/取消即释放。活跃操作、符号链接、意外加入的文件、既有系统临时项和用户实际选择的 SAF 目标均不得删除。遇到异常目录会保留并安全失败，而非递归清盘。旧版本无收据的临时目录不会追溯清理。

可在开发机离线验证（不接触真实云账户或钥匙串；Swift 测试不授予签名能力）：
```sh
cargo test --offline --locked -p credpivot-agent --lib s3_ -- --test-threads=1
cargo test --offline --locked -p credpivot-agent --lib rehearsal_scratch -- --test-threads=1
( set -e; d=$(mktemp -d); trap 'rm -rf "$d"' EXIT; xcrun swiftc -swift-version 5 -module-cache-path "$d/modules" apps/macos/macos/Runner/CloudKeychain.swift tests/CloudKeychainTest.swift -o "$d/check"; "$d/check" )
```
对应依据：[Apple：两种 Mac 钥匙串与 Data Protection](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)、[Apple：钥匙串访问组](https://developer.apple.com/documentation/security/ksecattraccessgroup)、[Microsoft Graph：显式获取临时下载链接](https://learn.microsoft.com/en-us/graph/api/driveitem-get-content?view=graph-rest-1.0)。

### 同时保留的 0.1.8+120 真机回归

1. **AWS / R2 解绑**：只使用测试库和专用前缀。若发布完成状态尚未确认，点解除绑定必须留在原渠道，不得删除该设备的凭据；恢复网络后用原绑定确认上次发布，再尝试解绑。无待确认发布时应可解除。解绑已经成功但本机凭据清理失败时，界面应明确区分两者；必要时在测试服务商撤销凭据，不要据此判断云端对象已删除。
2. **Android 保存 OVB**（OneDrive 下载到文件与其他共用保存入口）：只用合成备份。系统保存选择器打开时应能正常选位置或取消，取消不应开始写入。用慢的测试文档提供方选定位置后，在写完之前切走 App：回前台必须重新解锁，不得提示保存成功；文档提供方可能留下部分文件，请丢弃该文件，不要拿它恢复。保持前台正常保存后，用“恢复演练”验证同一测试 OVB。普通文件导入与 QR 选择仍按原流程。

### 各渠道最少要准备什么

- **AWS**：已有商用区域的通用 S3 测试桶、region、非空专用前缀（示例 `qa/vault-a`），以及限域的 access key / secret；临时身份需同时填 session token。对该前缀下的 head、快照及保护历史需要对象读写；首次写入空位置还需要能把“不存在”与“没有权限”区分开，AWS 的缺少 `ListBucket` 可导致缺失对象返回 403。无需管理桶、删除对象、控制台密码或 STS 自动发现。上传权限不得由读通推断。不要给生产桶加权限来验证。
- **R2**：已有 default jurisdiction 的 R2 测试桶、32 位小写十六进制 Cloudflare Account ID、专用前缀和仅限此桶的 S3 兼容凭据（Object Read & Write；另测只读可用独立只读凭据）。App 自行使用区域 `auto` 和账户官方端点；不输入自己的域名或签名网址。桶名使用小写字母、数字、短横线。
- **Dropbox**：在 Dropbox App Console 选 **Scoped access / App folder** 的测试应用，启用 `account_info.read`、`files.metadata.read`、`files.content.read`、`files.content.write`。注册精确回调 **`http://127.0.0.1:47831/credpivot/dropbox/callback`**。在两设备填同一公开 **App Key**、登录同一测试 Dropbox 账户；不填 App Secret。不要用 Full Dropbox 类型替代 App Folder。该 App Folder 内是一份逻辑保险库，文件名为不含业务字段的确定性名称。
- **OneDrive**：Microsoft Entra 的**公开桌面/移动客户端**，允许个人 Microsoft 账户；注册精确回调 **`http://127.0.0.1:47832/credpivot/onedrive/callback`**。若门户文本框不接受数字回环地址，按微软回调规则在 public-client 的 redirect URI 配置中登记实际地址；不要换成 Web/client-secret 应用。使用委托权限 `Files.ReadWrite.AppFolder` 和 `offline_access`，不要求整个网盘权限。输入公开 Client ID，用同一测试个人账户授权。所有备份位于该应用的个人 OneDrive App Folder；Microsoft 第一次读取 App Folder 时可能创建目录。切换 App ID 或账户不是恢复原目录。
- **CloudKit（Mac）**：未配置签名时渠道仍可见，点“验证账户并继续”应提示“此构建未配置可用的 macOS 私有 CloudKit 容器”，不会启动云端查询或保存绑定；Android 不应出现这一项。要真测，用自己的 Apple Developer Team 为测试 App ID 配置 iCloud → **CloudKit**，关联同一个独立 `iCloud.…` 容器，使用对应的 provisioning profile 签 App（包括实际运行的 Debug Bundle ID）。用同一测试 Apple 账户登录两台 Mac，或分别登录两个隔离的 Mac 用户环境。实际签名必须含 `com.apple.developer.icloud-services = [CloudKit]` 及包含该容器的 `com.apple.developer.icloud-container-identifiers`；只在开发工程写一个 plist 或只在输入框填容器名都不够。可运行 `codesign -d --entitlements :- "/path/to/CredPivot Debug.app"` 核对。使用同一 CloudKit **环境**；开发环境和生产环境不能互读。模型位于 private DB 默认 zone，记录类型 `CredPivotObject`，字段 `payload` 类型为 Asset。在开发环境验证后，发布前自行在 CloudKit Console 将 schema 部署到生产。仓库默认签名、Team 和 entitlements 不会自动打开此能力。
- **公共 OAuth**：由系统浏览器输入服务商密码。客户端独占本设备回环端口，校验 state 及 PKCE S256，不需要 App Secret。不要在浏览器禁用回环安全策略；端口被占用时安全失败。Android 从浏览器返回如已锁库，先正常解锁，再打开同一渠道继续；超时或主动取消应重新授权。公开 App Key / Client ID 可直接在界面填写，非必需通过 `--dart-define=CREDPIVOT_DROPBOX_APP_KEY=…` 或 `CREDPIVOT_ONEDRIVE_CLIENT_ID` 预填。不要向这些参数传秘密。

### 一次验完四种同步渠道

每种渠道均使用**新**测试位置/账户环境，不能把两套无关库放到同一入口。A 有两条假记录；B 的独立测试环境没有活动库。CloudKit 的 B 须是符合上述签名条件的 Mac，其他渠道可跨 macOS/Android。

1. **首次发布**：A 解锁，在同步配置选渠道，验证连接，然后手动检查。预览后取消一次，远端不应已有新入口；再次预览并明确应用，回读成功后才显示完成。AWS/R2 可看到 `head.json` 和新快照；Dropbox/CloudKit 使用各自的对象 ID，不要求能在浏览器里直接看到同名文件。
2. **只读冷恢复**：B 从未建库的欢迎页进入云端恢复，选择相同绑定。输入错误的**保险库**主密码或取消预览，不应创建活动库、保存连接或写云端。用正确密码预览、确认；解锁后应能找到 A 的两条假记录。这个结果只证明恢复与读取，不证明之后有上传权限。已存在活动库的设备不得用这一路径替换库。
3. **版本竞争**：A、B 从同一版本开始，分别改一条假记录。让 B 保留已显示的预览，再让 A 确认发布。B 拿旧预览应用应被拒或要求重新读取，不能覆盖 A。重新读取，检查合并预览后才确认。Dropbox 验 rev，CloudKit 验 change tag，AWS/R2 验 ETag；这些令牌不替代密文摘要或签名校验。
4. **旧版本与结果不明**：在有旧版的测试库明确选择确需替换远端的方案时，被保护的旧签名入口及对应原密文必须先以只新增形式留存、由 Rust 独立回读；再对新入口作条件写。只读/不允许新增保护对象时，应保留本地变更/可重试状态，而不是跳过保护。断网、锁库或切后台时不可把未核实的发布视为成功。重新打开后先只读核对（已送达的请求可能已生效），再决定是否重新预览；不要手工改云对象模拟丢包。管理员或生命周期仍可删除历史，本功能不是 WORM/防管理员删除。
5. **账户与大小**：登出或换成另一个测试账户应说明身份或授权不符；403 不能作为“空库”来创建。同步快照的云传输上限是 **64 MiB**；超限要明确失败，不回退到无条件写。数据尺寸、字节校验、精确最终回包丢失由上面的合成测试验证，不要求用生产数据造例。

### OneDrive 单独验收：下载成功不等于恢复成功

1. A 将测试库正常导出为 OVB。进入“打开独立备份”，用个人 Microsoft 账户授权，选择已导出的 OVB，输入**该文件的保险库主密码**。App 在本机隔离目录做真正的打开及完整性核对，并校验属于当前库；错密码或别的库应不上传。通过后，新增 `credpivot-backup-v1-<64位密文SHA256>.ovb`，回读验证才显示成功。
2. 再选**同一文件的原始字节**，已经存在且回读一致就不新增，也不覆盖；同一库重新导出可能产生不同密文，因此是另一份备份。列表的时间是云端文件时间，不保证这是最新的保险库。断网或最后一段结果不明，先重新授权并查看该列表：存在则下载验证，不要手动覆盖任何文件。
3. B 在空设备进入相同账户的独立备份，点对应条目并保存为**新文件**。此时只完成了加密 OVB 下载和 SHA-256 核对，不会创建活动库。退出到普通“从 OVB 恢复”，用测试主密码或恢复密钥打开，核对两条假记录才算完成。它不合并记录、不更新同步指针和 pending，也不会停用已有 WebDAV/S3 等同步绑定。
4. 仅支持 Personal App Folder；不支持企业 SharePoint/任意盘、自动后台同步、自动清理、超 64 MiB 云备份。分片采用微软允许的尺寸，在创建会话声明同名失败；最终返回冲突不可回退成替换。最终上传会话没有可依赖的“提交时匹配旧文件版本”契约，因此这里不提供双向同步。

### 参考

[Amazon S3 条件写入](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) · [R2 条件操作](https://developers.cloudflare.com/r2/api/s3/conditional-operations/) · [Dropbox OAuth 与 PKCE](https://developers.dropbox.com/oauth-guide) · [Dropbox 上传接口](https://www.dropbox.com/developers/documentation/http/documentation#files-upload) · [CloudKit 保存策略](https://developer.apple.com/documentation/cloudkit/ckmodifyrecordsoperation/recordsavepolicy/ifserverrecordunchanged) · [CloudKit schema](https://developer.apple.com/documentation/cloudkit/designing-and-creating-a-cloudkit-database) · [Microsoft Graph App Folder](https://learn.microsoft.com/en-us/graph/onedrive-sharepoint-appfolder) · [Microsoft Graph 上传会话](https://learn.microsoft.com/en-us/graph/api/driveitem-createuploadsession?view=graph-rest-1.0) · [Microsoft 回调 URI](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url)。
