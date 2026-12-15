package com.credpivot.android

import android.accounts.Account
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.app.AlertDialog
import android.net.Uri
import android.provider.MediaStore
import android.provider.Settings
import android.view.autofill.AutofillManager
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.credentials.CredentialManager
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.ClearTokenRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import com.google.android.gms.common.api.Scope
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URL
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.HttpsURLConnection

class MainActivity : FlutterActivity() {
    private val uiOwner = UUID.randomUUID().toString()
    private val worker = Executors.newSingleThreadExecutor()
    // A DocumentsProvider may block indefinitely in open, write, or close. It never owns the vault worker.
    private val exportIo = Executors.newSingleThreadExecutor()
    private var activeExport: DocumentExport? = null
    private var exportSignal: CancellationSignal? = null
    private var exportReply: MethodChannel.Result? = null
    private var exportPickerEpoch = 0L
    private val remoteVersionWorker = Executors.newSingleThreadExecutor()
    private val rehearsalWorker = Executors.newSingleThreadExecutor()
    private val rehearsalCloser = Executors.newCachedThreadPool()
    // Main-thread ownership: pickerPending ends when the external picker returns, not after copying.
    private var rehearsalInput: RehearsalInput? = null
    private var rehearsalPicker: RehearsalInput? = null
    private var rehearsalPickerEpoch = 0L
    private val main = Handler(Looper.getMainLooper())
    private val epoch = AtomicLong()
    private lateinit var channel: MethodChannel
    private lateinit var secure: SecureStore
    private lateinit var verification: VaultAuthentication
    private var documentResult: MethodChannel.Result? = null
    private var documentSource: File? = null
    private var documentReadLimit: Long = BoundedDocumentInput.DEFAULT_BYTES
    private var qrImage = false
    private var cameraImage: File? = null
    private var clipboardToken: String? = null
    private var clipboardExpiresAt = 0L
    private var bridgeDestroyed = false
    private var lockAfterPrompt = false
    private var driveAuthorization: MethodChannel.Result? = null
    private var driveAuthorizationDeadline: Runnable? = null
    private var driveAuthorizationRequestCode = 102

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        secure = SecureStore(this)
        verification = VaultAuthentication(this, secure, worker, onPromptFinished = ::finishDeferredLock) { epoch.get() }
        check(NativeAgent.initialize(filesDir.absolutePath, cacheDir.absolutePath) == 0)
        NativeAgent.activateUiSession(uiOwner)
        worker.execute { try { NativeAgent.claimUiSession(uiOwner); clearTransferCache() } catch (_: AgentFailure) {} }
        rehearsalWorker.execute { RehearsalInput.cleanAbandonedStubs(cacheDir) }
        channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "credpivot/agent")
        channel.setMethodCallHandler(::handle)
    }

    private fun work(result: MethodChannel.Result, executor: ExecutorService = worker, action: () -> Any?) {
        if (bridgeDestroyed) { result.error("closed", "当前窗口已关闭", null); return }
        val generation = epoch.get()
        executor.execute {
            try {
                if (generation != epoch.get() || bridgeDestroyed) throw AgentFailure("locked", "保险库会话已结束")
                NativeAgent.claimUiSession(uiOwner)
                if (generation != epoch.get() || bridgeDestroyed) throw AgentFailure("locked", "保险库会话已结束")
                val value = action()
                main.post {
                    if (generation != epoch.get() || bridgeDestroyed) result.error("locked", "保险库会话已结束，请重新解锁", null)
                    else result.success(value)
                }
            } catch (error: Exception) {
                main.post { failure(result, error) }
            }
        }
    }

    private fun failure(result: MethodChannel.Result, error: Exception) {
        if (error is AgentFailure) result.error(error.code, error.message, error.details)
        else result.error("operation_failed", "操作失败，请重试", null)
    }

    private fun status(): JSONObject = verification.describeStatus(NativeAgent.call("status"))

    private fun webdavVersionConfig(location: String): JSONObject? {
        val app = NativeAgent.call("app_settings_get")
        if (!app.optBoolean("vault_exists") || app.optString("warning").isNotEmpty()) return null
        val config = app.optJSONObject("settings")?.optJSONObject("webdav") ?: return null
        if (config.optString("location") != location || !config.optBoolean("automatic")) return null
        val policy = NativeAgent.call("sync_policy_get", "location" to location)
        return config.takeIf { policy.optJSONObject("policy")?.optJSONObject("vault")?.optBoolean("download") == true }
    }

    private fun webdavRemoteVersion(location: String): Map<String, String>? {
        val config = webdavVersionConfig(location) ?: return null
        val rootValue = config.getString("root")
        val root = URL(rootValue)
        if (root.protocol != "https" || root.host.isEmpty() || root.userInfo != null ||
            root.query != null || root.ref != null || !root.path.endsWith('/')) return null
        val username = config.getString("username")
        val password = secure.read("webdav-$location") ?: return null
        val connection = try {
            val auth = "$username:".toByteArray(Charsets.UTF_8) + password
            try {
                (URL(root, "head.json").openConnection() as HttpsURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = false
                    useCaches = false
                    connectTimeout = 5_000
                    readTimeout = 5_000
                    setRequestProperty("Authorization", "Basic ${android.util.Base64.encodeToString(auth, android.util.Base64.NO_WRAP)}")
                }
            } finally { auth.fill(0) }
        } finally { password.fill(0) }
        try {
            val deadline = android.os.SystemClock.elapsedRealtime() + 10_000
            val status = connection.responseCode
            if (status == 429) {
                val delay = (connection.getHeaderField("Retry-After")?.toIntOrNull() ?: 120).coerceIn(60, 86400)
                throw AgentFailure("sync.errors.rateLimited", "sync.errors.rateLimited", mapOf("retry_after" to delay))
            }
            if (status != 200) return null
            val bytes = connection.inputStream.use { input ->
                val response = ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (true) {
                    if (android.os.SystemClock.elapsedRealtime() >= deadline || Thread.currentThread().isInterrupted) return null
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (response.size() + count > 64 * 1024) return null
                    response.write(buffer, 0, count)
                }
                response.toByteArray()
            }
            val head = JSONObject(bytes.toString(Charsets.UTF_8))
            if (head.optString("format") != "credpivot-sync" || head.optInt("version") !in 1..3) return null
            if (head.has("lineage")) {
                val sequence = head.optJSONObject("lineage")?.optLong("sequence") ?: return null
                if (sequence !in 1L..9_007_199_254_740_991L) return null
            }
            val revision = head.getString("revision")
            if (!UUID.fromString(revision).toString().equals(revision, ignoreCase = true)) return null
            val current = webdavVersionConfig(location) ?: return null
            if (current.optString("root") != rootValue || current.optString("username") != username) return null
            return mapOf("location" to location, "revision" to revision)
        } finally { connection.disconnect() }
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        when {
            call.method == "componentVersions" -> {
                val info = packageManager.getPackageInfo(packageName, 0)
                result.success(mapOf("app_version" to info.versionName, "app_build" to info.longVersionCode.toString()))
            }
            call.method == "startAgent" -> work(result) {
                if (NativeAgent.start() != 0) throw AgentFailure("agent_not_started", "启动本机 Agent 失败")
                verification.restorePolicy(); null
            }
            call.method == "agentIsRunning" -> work(result) { NativeAgent.isRunning() == 1 }
            call.method == "androidRestoreUnlockPolicy" -> work(result) { verification.restorePolicy() }
            call.method == "restartAgent" -> work(result) {
                NativeAgent.stop(); val started = NativeAgent.start() == 0
                if (started) verification.restorePolicy()
                started
            }
            call.method == "rehearseOvb" -> {
                val stage = rehearsalInput
                if (stage == null) { result.error("locked", "恢复演练已取消", null); return }
                work(result, rehearsalWorker) {
                    val request = JSONObject(call.arguments as String)
                    stage.borrow(request.getString("ovb_path")).use { fd ->
                        // The duplicate stays open throughout FFI: its number cannot be recycled.
                        request.put("ovb_path", "credpivot-anonymous-fd:${fd.fd}")
                        NativeAgent.rehearse(request)
                    }
                }
            }
            call.method == "releaseRehearsalInput" -> {
                val stage = rehearsalInput?.takeIf { it.ticket == call.arguments }
                dropRehearsalInput(stage) { error ->
                    if (error == null) result.success(null) else failure(result, error)
                }
            }
            call.method == "verifyS3Read" -> work(result, remoteVersionWorker) {
                NativeAgent.verifyS3Read(JSONObject(call.arguments as String))
            }
            call.method == "agentRequest" -> work(result) {
                val request = JSONObject(call.arguments as String)
                require(request.optString("type") !in setOf("vault_rehearse_ovb","sync_s3_verify")) { "Use the isolated worker" }
                val raw = NativeAgent.raw(request.toString())
                val response = JSONObject(raw)
                if (response.optString("type") == "ok") {
                    val vaultSwitched = request.optString("type") == "sync_apply" &&
                        response.optJSONObject("payload")?.optBoolean("vault_switched") == true
                    val bootstrapOpened = request.optString("type") == "sync_bootstrap_activate" &&
                        response.optJSONObject("payload")?.opt("bootstrap_activated") == true
                    if (vaultSwitched || bootstrapOpened || request.optString("type") in setOf("vault_create", "vault_create_from_template", "vault_change_password", "vault_reset_recovery_key", "vault_open_dir")) {
                        // 旧指纹材料不能跨保险库或主密码槽位变更继续使用。
                        try { secure.disableBiometric() } catch (_: Exception) {}
                    }
                    if (vaultSwitched || request.optString("type") in setOf("vault_create", "vault_create_from_template", "vault_change_password", "vault_reset_recovery_key", "vault_export_json")) verification.persistPolicy()
                    if (request.optString("type") == "status") {
                        verification.describeStatus(response.getJSONObject("payload"))
                    }
                }
                response.toString()
            }
            call.method == "unlockRestoredPassword" -> work(result) {
                val args=call.arguments as? Map<*,*> ?: throw AgentFailure("locked","")
                val id=args["vault_id"] as? String ?: throw AgentFailure("locked","")
                val gen=(args["generation"] as? Number)?.toLong() ?: throw AgentFailure("locked","")
                val password=args["password"] as? String ?: throw AgentFailure("locked","")
                NativeAgent.call("unlock_password","password" to password,"expected_vault_id" to id,"expected_generation" to gen)
                verification.persistPolicy(); true
            }
            call.method == "unlockPassword" -> work(result) {
                NativeAgent.call("unlock_password", "password" to call.arguments)
                verification.persistPolicy(); true
            }
            call.method == "unlockTouchId" || call.method == "unlockTouchIdAutomatically" || call.method == "authenticateTouchId" || call.method == "enableBiometric" -> {
                val automatic = call.method == "unlockTouchIdAutomatically"
                verification.authenticate(if (automatic) "unlockTouchId" else call.method,
                    call.arguments as? String ?: "验证 CredPivot 身份", result, automatic = automatic)
            }
            call.method == "cancelAuthentication" -> {
                verification.cancelAuthentication()
                result.success(null)
            }
            call.method == "disableBiometric" -> work(result) {
                NativeAgent.call("sync_control_authorize")
                secure.disableBiometric(); null
            }
            call.method == "lockVault" -> {
                epoch.incrementAndGet()
                verification.cancelAuthentication()
                work(result) { NativeAgent.call("lock"); null }
                cancelDocumentExport()
                dropRehearsalInput(rehearsalInput)
            }
            // Android 没有 SSH/Git/浏览器清单等系统配置需要撤销。
            call.method == "captureAppIntegrations" || call.method == "discardAppIntegrationCapture" || call.method == "undoAppIntegrations" -> result.success(null)
            call.method == "restartApp" -> {
                val launch = packageManager.getLaunchIntentForPackage(packageName)
                launch?.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK or android.content.Intent.FLAG_ACTIVITY_CLEAR_TASK)
                if (launch != null) startActivity(launch)
                result.success(null)
                android.os.Process.killProcess(android.os.Process.myPid())
            }
            call.method == "clearLocalSecrets" -> {
                secure.clearAll()
                if (call.arguments == "app") cacheDir.listFiles()?.forEach { it.deleteRecursively() }
                result.success(null)
            }
            call.method == "androidPaths" -> result.success(mapOf("home" to filesDir.absolutePath,
                "cache" to cacheDir.absolutePath,
                "vault" to File(filesDir, ".credpivot/vault").absolutePath,
                "biometric" to secure.biometricConfigured))
            call.method == "syncHostInfo" -> work(result) {
                val settings = NativeAgent.call("app_settings_get").getJSONObject("settings")
                val id = status().optString("vault_id")
                val custom = settings.optJSONObject("sync_host_names")?.optString(id).orEmpty()
                mapOf("sync_host_name" to custom.ifBlank { android.os.Build.MODEL },
                    "sync_host_name_override" to custom, "computer_name" to android.os.Build.MODEL)
            }
            call.method == "setSyncHostName" -> work(result) {
                val settings = NativeAgent.call("app_settings_get").getJSONObject("settings")
                val names = settings.optJSONObject("sync_host_names") ?: JSONObject()
                names.put(status().getString("vault_id"), (call.arguments as String).trim())
                settings.put("sync_host_names", names)
                NativeAgent.call("app_settings_set", "settings" to settings); null
            }
            call.method == "pickRehearsalOvb" -> {
                val limit = call.argument<Number>("ovb_limit_bytes")?.toLong()
                if (limit == null || limit <= 0) { result.error("file_size", "文件大小限制无效", null); return }
                if (documentResult != null || rehearsalInput != null) { result.error("busy", "已有文件选择或恢复演练", null); return }
                val stage = RehearsalInput()
                rehearsalInput = stage; rehearsalPicker = stage; rehearsalPickerEpoch = epoch.get()
                pickDocument(Intent(Intent.ACTION_OPEN_DOCUMENT).apply { addCategory(Intent.CATEGORY_OPENABLE); type = "*/*" },
                    result, readLimit = limit)
            }
            call.method == "pickOpenFile" -> pickDocument(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE); type = "*/*"
            }, result, readLimit = call.argument<Number>("ovb_limit_bytes")?.toLong() ?: BoundedDocumentInput.DEFAULT_BYTES)
            call.method == "endCloudTransfer" -> {
                val id=call.arguments as? String
                if (id==null || !runCatching{UUID.fromString(id).toString()==id}.getOrDefault(false)) { result.error("file_path","临时文件标识无效",null);return }
                rehearsalCloser.execute {
                    try {NativeAgent.endCloudTransfer(id);main.post {result.success(null)}}
                    catch (e:Exception) {main.post {failure(result,e)}}
                }
            }
            call.method == "androidExportDocument" -> {
                if (documentResult != null || activeExport != null) { result.error("busy", "已有文件选择或保存正在进行", null); return }
                exportPickerEpoch = epoch.get()
                val args = call.arguments as Map<*, *>
                val file = privateFile(args["path"] as String)
                documentSource = file
                pickDocument(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE); type = "application/octet-stream"
                    putExtra(Intent.EXTRA_TITLE, args["name"] as? String ?: "CredPivot.ovb")
                }, result)
            }
            call.method == "pickSaveFile" -> result.success(File(cacheDir, "export-${UUID.randomUUID()}").absolutePath)
            call.method == "readTextFile" -> work(result) {
                val file = privateFile(call.arguments as String)
                if (file.length() > 16 * 1024 * 1024) throw AgentFailure("file_size", "文件过大")
                try { file.readText() } finally {
                    if (file.parentFile == cacheDir && file.name.startsWith("import-")) file.delete()
                }
            }
            call.method == "writeTextFile" -> work(result) {
                val args = call.arguments as Map<*, *>
                privateFile(args["path"] as String).writeText(args["text"] as String); null
            }
            call.method == "copyConcealed" -> copySecret(call, result)
            call.method == "isMainWindowForeground" -> result.success(hasWindowFocus())
            call.method == "residentMemoryBytes" -> result.success(android.os.Debug.getPss().toLong() * 1024)
            call.method == "webdavReadRemoteVersion" -> work(result, remoteVersionWorker) {
                val location = call.argument<String>("location") ?: return@work null
                webdavRemoteVersion(location)
            }
            call.method in setOf("s3ReadCredentials", "s3StoreCredentials", "s3ForgetCredentials", "cloudReadCredential", "cloudStoreCredential", "cloudForgetCredential") -> work(result) {
                requireUnlocked()
                val args = call.arguments as? Map<*, *> ?: throw AgentFailure("sync.errors.configuration", "")
                val loc = args["location"] as? String ?: throw AgentFailure("sync.errors.configuration", "")
                if (!Regex("[a-f0-9]{64}").matches(loc)) throw AgentFailure("sync.errors.configuration", "")
                val reply = NativeAgent.call("app_settings_get")
                val config = reply.optJSONObject("settings") ?: throw AgentFailure("sync.errors.settingsRead", "")
                if (reply.optString("warning").isNotEmpty()) throw AgentFailure("sync.errors.settingsRead", "")
                if (args.containsKey("expected_vault_id") || args.containsKey("expected_generation")) {
                    val status=NativeAgent.call("status")
                    if (!status.optBoolean("unlocked") || args["expected_vault_id"] !is String ||
                        status.optString("vault_id") != args["expected_vault_id"] ||
                        (args["expected_generation"] as? Number)?.toLong() != status.optLong("vault_lock_generation",-1))
                        throw AgentFailure("locked","")
                }
                val revision = call.method.startsWith("cloud")
                val read = call.method == "s3ReadCredentials" || call.method == "cloudReadCredential"
                val current = config.optJSONObject(if (revision) "revision_cloud" else "aws_s3")
                val bound = current?.optString("location") == loc
                val available = current == null && config.optJSONObject(if(revision) "aws_s3" else "revision_cloud") == null && config.optJSONObject("webdav") == null && config.optJSONObject("google_drive") == null
                if (args["only_if_unbound"] == true && (call.method !in setOf("s3ForgetCredentials","cloudForgetCredential") || !available)) throw AgentFailure("sync.errors.configuration", "")
                if (!bound && (read || !available)) throw AgentFailure("sync.errors.configuration", "")
                val name = if(revision) "revision-cloud-$loc" else "aws-s3-$loc"
                when (call.method) {
                    "s3ReadCredentials", "cloudReadCredential" -> secure.read(name)?.let { bytes ->
                        try { requireUnlocked(); bytes.toString(Charsets.UTF_8) } finally { bytes.fill(0) }
                    }
                    "s3StoreCredentials", "cloudStoreCredential" -> {
                        val record = args["record"] as? String ?: throw AgentFailure("sync.errors.configuration", "")
                        val bytes = record.toByteArray(Charsets.UTF_8)
                        try {
                            if (bytes.isEmpty() || bytes.size > 32768) throw AgentFailure("sync.errors.configuration", "")
                            secure.write(name, bytes)
                        } finally { bytes.fill(0) }
                        null
                    }
                    else -> { secure.remove(name); null }
                }
            }
            call.method == "androidSecureRead" || call.method == "androidSecureReadForSyncCheck" -> work(result) {
                val location = call.arguments as String
                if (call.method == "androidSecureReadForSyncCheck") {
                    val access = NativeAgent.call("sync_compatibility_access")
                    if (access.optJSONObject("webdav")?.optString("location") != location) {
                        throw AgentFailure("sync_error", "sync.errors.configuration")
                    }
                } else requireUnlocked()
                val bytes = secure.read("webdav-$location")
                bytes?.let { try { it.toString(Charsets.UTF_8) } finally { it.fill(0) } }
            }
            call.method == "androidSecureWrite" -> work(result) {
                // 同步操作已在入口验证；不能在网络探测后再次消耗“仅本次”的授权。
                requireUnlocked()
                val args = call.arguments as Map<*, *>
                val name = "webdav-${args["location"] as String}"
                val bytes = (args["password"] as? String)?.toByteArray()
                if (bytes == null) secure.remove(name)
                else try { secure.write(name, bytes) } finally { bytes.fill(0) }
                null
            }
            call.method == "androidWebDavError" -> work(result) {
                val fields = call.arguments as Map<*, *>
                NativeAgent.webDavError(
                    (fields["operation"] as? Number)?.toInt() ?: 0,
                    (fields["phase"] as? Number)?.toInt() ?: 0,
                    (fields["directory"] as? Number)?.toInt() ?: 0,
                    (fields["status"] as? Number)?.toInt() ?: 0,
                    (fields["reason"] as? Number)?.toInt() ?: 0,
                )
                null
            }
            call.method == "androidDavParse" -> work(result) {
                try { AndroidDavXml.parse(call.arguments as ByteArray) }
                catch (error: AgentFailure) { throw error }
                catch (_: Exception) {
                    throw AgentFailure("sync.errors.directory", AndroidStrings(this).get(R.string.webdav_response_invalid))
                }
            }
            call.method == "androidSha256" -> work(result) {
                java.security.MessageDigest.getInstance("SHA-256").digest(call.arguments as ByteArray)
                    .joinToString("") { "%02x".format(it) }
            }
            call.method == "openHttpsUrl" -> {
                val uri = (call.arguments as? String)?.let { Uri.parse(it) }
                if (uri == null || uri.scheme != "https" || uri.host.isNullOrEmpty() || uri.userInfo != null) {
                    result.success(false)
                    return
                }
                result.success(runCatching {
                    startActivity(Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE))
                }.isSuccess)
            }
            call.method == "googleDriveAndroidAuthorize" -> {
                if (driveAuthorization != null) {
                    result.error("sync.errors.busy", null, null)
                    return
                }
                driveAuthorization = result
                val email = call.argument<String>("email")
                val interactive = call.argument<Boolean>("interactive") == true
                if (interactive || email != null) {
                    authorizeDriveAccount(result, email, interactive, call.argument<String>("expired_token"))
                } else {
                    finishDriveAuthorization(result, null, "sync.googleDrive.authorization")
                }
            }
            call.method == "scanQrImage" -> scanQrImage(result)
            call.method == "androidAutofillStatus" -> result.success(runCatching {
                getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices()
            }.getOrNull())
            call.method == "androidAutofillEnable" -> result.success(
                if (runCatching { openAutofillSettings() }.getOrDefault(false)) "opened" else "manual")
            call.method == "androidAutofillCheckStart" -> result.success(AutofillCheck.start())
            call.method == "androidAutofillCheckStop" -> {
                AutofillCheck.stop()
                result.success(null)
            }
            call.method == "androidAutofillCheckStatus" -> result.success(AutofillCheck.snapshot())
            call.method == "androidPasskeySupported" -> result.success(android.os.Build.VERSION.SDK_INT >= 34)
            call.method == "androidPasskeyStatus" -> {
                if (android.os.Build.VERSION.SDK_INT < 34) { result.success(null); return }
                // 部分系统的状态接口会抛异常；未知状态不能误报为“未启用”。
                result.success(runCatching {
                    getSystemService(android.credentials.CredentialManager::class.java)
                        ?.isEnabledCredentialProviderService(ComponentName(this, CredPivotCredentialService::class.java))
                }.getOrNull())
            }
            call.method == "androidPasskeyEnable" -> {
                if (android.os.Build.VERSION.SDK_INT < 34) { result.error("unsupported", "系统通行密钥提供方需要 Android 14 或更新版本", null); return }
                try {
                    // 使用官方入口，避免假定 ColorOS 等系统的设置 Activity 路径。
                    CredentialManager.create(this).createSettingsPendingIntent().send()
                    result.success("opened")
                } catch (_: Exception) { result.success("manual") }
            }
            call.method == "androidSystemSettings" -> {
                try {
                    startActivity(Intent(android.provider.Settings.ACTION_SETTINGS))
                    result.success(null)
                } catch (_: Exception) { result.error("settings", "无法打开系统设置，请手动打开设置并搜索自动填充、密码或通行密钥", null) }
            }
            else -> result.notImplemented()
        }
    }

    @Suppress("DEPRECATION")
    private fun openAutofillSettings(): Boolean {
        val manager = getSystemService(AutofillManager::class.java) ?: return false
        if (!manager.isAutofillSupported) return false
        val app = Uri.fromParts("package", packageName, null)
        if (!manager.hasEnabledAutofillServices() && runCatching {
            startActivityForResult(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, app), 101)
        }.isSuccess) return true
        // 定向入口不可用时，由 Flutter 展示自动填充的手动设置路径。
        return android.os.Build.VERSION.SDK_INT >= 35 && runCatching {
            startActivity(Intent(Settings.ACTION_CREDENTIAL_PROVIDER, app))
        }.isSuccess
    }

    private fun requireUnlocked() {
        if (!status().optBoolean("unlocked")) throw AgentFailure("locked", "请先解锁保险库")
    }

    private fun privateFile(path: String): File {
        val file = File(path).canonicalFile
        if (!file.toPath().startsWith(filesDir.canonicalFile.toPath()) && !file.toPath().startsWith(cacheDir.canonicalFile.toPath())) {
            throw AgentFailure("file_path", "只允许访问应用私有文件")
        }
        return file
    }

    private fun pickDocument(intent: Intent, result: MethodChannel.Result, fallback: Intent? = null,
                             readLimit: Long = BoundedDocumentInput.DEFAULT_BYTES) {
        if (documentResult != null) { result.error("busy", "文件选择尚未完成", null); return }
        if (readLimit <= 0) { result.error("file_size", "文件大小限制无效", null); return }
        documentReadLimit = readLimit
        documentResult = result
        try {
            try { startActivityForResult(intent, 100) }
            catch (error: Exception) {
                // 个别系统未提供或限制 Photo Picker 时，回退到按文件授权的选择器。
                // 只在启动失败时回退，用户取消后不能再次自动弹出选择器。
                if (fallback == null || (error !is ActivityNotFoundException && error !is SecurityException)) throw error
                startActivityForResult(fallback, 100)
            }
        }
        catch (error: Exception) {
            documentResult = null; documentSource = null; qrImage = false
            rehearsalPicker?.let { rehearsalPicker = null; dropRehearsalInput(it) }
            cameraImage?.delete(); cameraImage = null
            failure(result, error)
        }
    }

    private fun scanQrImage(result: MethodChannel.Result) {
        if (documentResult != null) { result.error("busy", "文件选择尚未完成", null); return }
        AlertDialog.Builder(this, R.style.CredentialDialogTheme).setTitle("导入 MFA 二维码")
            .setItems(arrayOf("从图片选择", "拍照识别")) { _, selected ->
                qrImage = true
                if (selected == 0) {
                    val document = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE); type = "image/*"
                    }
                    if (android.os.Build.VERSION.SDK_INT >= 33) {
                        // 系统只交付这一次选中的图片；不申请相册、视频或音频读取权限。
                        pickDocument(Intent(MediaStore.ACTION_PICK_IMAGES).apply { type = "image/*" }, result, document)
                    } else pickDocument(document, result)
                } else {
                    val file = File(cacheDir, "qr-camera-${UUID.randomUUID()}.jpg").apply { createNewFile() }
                    cameraImage = file
                    val uri = Uri.parse("content://$packageName.qr-image/${file.name}")
                    pickDocument(Intent(MediaStore.ACTION_IMAGE_CAPTURE).apply {
                        putExtra(MediaStore.EXTRA_OUTPUT, uri)
                        clipData = ClipData.newRawUri("CredPivot QR", uri)
                        addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }, result)
                    if (documentResult == null) { file.delete(); cameraImage = null; qrImage = false }
                }
            }.setNegativeButton(android.R.string.cancel) { _, _ -> result.success(emptyList<String>()) }
            .setOnCancelListener { result.success(emptyList<String>()) }.show()
    }

    @Deprecated("FlutterActivity uses the activity result callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == driveAuthorizationRequestCode && driveAuthorizationDeadline != null) {
            val result = driveAuthorization ?: return
            if (resultCode != RESULT_OK || data == null) {
                finishDriveAuthorization(result, null, "sync.googleDrive.cancelled")
            } else {
                try {
                    val authorization = Identity.getAuthorizationClient(this).getAuthorizationResultFromIntent(data)
                    finishDriveAuthorization(result, authorization.accessToken)
                } catch (_: Exception) {
                    finishDriveAuthorization(result, null, "sync.googleDrive.authorization")
                }
            }
            return
        }
        if (requestCode != 100) return
        val result = documentResult ?: return
        val source = documentSource
        val readLimit = documentReadLimit
        documentReadLimit = BoundedDocumentInput.DEFAULT_BYTES
        val scan = qrImage
        val captured = cameraImage
        qrImage = false; cameraImage = null
        documentSource = null
        val trial = rehearsalPicker
        if (trial != null) {
            // Only the actual picker may exempt onStop. Provider reads can be arbitrarily slow.
            rehearsalPicker = null; documentResult = null
            val generation = rehearsalPickerEpoch
            val uri = data?.data
            if (resultCode != RESULT_OK || uri == null || trial !== rehearsalInput || generation != epoch.get()) {
                dropRehearsalInput(trial); result.success(null); return
            }
            main.post {
                if (!bridgeDestroyed && trial === rehearsalInput && !isChangingConfigurations &&
                    !lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) lockBecauseBackgrounded()
            }
            rehearsalWorker.execute {
                try {
                    trial.copyFrom(contentResolver, uri, cacheDir, readLimit)
                    main.post {
                        if (bridgeDestroyed || generation != epoch.get() || trial !== rehearsalInput) {
                            dropRehearsalInput(trial); result.error("locked", "恢复演练已取消", null)
                        } else result.success(trial.ticket)
                    }
                } catch (e: Exception) {
                    main.post {
                        val ended = bridgeDestroyed || generation != epoch.get() || trial !== rehearsalInput
                        dropRehearsalInput(trial) {
                            if (ended) result.error("locked", "恢复演练已取消", null) else failure(result, e)
                        }
                    }
                }
            }
            return
        }
        if (source != null) {
            // Only the system chooser is exempt from background locking, never the provider transfer.
            documentResult = null
            val generation = exportPickerEpoch
            val uri = data?.data
            main.post {
                if (!bridgeDestroyed && generation == epoch.get() && documentResult == null &&
                    !isChangingConfigurations && !lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED))
                    lockBecauseBackgrounded()
            }
            if (resultCode != RESULT_OK || uri == null) { result.success(null); return }
            if (bridgeDestroyed || generation != epoch.get()) { result.error("locked", "保存已取消", null); return }
            exportDocument(source, uri, generation, result)
            return
        }
        if (resultCode != RESULT_OK || (data?.data == null && captured == null)) {
            captured?.delete(); documentResult = null; result.success(if (scan) emptyList<String>() else null); return
        }
        val uri = data?.data
        worker.execute {
            try {
                val path = if (captured != null) captured.absolutePath else {
                    val target = File(cacheDir, "import-${UUID.randomUUID()}")
                    try {
                        contentResolver.openInputStream(requireNotNull(uri))?.use { input -> target.outputStream().use { output ->
                            try { BoundedDocumentInput.copy(input, output, readLimit) }
                            catch (_: BoundedDocumentInput.TooLarge) {
                                throw AgentFailure("file_size", "文件超过 ${readLimit / (1024 * 1024)} MiB 限制")
                            }
                        } } ?: throw AgentFailure("file_read", "无法读取选定的文件")
                        target.absolutePath
                    } catch (error: Exception) { target.delete(); throw error }
                }
                val response = if (scan) {
                    val image = File(path)
                    try { QrImageDecoder.decode(image) } finally { image.delete() }
                } else path
                main.post { documentResult = null; result.success(response) }
            } catch (error: Exception) { captured?.delete(); main.post { documentResult = null; failure(result, error) } }
        }
    }

    private fun exportDocument(source: File, uri: Uri, generation: Long, result: MethodChannel.Result) {
        val transfer = DocumentExport()
        val signal = CancellationSignal()
        activeExport = transfer; exportSignal = signal; exportReply = result
        exportIo.execute {
            val problem = try {
                transfer.checkCurrent()
                source.inputStream().use { input ->
                    val fd = contentResolver.openFileDescriptor(uri, "wt", signal)
                        ?: throw AgentFailure("file_write", "无法写入选定的文件")
                    transfer.copy(input, ParcelFileDescriptor.AutoCloseOutputStream(fd))
                }
                null
            } catch (error: Exception) { error }
            main.post {
                if (activeExport !== transfer) return@post
                activeExport = null; exportSignal = null
                val reply = exportReply
                exportReply = null
                if (reply == null || bridgeDestroyed) return@post
                if (transfer.isCancelled || generation != epoch.get()) {
                    reply.error("locked", "保存已取消；选定位置可能有未写完的文件，请勿使用", null)
                } else if (problem != null) {
                    reply.error("file_write", "保存失败；选定位置可能有未写完的文件，请勿使用", null)
                } else {
                    source.delete() // The private staging copy only; never delete a user's selected URI.
                    reply.success(uri.toString())
                }
            }
        }
    }

    private fun cancelDocumentExport() {
        val transfer = activeExport ?: return
        if (transfer.isCancelled) return
        val signal = exportSignal
        exportSignal = null
        transfer.invalidate()
        val reply = exportReply
        exportReply = null
        // Do not leave Flutter waiting on an uncooperative provider or accumulate queued retries.
        // The writer retains its single slot until it exits; a new export fails busy meanwhile.
        if (!bridgeDestroyed) reply?.error("locked", "保存已取消；选定位置可能有未写完的文件，请勿使用", null)
        // Binder cancellation and close may block too; neither runs on main or the vault worker.
        if (signal != null) rehearsalCloser.execute { try { signal.cancel() } catch (_: Exception) {} }
        rehearsalCloser.execute { try { transfer.closeActive() } catch (_: Exception) {} }
    }

    private fun authorizeDriveAccount(result: MethodChannel.Result, email: String?, interactive: Boolean, expiredToken: String?) {
        try {
            val client = Identity.getAuthorizationClient(this)
            val request = AuthorizationRequest.builder()
                .setRequestedScopes(listOf(Scope("https://www.googleapis.com/auth/drive.file")))
                .setOptOutIncludingGrantedScopes(true)
                .apply {
                    if (interactive) setPrompt(AuthorizationRequest.Prompt.SELECT_ACCOUNT)
                    else setAccount(Account(requireNotNull(email), "com.google"))
                }
                .build()
            val authorize = {
                client.authorize(request).addOnSuccessListener { authorization ->
                    if (driveAuthorization !== result) return@addOnSuccessListener
                    val pending = authorization.pendingIntent
                    if (pending == null || !interactive) finishDriveAuthorization(result, authorization.accessToken)
                    else {
                        val deadline = Runnable { finishDriveAuthorization(result, null, "sync.googleDrive.cancelled") }
                        driveAuthorizationDeadline = deadline
                        main.postDelayed(deadline, 120_000)
                        try { startIntentSenderForResult(pending.intentSender, driveAuthorizationRequestCode, null, 0, 0, 0) }
                        catch (_: Exception) { finishDriveAuthorization(result, null, "sync.googleDrive.authorization") }
                    }
                }.addOnFailureListener { error ->
                    val key = if ((error as? ApiException)?.statusCode == CommonStatusCodes.DEVELOPER_ERROR)
                        "sync.googleDrive.buildConfig" else "sync.googleDrive.authorization"
                    finishDriveAuthorization(result, null, key)
                }
            }
            if (expiredToken == null) authorize()
            else client.clearToken(ClearTokenRequest.builder()
                .setToken(expiredToken).build()).addOnCompleteListener { authorize() }
        } catch (_: Exception) {
            finishDriveAuthorization(result, null, "sync.googleDrive.authorization")
        }
    }

    private fun finishDriveAuthorization(result: MethodChannel.Result, token: String?, error: String = "sync.googleDrive.authorization") {
        if (driveAuthorization !== result) return
        driveAuthorization = null
        driveAuthorizationDeadline?.let {
            main.removeCallbacks(it)
            // 超时后晚到的系统结果不能交给下一次授权。
            driveAuthorizationRequestCode = if (driveAuthorizationRequestCode == 65535) 102 else driveAuthorizationRequestCode + 1
        }
        driveAuthorizationDeadline = null
        if (!bridgeDestroyed) finishDeferredLock()
        if (token.isNullOrEmpty()) result.error(error, null, null)
        else result.success(token)
    }

    private fun copySecret(call: MethodCall, result: MethodChannel.Result) {
        val args = call.arguments as Map<*, *>
        val secret = args["secret"] as String
        val generation = (args["vault_lock_generation"] as Number).toLong()
        work(object : MethodChannel.Result {
            override fun error(code: String, message: String?, details: Any?) = result.error(code, message, details)
            override fun notImplemented() = result.notImplemented()
            override fun success(value: Any?) {
                val clipboard = getSystemService(ClipboardManager::class.java)
                val token = UUID.randomUUID().toString()
                val clip = ClipData.newPlainText(token, secret)
                clip.description.extras = PersistableBundle().apply { putBoolean("android.content.extra.IS_SENSITIVE", true) }
                clipboard.setPrimaryClip(clip); clipboardToken = token
                val delay = (value as Number).toLong() * 1000
                clipboardExpiresAt = android.os.SystemClock.elapsedRealtime() + delay
                main.postDelayed({
                    clearExpiredClipboard()
                }, delay)
                result.success(null)
            }
        }) {
            val state = status()
            if (!state.optBoolean("unlocked") || state.optLong("vault_lock_generation") != generation) throw AgentFailure("locked", "保险库会话已结束")
            NativeAgent.call("app_settings_get").getJSONObject("settings").getLong("clipboard_clear_seconds")
        }
    }

    override fun onResume() {
        super.onResume()
        lockAfterPrompt = false
        NativeAgent.activateUiSession(uiOwner)
        if (!worker.isShutdown) worker.execute { try { NativeAgent.claimUiSession(uiOwner) } catch (_: AgentFailure) {} }
        clearExpiredClipboard()
        if (::channel.isInitialized) channel.invokeMethod("onAppForeground", null)
    }

    private fun clearExpiredClipboard() {
        val token = clipboardToken ?: return
        if (android.os.SystemClock.elapsedRealtime() < clipboardExpiresAt) return
        // Android 限制后台读取剪贴板；后台未能清理时，回到前台再补清理，并保护其他 App 新复制的内容。
        val clipboard = getSystemService(ClipboardManager::class.java)
        if (clipboard.primaryClipDescription?.label == token) clipboard.clearPrimaryClip()
    }

    override fun onStop() {
        super.onStop()
        // 系统文件选择是用户主动发起的流程；其他离开 App 的情况立即清除当前授权。
        if (!isChangingConfigurations && documentResult == null && ::channel.isInitialized) {
            // 指纹框和 Google 授权页属于本次操作，等待返回或超时再判断是否锁库。
            if (driveAuthorizationDeadline != null || (::verification.isInitialized && verification.isPrompting())) {
                lockAfterPrompt = true
                return
            }
            lockBecauseBackgrounded()
        }
    }

    private fun finishDeferredLock() {
        if (!lockAfterPrompt || !::channel.isInitialized) return
        // 系统回调可能先于前台恢复，等到下一次主线程调度再检查生命周期。
        main.post {
            if (bridgeDestroyed || !lockAfterPrompt || !::channel.isInitialized) return@post
            if (driveAuthorizationDeadline != null || (::verification.isInitialized && verification.isPrompting())) return@post
            if (lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) {
                lockAfterPrompt = false
                return@post
            }
            lockBecauseBackgrounded()
        }
    }

    private fun lockBecauseBackgrounded() {
        lockAfterPrompt = false
        driveAuthorization?.let { finishDriveAuthorization(it, null, "sync.googleDrive.cancelled") }
        NativeAgent.deactivateUiSession(uiOwner)
        epoch.incrementAndGet(); verification.cancelAuthentication()
        channel.invokeMethod("onVaultLocked", null)
        worker.execute { try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {} }
        cancelDocumentExport()
        dropRehearsalInput(rehearsalInput)
        worker.execute { clearTransferCache() }
    }

    private fun dropRehearsalInput(stage: RehearsalInput?, done: (Exception?) -> Unit = {}) {
        if (stage == null) { done(null); return }
        if (stage === rehearsalInput) rehearsalInput = null
        if (!stage.invalidate()) { done(null); return }
        rehearsalCloser.execute {
            val error = try { stage.close(); null } catch (e: Exception) { e }
            main.post { done(error) }
        }
    }

    private fun clearTransferCache() {
        cacheDir.listFiles()?.filter { it.isFile && (it.name.startsWith("import-") || it.name.startsWith("export-") || it.name.startsWith("backup-") || it.name.startsWith("qr-camera-")) }
            ?.forEach { it.delete() }
    }

    override fun onDestroy() {
        bridgeDestroyed = true
        driveAuthorization?.let { finishDriveAuthorization(it, null, "sync.googleDrive.cancelled") }
        NativeAgent.deactivateUiSession(uiOwner, lockWhenLast = !isChangingConfigurations)
        if (!isChangingConfigurations) {
            worker.execute { try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {} }
        }
        verification.cancelAuthentication()
        if (::channel.isInitialized) channel.setMethodCallHandler(null)
        dropRehearsalInput(rehearsalInput)
        cancelDocumentExport()
        exportIo.shutdown()
        rehearsalCloser.shutdown()
        rehearsalWorker.shutdown()
        remoteVersionWorker.shutdownNow()
        worker.shutdown()
        super.onDestroy()
    }
}
