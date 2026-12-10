package com.credpivot.android

import android.net.Uri
import android.os.SystemClock
import android.util.Base64
import androidx.credentials.provider.CallingAppInfo
import org.json.JSONArray
import org.json.JSONObject
import java.net.IDN
import java.net.URL
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

internal object PasskeyCaller {
    data class Source(val origin: String, val relatedOriginsDocument: String? = null)

    private const val RELATED_ORIGIN_TIMEOUT_MS = 5000L
    private const val MAX_RELATED_ORIGIN_BYTES = 16 * 1024
    private val redirectStatuses = setOf(301, 302, 303, 307, 308)
    private val relatedOriginWorkers = ThreadPoolExecutor(
        0, 2, 30, TimeUnit.SECONDS, SynchronousQueue<Runnable>(),
        { work -> Thread(work, "credpivot-passkey-lookup").apply { isDaemon = true } },
    )
    private val relatedOriginCleanup = Executors.newSingleThreadExecutor { work ->
        Thread(work, "credpivot-passkey-disconnect").apply { isDaemon = true }
    }

    // 固定浏览器包名及发布签名，不能仅凭包名信任调用方声明的网页 origin。
    // 来源：https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
    private val browsers = mapOf(
        "com.android.chrome" to "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83",
        "com.chrome.beta" to "DA:63:3D:34:B6:9E:63:AE:21:03:B4:9D:53:CE:05:2F:C5:F7:F3:C5:3A:AB:94:FD:C2:A2:08:BD:FD:14:24:9C",
        "org.mozilla.firefox" to "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04",
        // 从本机红雨见 APK 提取并通过 apksigner 验证的证书，同时约束包名避免信任其他应用。
        "com.yjllq.chrome.beta" to "50:A5:19:BD:C0:FF:8B:BE:59:06:5A:2B:88:86:7C:9D:BA:7B:79:5C:CF:2F:1F:9D:33:B5:B4:BF:58:34:0C:32",
    )
    private val allowlist = JSONObject().put("apps", JSONArray(browsers.map { (name, fingerprint) ->
        JSONObject().put("type", "android").put("info", JSONObject().put("package_name", name)
            .put("signatures", JSONArray().put(JSONObject().put("build", "release").put("cert_fingerprint_sha256", fingerprint))))
    })).toString()

    fun browserOrigin(info: CallingAppInfo, allowRootPath: Boolean = false): String? {
        val value = try { info.getOrigin(allowlist) } catch (error: Exception) {
            throw AgentFailure("caller_untrusted", "浏览器 ${info.packageName} 的签名不在信任列表中，不能使用网页通行密钥；主密码验证无法解除此限制",
                JSONObject().put("package_name", info.packageName).put("exception_type", error.javaClass.simpleName))
        } ?: return null
        val uri = Uri.parse(value)
        // 浏览器可能按 URL 序列化来源；只接受空路径或字面根路径。
        val rootPath = allowRootPath && uri.encodedPath == "/"
        if (uri.scheme != "https" || uri.host.isNullOrEmpty() || !uri.userInfo.isNullOrEmpty() ||
            (!uri.encodedPath.isNullOrEmpty() && !rootPath) || uri.query != null || uri.fragment != null) throw AgentFailure("origin_invalid", "网页来源格式无效，要求 HTTPS origin 且不包含路径、查询参数或片段",
                JSONObject().put("origin_scheme", uri.scheme).put("origin_host", uri.host).put("origin_port", uri.port)
                    .put("origin_has_user_info", !uri.userInfo.isNullOrEmpty()).put("origin_has_path", !uri.encodedPath.isNullOrEmpty())
                    .put("origin_has_query", uri.query != null).put("origin_has_fragment", uri.fragment != null))
        return if (rootPath) value.removeSuffix("/") else value
    }

    fun origin(info: CallingAppInfo, rp: String, clientHash: ByteArray?, current: () -> Boolean): Source {
        val host = IDN.toASCII(rp, IDN.USE_STD3_ASCII_RULES).lowercase()
        if (rp != host || host.length > 253 || !host.contains('.') || host.contains('/') || host.contains(':')) throw AgentFailure("rp_invalid", "网站标识无效")
        val browserOrigin = browserOrigin(info, allowRootPath = true)
        if (browserOrigin != null) {
            val uri = Uri.parse(browserOrigin)
            val originHost = uri.host.orEmpty().lowercase()
            val details = JSONObject().put("origin", browserOrigin).put("origin_host", uri.host)
                .put("rp_id", rp).put("normalized_rp_id", host)
                .put("origin_host_matches_rp_id", uri.host == host)
                .put("client_data_hash_present", clientHash != null)
                .put("client_data_hash_bytes", clientHash?.size ?: JSONObject.NULL)
                .put("expected_client_data_hash_bytes", 32)
            // 未提供 hash 时由核心生成 clientDataJSON；已提供的值必须是 SHA-256 的长度。
            if (clientHash != null && clientHash.size != 32) throw AgentFailure("client_data_hash_invalid", "浏览器提供的 clientDataHash 长度错误，要求 32 字节", details)
            // 父域是否可注册由 Rust 核心用 PSL 判断。其他域名须由 RP 的公开声明授权。
            if (originHost == host || originHost.endsWith(".$host")) return Source(browserOrigin)
            val declaration = try {
                fetchRelatedOrigins(host, current)
            } catch (_: TimeoutException) {
                throw AgentFailure("related_origins_timeout", "读取通行密钥关联来源声明超时", details)
            } catch (_: Exception) {
                null
            } ?: throw AgentFailure("related_origins_unavailable", "找不到可用的通行密钥关联来源声明", details)
            return Source(browserOrigin, declaration)
        }
        if (clientHash != null) throw AgentFailure("caller_untrusted", "原生应用不能替代浏览器指定客户端数据")
        val certificates = info.signingInfo.apkContentsSigners
        if (certificates.size != 1) throw AgentFailure("caller_signature", "无法确认应用发布签名")
        val digest = MessageDigest.getInstance("SHA-256").digest(certificates[0].toByteArray())
        verifyAssetLinks(host, info.packageName, fingerprint(digest), current = current)
        return Source("android:apk-key-hash:" + Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING))
    }

    private fun fetchRelatedOrigins(host: String, current: () -> Boolean): String? {
        if (host.substringAfterLast('.').firstOrNull()?.let { it in 'a'..'z' } != true) return null
        return boundedLookup(RELATED_ORIGIN_TIMEOUT_MS, current) { deadline, active ->
            readRelatedOrigins(host, deadline, active)
        }
    }

    private fun <T> boundedLookup(timeoutMs: Long, current: () -> Boolean,
                                  lookup: (Long, AtomicReference<HttpsURLConnection>) -> T): T {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        val active = AtomicReference<HttpsURLConnection>()
        if (!current()) throw java.util.concurrent.CancellationException()
        val task = relatedOriginWorkers.submit<T> {
            if (!current() || SystemClock.elapsedRealtime() >= deadline) throw TimeoutException()
            lookup(deadline, active)
        }
        return LookupDeadline.await(task, deadline, { SystemClock.elapsedRealtime() }, { current() }) {
            active.getAndSet(null)?.let { connection ->
                relatedOriginCleanup.execute { connection.disconnect() }
            }
        }
    }

    private fun readRelatedOrigins(
        host: String, deadline: Long, activeConnection: AtomicReference<HttpsURLConnection>,
    ): String? {
        var url = URL("https://$host/.well-known/webauthn")
        repeat(21) {
            val connection = url.openConnection() as HttpsURLConnection
            activeConnection.set(connection)
            try {
                val remaining = (deadline - SystemClock.elapsedRealtime()).toInt()
                if (remaining <= 0 || Thread.currentThread().isInterrupted) return null
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                connection.connectTimeout = remaining
                connection.readTimeout = remaining
                when (connection.responseCode) {
                    in redirectStatuses -> {
                        val location = connection.getHeaderField("Location") ?: return null
                        val target = URL(url, location)
                        if (target.protocol != "https" || target.host.isEmpty() || target.userInfo != null) return null
                        url = target
                    }
                    200 -> {
                        if (!connection.contentType?.substringBefore(';')?.trim().equals("application/json", ignoreCase = true)) return null
                        val bytes = connection.inputStream.use { input ->
                            val buffer = java.io.ByteArrayOutputStream()
                            val block = ByteArray(4096)
                            while (SystemClock.elapsedRealtime() < deadline) {
                                val count = input.read(block)
                                if (count < 0) break
                                if (buffer.size() + count > MAX_RELATED_ORIGIN_BYTES) return null
                                buffer.write(block, 0, count)
                            }
                            buffer.toByteArray()
                        }
                        if (SystemClock.elapsedRealtime() >= deadline) return null
                        // 把正文交给 Agent 严格解析，避免 JSONObject 接受非标准 JSON。
                        return Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
                    }
                    else -> return null
                }
            } finally {
                activeConnection.compareAndSet(connection, null)
                connection.disconnect()
            }
        }
        return null
    }

    fun fingerprint(digest: ByteArray): String = digest.joinToString(":") { "%02X".format(it) }

    fun isTrustedBrowser(packageName: String, fingerprint: String): Boolean = browsers[packageName] == fingerprint

    fun verifyAssetLinks(host: String, packageName: String, fingerprint: String, timeoutMs: Int = 8000,
                         current: () -> Boolean) {
        boundedLookup(timeoutMs.toLong(), current) { deadline, active ->
            readAssetLinks(host, packageName, fingerprint, deadline, active, current)
        }
    }

    private fun readAssetLinks(host: String, packageName: String, fingerprint: String, deadline: Long,
                               active: AtomicReference<HttpsURLConnection>, current: () -> Boolean) {
        val connection = URL("https://$host/.well-known/assetlinks.json").openConnection() as HttpsURLConnection
        active.set(connection)
        try {
            val remaining = (deadline - SystemClock.elapsedRealtime()).toInt()
            if (remaining <= 0 || !current() || Thread.currentThread().isInterrupted) throw TimeoutException()
            connection.instanceFollowRedirects = false
            connection.connectTimeout = remaining; connection.readTimeout = remaining
            if (connection.responseCode != 200) throw AgentFailure("asset_links", "该网站未授权此 Android 应用使用其通行密钥")
            val bytes = connection.inputStream.use { input ->
                val buffer = java.io.ByteArrayOutputStream()
                val block = ByteArray(4096)
                while (true) {
                    if (!current() || Thread.currentThread().isInterrupted || SystemClock.elapsedRealtime() >= deadline) throw TimeoutException()
                    val count = input.read(block); if (count < 0) break
                    if (buffer.size() + count > 256 * 1024) throw AgentFailure("asset_links", "网站关联文件过大")
                    buffer.write(block, 0, count)
                }
                buffer.toByteArray()
            }
            val statements = JSONArray(bytes.toString(Charsets.UTF_8))
            val valid = (0 until statements.length()).any { index ->
                val statement = statements.optJSONObject(index) ?: return@any false
                val target = statement.optJSONObject("target") ?: return@any false
                val relations = statement.optJSONArray("relation") ?: JSONArray()
                val signatures = target.optJSONArray("sha256_cert_fingerprints") ?: JSONArray()
                target.optString("namespace") == "android_app" && target.optString("package_name") == packageName &&
                    (0 until relations.length()).any { relations.optString(it) == "delegate_permission/common.get_login_creds" } &&
                    (0 until signatures.length()).any { signatures.optString(it).equals(fingerprint, true) }
            }
            if (!valid) throw AgentFailure("asset_links", "网站未同时授权此应用的包名和发布签名")
        } finally {
            active.compareAndSet(connection, null)
            connection.disconnect()
        }
    }
}
