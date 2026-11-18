package com.credpivot.android

import android.util.Base64
import androidx.credentials.provider.CallingAppInfo
import org.json.JSONArray
import org.json.JSONObject
import java.net.IDN
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

internal object PasskeyCaller {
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

    fun browserOrigin(info: CallingAppInfo): String? {
        val value = try { info.getOrigin(allowlist) } catch (error: Exception) {
            throw AgentFailure("caller_untrusted", "浏览器 ${info.packageName} 的签名不在信任列表中，不能使用网页通行密钥；主密码验证无法解除此限制",
                JSONObject().put("package_name", info.packageName).put("exception_type", error.javaClass.simpleName))
        }
        if (value != null) {
            val uri = android.net.Uri.parse(value)
            if (uri.scheme != "https" || uri.host.isNullOrEmpty() || !uri.userInfo.isNullOrEmpty() ||
                !uri.path.isNullOrEmpty() || uri.query != null || uri.fragment != null) throw AgentFailure("origin_invalid", "网页来源格式无效，要求 HTTPS origin 且不包含路径、查询参数或片段",
                    JSONObject().put("origin_scheme", uri.scheme).put("origin_host", uri.host).put("origin_port", uri.port)
                        .put("origin_has_user_info", !uri.userInfo.isNullOrEmpty()).put("origin_has_path", !uri.path.isNullOrEmpty())
                        .put("origin_has_query", uri.query != null).put("origin_has_fragment", uri.fragment != null))
        }
        return value
    }

    fun origin(info: CallingAppInfo, rp: String, clientHash: ByteArray?): String {
        val host = IDN.toASCII(rp, IDN.USE_STD3_ASCII_RULES).lowercase()
        if (rp != host || host.length > 253 || !host.contains('.') || host.contains('/') || host.contains(':')) throw AgentFailure("rp_invalid", "网站标识无效")
        val browserOrigin = browserOrigin(info)
        if (browserOrigin != null) {
            val uri = android.net.Uri.parse(browserOrigin)
            val details = JSONObject().put("origin", browserOrigin).put("origin_host", uri.host)
                .put("rp_id", rp).put("normalized_rp_id", host)
                .put("origin_host_matches_rp_id", uri.host == host)
                .put("client_data_hash_present", clientHash != null)
                .put("client_data_hash_bytes", clientHash?.size ?: JSONObject.NULL)
                .put("expected_client_data_hash_bytes", 32)
            // 当前 Android 层仅接受主机与 RP 完全一致；分开报告域名限制和浏览器传参错误。
            if (uri.host != host) throw AgentFailure("origin_rp_mismatch", "网页域名与通行密钥 RP ID 不一致", details)
            // 未提供 hash 时由核心生成 clientDataJSON；已提供的值必须是 SHA-256 的长度。
            if (clientHash != null && clientHash.size != 32) throw AgentFailure("client_data_hash_invalid", "浏览器提供的 clientDataHash 长度错误，要求 32 字节", details)
            return browserOrigin
        }
        if (clientHash != null) throw AgentFailure("caller_untrusted", "原生应用不能替代浏览器指定客户端数据")
        val certificates = info.signingInfo.apkContentsSigners
        if (certificates.size != 1) throw AgentFailure("caller_signature", "无法确认应用发布签名")
        val digest = MessageDigest.getInstance("SHA-256").digest(certificates[0].toByteArray())
        verifyAssetLinks(host, info.packageName, fingerprint(digest))
        return "android:apk-key-hash:" + Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    fun fingerprint(digest: ByteArray): String = digest.joinToString(":") { "%02X".format(it) }

    fun isTrustedBrowser(packageName: String, fingerprint: String): Boolean = browsers[packageName] == fingerprint

    fun verifyAssetLinks(host: String, packageName: String, fingerprint: String, timeoutMs: Int = 8000) {
        val connection = URL("https://$host/.well-known/assetlinks.json").openConnection() as HttpsURLConnection
        connection.instanceFollowRedirects = false; connection.connectTimeout = timeoutMs; connection.readTimeout = timeoutMs
        try {
            if (connection.responseCode != 200) throw AgentFailure("asset_links", "该网站未授权此 Android 应用使用其通行密钥")
            val bytes = connection.inputStream.use { input ->
                val buffer = java.io.ByteArrayOutputStream()
                val block = ByteArray(4096)
                while (true) {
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
        } finally { connection.disconnect() }

    }
}
