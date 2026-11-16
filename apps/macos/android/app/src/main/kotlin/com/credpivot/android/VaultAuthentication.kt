package com.credpivot.android

import android.app.Activity
import android.app.AlertDialog
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import android.widget.EditText
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.util.concurrent.ExecutorService

/** App 和系统填充共用验证，避免两套主密码周期或生物识别规则。 */
internal class VaultAuthentication(
    private val activity: Activity,
    private val secure: SecureStore,
    private val worker: ExecutorService,
    private val currentEpoch: () -> Long,
) {
    private val strings = AndroidStrings(activity)
    private val main = Handler(Looper.getMainLooper())
    private var authentication: CancellationSignal? = null
    private var policyIssue: String? = null
    private fun status() = NativeAgent.call("status")
    private fun failure(result: MethodChannel.Result, error: Exception) {
        if (error is AgentFailure) result.error(error.code,
            if (error.code == "bad_unlock") strings.get(R.string.authentication_password_wrong) else error.message, error.details)
        else result.error("authentication_failed", strings.get(R.string.authentication_failed), null)
    }
    private fun work(result: MethodChannel.Result, action: () -> Any?) {
        val epoch = currentEpoch()
        worker.execute {
            try {
                if (epoch != currentEpoch()) throw AgentFailure("locked", "验证已取消")
                val value = action()
                main.post { if (epoch == currentEpoch()) result.success(value) else result.success(false) }
            } catch (error: Exception) { main.post { failure(result, error) } }
        }
    }
    private fun policy(): JSONObject? {
        val bytes = secure.read("unlock-policy") ?: return null
        return try { JSONObject(bytes.toString(Charsets.UTF_8)) } finally { bytes.fill(0) }
    }

    fun restorePolicy(): Boolean {
        try {
            val state = status()
            // Agent 仍驻留时保留较新的解锁时间，不能用磁盘旧策略覆盖它。
            if (state.has("master_password_reason") && state.optString("master_password_reason") != "policy_missing") return true
            val stored = policy()
            if (stored == null) { policyIssue = "policy_missing"; return false }
            val accepted = NativeAgent.call("local_unlock_policy_set", "policy" to stored).optBoolean("configured")
            policyIssue = if (accepted) null else "policy_mismatch"
            return accepted
        } catch (_: Exception) {
            policyIssue = "policy_unavailable"
            return false
        }
    }

    fun describeStatus(state: JSONObject): JSONObject {
        var issue = policyIssue
        val configured = try { secure.biometricConfigured } catch (_: Exception) { issue = "key_unavailable"; false }
        state.put("local_unlock_configured", configured)
        state.put("local_unlock_reason", if (!configured) {
            if (secure.hasBiometricRecord) "key_unavailable"
            else if (issue == "policy_save_failed" || issue == "key_unavailable") issue else "not_configured"
        }
            else if (state.optBoolean("master_password_required")) issue ?: state.optString("master_password_reason", "policy_missing")
            else JSONObject.NULL)
        return state
    }

    fun persistPolicy() {
        // 主密码已验证成功；生物识别偏好保存失败不能把已完成的解锁或建库报告成失败。
        try {
            val material = NativeAgent.call("local_unlock_material").getJSONObject("material")
            val bytes = material.getJSONObject("policy").toString().toByteArray()
            try { secure.write("unlock-policy", bytes) } finally { bytes.fill(0) }
            policyIssue = null
        } catch (error: Exception) {
            // 切页或锁库导致材料读取被拒绝，不代表已保存的指纹材料失效。
            if (error is AgentFailure && error.code == "locked") return
            policyIssue = "policy_save_failed"
            try { secure.disableBiometric() } catch (_: Exception) {}
        }
    }

    // API 28 没有 BiometricManager；保留该系统版本的指纹能力检测。
    @Suppress("DEPRECATION")
    private fun biometricAvailable(): Boolean {
        if (android.os.Build.VERSION.SDK_INT >= 29) {
            val manager = activity.getSystemService(android.hardware.biometrics.BiometricManager::class.java) ?: return false
            return if (android.os.Build.VERSION.SDK_INT >= 30) {
                manager.canAuthenticate(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                    android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS
            } else manager.canAuthenticate() == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS
        }
        val manager = activity.getSystemService(android.hardware.fingerprint.FingerprintManager::class.java)
        return manager?.isHardwareDetected == true && manager.hasEnrolledFingerprints()
    }

    /** 系统凭据请求先建立自己的会话，再沿用 App 的解锁策略，成功后继续原请求。 */
    fun unlock(owner: String, mode: String, reason: String, callback: MethodChannel.Result) {
        work(object : MethodChannel.Result {
            override fun success(value: Any?) {
                when (value) {
                    "unlocked" -> callback.success(true)
                    "locked" -> authenticate(mode, reason, callback)
                    else -> callback.success(false)
                }
            }
            override fun error(code: String, message: String?, details: Any?) = callback.error(code, message, details)
            override fun notImplemented() = callback.notImplemented()
        }) {
            check(NativeAgent.initialize(activity.filesDir.absolutePath, activity.cacheDir.absolutePath) == 0)
            NativeAgent.claimUiSession(owner)
            if (NativeAgent.isRunning() != 1 && NativeAgent.start() != 0) throw AgentFailure("agent_start", "Agent 启动失败")
            restorePolicy()
            val state = status()
            if (mode != "password" && state.optBoolean("unlocked") && !state.optBoolean("master_password_required")) "unlocked" else "locked"
        }
    }

    fun authenticate(mode: String, reason: String, callback: MethodChannel.Result) {
        if (authentication != null) { callback.error("auth_busy", strings.get(R.string.authentication_busy), null); return }
        val generation = currentEpoch()
        val cancellation = CancellationSignal()
        val completed = java.util.concurrent.atomic.AtomicBoolean(false)
        val passwordStarted = java.util.concurrent.atomic.AtomicBoolean(false)
        val result = object : MethodChannel.Result {
            override fun success(value: Any?) {
                if (completed.compareAndSet(false, true)) {
                    finishAuthentication(cancellation)
                    callback.success(if (cancellation.isCanceled || generation != currentEpoch()) false else value)
                }
            }
            override fun error(code: String, message: String?, details: Any?) {
                if (completed.compareAndSet(false, true)) {
                    finishAuthentication(cancellation)
                    if (cancellation.isCanceled || generation != currentEpoch()) callback.success(false)
                    else callback.error(code, message, details)
                }
            }
            override fun notImplemented() {
                if (completed.compareAndSet(false, true)) { finishAuthentication(cancellation); callback.notImplemented() }
            }
        }
        authentication = cancellation
        fun active() = !completed.get() && !cancellation.isCanceled && generation == currentEpoch()
        fun promptPassword(unavailable: Boolean = false) {
            if (!active()) { result.success(false); return }
            // 主密码只能作为验证替代，不能把“启用生物识别”伪装成成功。
            if (unavailable && mode == "enableBiometric") {
                result.error("biometric_unavailable", strings.get(R.string.authentication_biometric_unavailable), null)
                return
            }
            if (passwordStarted.compareAndSet(false, true)) passwordPrompt(mode, result, cancellation)
        }
        // 取消立即结束调用；不等待迟到的系统回调，且绝不自动重试验证。
        cancellation.setOnCancelListener { main.post { result.success(false) } }
        worker.execute {
            try {
                val state = status()
                if (mode == "authenticateTouchId" && state.optBoolean("sensitive_auth_active")) {
                    main.post { result.success(active()) }; return@execute
                }
                if (mode == "password" || state.optBoolean("master_password_required") || (mode != "enableBiometric" && !secure.biometricConfigured)) {
                    main.post { promptPassword() }; return@execute
                }
                // 没有传感器、未录入或被系统锁定时，不再尝试一个注定失败的系统弹窗。
                val cipher = try {
                    if (!biometricAvailable()) { main.post { promptPassword(true) }; return@execute }
                    secure.biometricCipher(mode == "enableBiometric")
                } catch (_: Exception) { main.post { promptPassword(true) }; return@execute }
                main.post {
                    if (!active()) { result.success(false); return@post }
                    try {
                        val prompt = BiometricPrompt.Builder(activity).setTitle(strings.get(R.string.authentication_title))
                            .setDescription(reason.take(160)).setNegativeButton(
                                strings.get(if (mode == "enableBiometric") android.R.string.cancel else R.string.autofill_master_password),
                                activity.mainExecutor,
                            ) { _, _ -> if (mode == "enableBiometric") cancellation.cancel() else promptPassword() }
                            .apply {
                                if (android.os.Build.VERSION.SDK_INT >= 30) {
                                    setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
                                }
                            }.build()
                        prompt.authenticate(BiometricPrompt.CryptoObject(cipher), cancellation, activity.mainExecutor,
                            object : BiometricPrompt.AuthenticationCallback() {
                                override fun onAuthenticationError(code: Int, text: CharSequence) {
                                    // 转入密码框后忽略系统弹窗的迟到回调，不能把新验证提前结束。
                                    if (passwordStarted.get() || completed.get()) return
                                    if (!active() || code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED) result.success(false)
                                    else promptPassword(true)
                                }
                                override fun onAuthenticationSucceeded(value: BiometricPrompt.AuthenticationResult) {
                                    if (!active()) { result.success(false); return }
                                    if (passwordStarted.get()) return
                                    val biometricResult = object : MethodChannel.Result {
                                        override fun success(value: Any?) = result.success(value)
                                        override fun error(code: String, message: String?, details: Any?) {
                                            if (mode != "enableBiometric" && code in setOf("authentication_failed", "master_required", "bad_unlock", "biometric_crypto_missing")) promptPassword(true)
                                            else result.error(code, message, details)
                                        }
                                        override fun notImplemented() = result.notImplemented()
                                    }
                                    work(biometricResult) {
                                        if (!active()) return@work false
                                        val authenticatedCipher = value.cryptoObject?.cipher
                                            ?: throw AgentFailure("biometric_crypto_missing", strings.get(R.string.biometric_crypto_missing))
                                        if (mode == "enableBiometric") {
                                            val material = try { NativeAgent.call("local_unlock_material").getJSONObject("material") }
                                                catch (error: AgentFailure) { throw error }
                                                catch (_: Exception) { throw AgentFailure("biometric_material_failed", strings.get(R.string.biometric_material_failed)) }
                                            val bytes = material.toString().toByteArray()
                                            try {
                                                val policyBytes = try { material.getJSONObject("policy").toString().toByteArray() }
                                                    catch (_: Exception) { throw AgentFailure("biometric_material_failed", strings.get(R.string.biometric_material_failed)) }
                                                try {
                                                    if (!active()) return@work false
                                                    secure.enroll(authenticatedCipher, bytes, policyBytes)
                                                    policyIssue = null
                                                } finally { policyBytes.fill(0) }
                                            } finally { bytes.fill(0) }
                                        } else {
                                            val bytes = secure.decrypt(authenticatedCipher)
                                            val material = try { JSONObject(bytes.toString(Charsets.UTF_8)) } finally { bytes.fill(0) }
                                            val currentPolicy = policy() ?: throw AgentFailure("master_required", "请使用主密码验证")
                                            if (currentPolicy.getString("binding") != material.getJSONObject("policy").getString("binding")) {
                                                throw AgentFailure("master_required", "保险库已变更，请重新启用生物识别")
                                            }
                                            material.put("policy", currentPolicy)
                                            if (!status().optBoolean("unlocked")) {
                                                if (!active()) return@work false
                                                NativeAgent.call("unlock_local", "material" to material)
                                                persistPolicy()
                                            } else {
                                                val current = NativeAgent.call("local_unlock_material").getJSONObject("material")
                                                if (current.getJSONObject("policy").getString("binding") != currentPolicy.getString("binding")) {
                                                    throw AgentFailure("master_required", "保险库已变更，请使用主密码")
                                                }
                                                if (!active()) return@work false
                                                NativeAgent.call("sensitive_auth_grant")
                                            }
                                        }
                                        true
                                    }
                                }
                            })
                    } catch (_: Exception) { promptPassword(true) }
                }
            } catch (error: Exception) { main.post { failure(result, error) } }
        }
    }

    private fun passwordPrompt(mode: String, result: MethodChannel.Result, signal: CancellationSignal) {
        if (signal.isCanceled || activity.isFinishing || activity.isDestroyed) { result.success(false); return }
        val input = EditText(activity).apply {
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            setSingleLine(); hint = strings.get(R.string.authentication_master_hint)
        }
        val dialog = AlertDialog.Builder(activity).setTitle(strings.get(R.string.authentication_master_title)).setView(input)
            .setNegativeButton(strings.get(android.R.string.cancel)) { _, _ -> signal.cancel() }
            .setPositiveButton(strings.get(R.string.authentication_verify), null).create()
        dialog.setCanceledOnTouchOutside(false)
        dialog.setOnCancelListener { signal.cancel() }
        signal.setOnCancelListener { main.post {
            input.text.clear(); result.success(false)
            if (dialog.isShowing) dialog.dismiss()
        } }
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                if (signal.isCanceled) return@setOnClickListener
                val password = input.text.toString()
                input.text.clear()
                input.isEnabled = false
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = false
                // Agent 验证无法中途撤回；提交期间禁止按钮和返回键取消，离开页面仍由会话锁定处理。
                dialog.getButton(AlertDialog.BUTTON_NEGATIVE).isEnabled = false
                dialog.setCancelable(false)
                // 密码错误只重置输入，不丢弃仍在等待解锁的通行证或填充请求。
                val passwordResult = object : MethodChannel.Result {
                    override fun success(value: Any?) { dialog.dismiss(); result.success(value) }
                    override fun error(code: String, message: String?, details: Any?) {
                        if (code == "bad_unlock" && !signal.isCanceled && !activity.isFinishing && !activity.isDestroyed) {
                            input.isEnabled = true
                            input.error = message
                            dialog.getButton(AlertDialog.BUTTON_POSITIVE).isEnabled = true
                            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).isEnabled = true
                            dialog.setCancelable(true)
                            input.requestFocus()
                        } else { dialog.dismiss(); result.error(code, message, details) }
                    }
                    override fun notImplemented() { dialog.dismiss(); result.notImplemented() }
                }
                work(passwordResult) {
                    if (signal.isCanceled) return@work false
                    val unlocked = status().optBoolean("unlocked")
                    NativeAgent.call(if (unlocked) "verify_master_password" else "unlock_password", "password" to password)
                    if (signal.isCanceled) return@work false
                    persistPolicy()
                    if (mode == "enableBiometric") throw AgentFailure("biometric_retry", "主密码验证成功，请再次点击启用生物识别")
                    true
                }
            }
        }
        dialog.show()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    private fun finishAuthentication(signal: CancellationSignal) {
        // 迟到的旧验证回调不能清除刚开始的新验证。
        if (authentication === signal) authentication = null
    }

    fun cancelAuthentication() { authentication?.cancel() }

}
