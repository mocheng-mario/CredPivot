package com.credpivot.android

import android.app.Activity
import android.app.AlertDialog
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import android.widget.EditText
import android.widget.LinearLayout
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.util.concurrent.ExecutorService

/** App 和系统填充共用验证，避免两套主密码周期或生物识别规则。 */
internal class VaultAuthentication(
    private val activity: Activity,
    private val secure: SecureStore,
    private val worker: ExecutorService,
    private val onPromptFinished: () -> Unit = {},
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
    // 返回 true 表示使用强生物识别，false 表示只有弱指纹可用，null 表示不能弹出系统验证。
    @Suppress("DEPRECATION")
    private fun biometricStrength(enroll: Boolean): Boolean? {
        if (android.os.Build.VERSION.SDK_INT >= 29) {
            val manager = activity.getSystemService(android.hardware.biometrics.BiometricManager::class.java) ?: return null
            if (android.os.Build.VERSION.SDK_INT < 30) {
                return if (manager.canAuthenticate() == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS) true else null
            }
            val strong = android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
            val weak = android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK
            fun usable(authenticators: Int) = manager.canAuthenticate(authenticators) == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS
            // 已有密钥必须沿用创建时的强度，不能用弱指纹去解强密钥。
            if (!enroll && secure.biometricConfigured) return if (usable(if (secure.biometricUsesStrong()) strong else weak)) secure.biometricUsesStrong() else null
            if (usable(strong)) return true
            // 弱指纹只在 debug 包启用，正式包不能因此通过。
            if (allowWeakBiometric() && usable(weak)) return false
            return null
        }
        val manager = activity.getSystemService(android.hardware.fingerprint.FingerprintManager::class.java)
        return if (manager?.isHardwareDetected == true && manager.hasEnrolledFingerprints()) true else null
    }

    private fun allowWeakBiometric(): Boolean =
        activity.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0

    private fun weakBiometricEnrolled(): Boolean {
        if (android.os.Build.VERSION.SDK_INT < 30) return false
        val manager = activity.getSystemService(android.hardware.biometrics.BiometricManager::class.java) ?: return false
        return manager.canAuthenticate(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK) ==
            android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS
    }

    /** 系统凭据请求先建立自己的会话，再沿用 App 的解锁策略，成功后继续原请求。 */
    fun unlock(owner: String, mode: String, reason: String, callback: MethodChannel.Result, validateRequest: (() -> Unit)? = null) {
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
            validateRequest?.invoke()
            restorePolicy()
            val state = status()
            if (mode != "password" && state.optBoolean("unlocked") && !state.optBoolean("master_password_required")) "unlocked" else "locked"
        }
    }

    fun authenticate(mode: String, reason: String, callback: MethodChannel.Result, automatic: Boolean = false) {
        if (authentication != null) { callback.error("auth_busy", strings.get(R.string.authentication_busy), null); return }
        val generation = currentEpoch()
        val cancellation = CancellationSignal()
        val completed = java.util.concurrent.atomic.AtomicBoolean(false)
        val passwordStarted = java.util.concurrent.atomic.AtomicBoolean(false)
        var deadline: Runnable? = null
        fun clearDeadline() {
            deadline?.let { main.removeCallbacks(it) }
            deadline = null
        }
        val result = object : MethodChannel.Result {
            override fun success(value: Any?) {
                if (completed.compareAndSet(false, true)) {
                    clearDeadline()
                    finishAuthentication(cancellation)
                    callback.success(if (cancellation.isCanceled || generation != currentEpoch()) false else value)
                }
            }
            override fun error(code: String, message: String?, details: Any?) {
                if (completed.compareAndSet(false, true)) {
                    clearDeadline()
                    finishAuthentication(cancellation)
                    if (cancellation.isCanceled || generation != currentEpoch()) callback.success(false)
                    else callback.error(code, message, details)
                }
            }
            override fun notImplemented() {
                if (completed.compareAndSet(false, true)) { clearDeadline(); finishAuthentication(cancellation); callback.notImplemented() }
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
            if (passwordStarted.compareAndSet(false, true)) {
                clearDeadline()
                passwordPrompt(mode, result, cancellation)
            }
        }
        // 取消立即结束调用；不等待迟到的系统回调，且绝不自动重试验证。
        cancellation.setOnCancelListener { main.post { result.success(false) } }
        // 系统验证界面可能一直没有回调；自动解锁必须及时释放主密码入口。
        val timeout = Runnable { if (active() && !passwordStarted.get()) cancellation.cancel() }
        deadline = timeout
        main.postDelayed(timeout, if (automatic) 15_000L else 120_000L)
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
                val enroll = mode == "enableBiometric"
                val chosen = biometricStrength(enroll)
                if (chosen == null) {
                    val weakRejected = enroll && !allowWeakBiometric() && weakBiometricEnrolled()
                    main.post {
                        if (weakRejected) result.error("biometric_weak", strings.get(R.string.authentication_biometric_weak_release), null)
                        else promptPassword(true)
                    }
                    return@execute
                }
                var strong = chosen
                // 这台模拟器把虚拟指纹报成 Class 3，但 Keystore 握手不会完成。
                // 带 CryptoObject 的请求停在 Waiting for cookie，弹窗不会出现。debug 只做系统验证。
                val bindKey = strong && !allowWeakBiometric()
                val cipher = try { secure.biometricCipher(enroll, bindKey) }
                catch (_: Exception) {
                    // 强生物识别检测通过但密钥创建失败时，已录入的弱指纹仍应弹出系统验证。
                    if (enroll && strong && allowWeakBiometric() && weakBiometricEnrolled()) {
                        strong = false
                        try { secure.biometricCipher(true, false) } catch (_: Exception) { null }
                    } else null
                } ?: run { main.post { promptPassword(true) }; return@execute }
                val allowStrong = strong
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
                                    setAllowedAuthenticators(if (allowStrong) android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
                                        else android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK)
                                }
                            }.build()
                        val callback = object : BiometricPrompt.AuthenticationCallback() {
                                override fun onAuthenticationError(code: Int, text: CharSequence) {
                                    // 转入密码框后忽略系统弹窗的迟到回调，不能把新验证提前结束。
                                    if (passwordStarted.get() || completed.get()) return
                                    if (!active() || code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED) result.success(false)
                                    else promptPassword(true)
                                }
                                override fun onAuthenticationSucceeded(value: BiometricPrompt.AuthenticationResult) {
                                    if (!active()) { result.success(false); return }
                                    if (passwordStarted.get()) return
                                    // 系统已完成验证，后续密钥解密和保险库提交不再受弹窗等待超时打断。
                                    clearDeadline()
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
                                        val authenticatedCipher = if (bindKey) {
                                            value.cryptoObject?.cipher ?: throw AgentFailure("biometric_crypto_missing", strings.get(R.string.biometric_crypto_missing))
                                        } else cipher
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
                        }
                        // 正式包的强密钥必须携带 CryptoObject。debug 和 Class 2 都不能带，否则弹窗不会出现或被系统拒绝。
                        if (bindKey) prompt.authenticate(BiometricPrompt.CryptoObject(cipher), cancellation, activity.mainExecutor, callback)
                        else prompt.authenticate(cancellation, activity.mainExecutor, callback)
                    } catch (_: Exception) { promptPassword(true) }
                }
            } catch (error: Exception) { main.post { failure(result, error) } }
        }
    }

    private fun passwordPrompt(mode: String, result: MethodChannel.Result, signal: CancellationSignal) {
        if (signal.isCanceled || activity.isFinishing || activity.isDestroyed) { result.success(false); return }
        val density = activity.resources.displayMetrics.density
        val input = EditText(activity, null, 0, R.style.CredentialField).apply {
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO
            imeOptions = android.view.inputmethod.EditorInfo.IME_ACTION_DONE or
                android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            // setSingleLine() 会换成不掩码的 TransformationMethod，必须在它之后恢复密码掩码。
            setSingleLine()
            transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
            hint = strings.get(R.string.authentication_master_hint)
            minHeight = (48 * density).toInt()
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        }
        val content = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * density).toInt()
            setPadding(pad, pad / 2, pad, 0)
            addView(input)
        }
        val dialog = AlertDialog.Builder(activity, R.style.CredentialDialogTheme)
            .setTitle(strings.get(R.string.authentication_master_title)).setView(content)
            .setNegativeButton(strings.get(android.R.string.cancel)) { _, _ -> signal.cancel() }
            .setPositiveButton(strings.get(R.string.authentication_verify), null).create()
        dialog.setCanceledOnTouchOutside(false)
        dialog.setOnCancelListener { signal.cancel() }
        signal.setOnCancelListener { main.post {
            input.text.clear(); result.success(false)
            if (dialog.isShowing) dialog.dismiss()
        } }
        dialog.setOnShowListener {
            input.setOnEditorActionListener { _, actionId, _ ->
                if (actionId != android.view.inputmethod.EditorInfo.IME_ACTION_DONE) false
                else { dialog.getButton(AlertDialog.BUTTON_POSITIVE).performClick(); true }
            }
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
        if (authentication === signal) {
            authentication = null
            main.post { onPromptFinished() }
        }
    }

    fun cancelAuthentication() { authentication?.cancel() }

    fun isPrompting(): Boolean = authentication?.isCanceled == false

}
