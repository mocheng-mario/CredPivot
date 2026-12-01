package com.credpivot.android

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.util.Log
import android.view.View
import android.view.autofill.AutofillId
import android.widget.EditText
import android.widget.RemoteViews
import java.net.IDN
import java.util.UUID
import java.util.regex.Pattern

internal data class FillField(val id: AutofillId, val value: String)

/** 这里只解释系统提供的表单结构，不读取保险库或在后台触发生物识别。 */
internal data class AutofillForm(
    val packageName: String,
    val domain: String?,
    val scheme: String,
    val username: FillField?,
    val password: FillField?,
    val newPassword: FillField?,
    val otp: FillField?,
    val otpFields: List<FillField> = listOfNotNull(otp),
    val otpFocused: Boolean = false,
    val port: Int? = null,
    val secureWebsite: Boolean = false,
) {
    val origin: String? get() = domain?.let { "$scheme://$it" + (port?.let { value -> ":$value" } ?: "") }
    val ids: Array<AutofillId> get() = (listOfNotNull(username?.id, password?.id) + otpFields.map { it.id }).distinct().toTypedArray()
    val savedPassword: String get() = (newPassword ?: password)?.value.orEmpty()

    fun saveInfo(): SaveInfo? {
        val required = newPassword ?: password ?: return null
        return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, arrayOf(required.id)).apply {
            username?.let { setOptionalIds(arrayOf(it.id)) }
        }.build()
    }

    companion object {
        private val usernameHints = listOf("username", "user_name", "email", "login", "account", "用户名", "账号", "邮箱")

        fun parse(
            structure: AssistStructure,
            focusedId: AutofillId? = null,
            compatibilityMode: Boolean = false,
            diagnose: ((String) -> Unit)? = null,
        ): AutofillForm? {
            val packageName = structure.activityComponent?.packageName ?: return null
            if (packageName == "com.credpivot.android" || packageName == "com.credpivot.android.debug") return null
            val nodes = mutableListOf<AssistStructure.ViewNode>()
            val hosts = java.util.IdentityHashMap<AssistStructure.ViewNode, String?>()
            val schemes = java.util.IdentityHashMap<AssistStructure.ViewNode, String?>()
            val forms = java.util.IdentityHashMap<AssistStructure.ViewNode, AssistStructure.ViewNode?>()
            fun visit(node: AssistStructure.ViewNode, depth: Int, domain: String? = null, scheme: String? = null, form: AssistStructure.ViewNode? = null) {
                if (depth > 50 || nodes.size >= 5000) return
                val host = node.webDomain?.lowercase()?.trimEnd('.') ?: domain
                // 子文档声明不同域名时，父文档的 HTTPS 和表单归属不再适用。
                val protocol = node.webScheme?.lowercase() ?: scheme.takeIf { host == domain }
                val owner = if (node.htmlInfo?.tag.equals("form", true)) node
                    else form.takeIf { host == domain && protocol == scheme }
                hosts[node] = host; schemes[node] = protocol; forms[node] = owner
                nodes.add(node)
                for (i in 0 until node.childCount.coerceAtMost(5000)) visit(node.getChildAt(i), depth + 1, host, protocol, owner)
            }
            for (i in 0 until structure.windowNodeCount.coerceAtMost(20)) visit(structure.getWindowNodeAt(i).rootViewNode, 0)
            val textFields = nodes.filter {
                it.autofillId != null && it.visibility == View.VISIBLE &&
                    (it.autofillType == View.AUTOFILL_TYPE_TEXT ||
                        (compatibilityMode && isEmptyCompatibilityField(it)))
            }
            // WebView 容器和实际输入框可能同时标记为聚焦。
            val focused = focusedId?.let { id -> textFields.firstOrNull { it.autofillId == id } }
                ?: textFields.firstOrNull { it.isFocused }
            // 多个 WebView 声明不同域名时不猜测；不让隐藏 WebView 决定填充目标。
            val domains = nodes.mapNotNull { hosts[it] }.distinct()
            diagnose?.let { log ->
                val trigger = if (focusedId != null) nodes.firstOrNull { node -> node.autofillId == focusedId } else focused
                val triggerEligible = trigger != null && trigger in textFields
                log("nodes=${nodes.size} textFields=${textFields.size} domains=${domains.size} " +
                    "triggerType=${trigger?.autofillType} triggerInputType=${trigger?.inputType} triggerEligible=$triggerEligible")
            }
            val rawDomain = if (focused != null) hosts[focused] else domains.singleOrNull()
            if (domains.size > 1 && rawDomain == null) return null
            val declaredScheme = if (focused != null) schemes[focused]
                else textFields.filter { hosts[it] == rawDomain }
                    .map { schemes[it] }.distinct().singleOrNull()
            val scheme = declaredScheme ?: "https"
            if (scheme !in listOf("https", "http")) return null
            var port: Int? = null
            val domain = rawDomain?.let {
                try {
                    val uri = android.net.Uri.parse("$scheme://$it")
                    if (!uri.userInfo.isNullOrEmpty() || !uri.path.isNullOrEmpty() || uri.query != null || uri.fragment != null) return null
                    if (uri.port != -1) { if (uri.port !in 1..65535) return null; port = uri.port }
                    IDN.toASCII(uri.host?.trimEnd('.') ?: return null, IDN.USE_STD3_ASCII_RULES).lowercase()
                        .takeIf { name -> name.isNotEmpty() && name.length <= 253 && !name.contains('/') && !name.contains(':') }
                } catch (_: Exception) { null }
            }
            if (rawDomain != null && domain == null) return null
            var username: FillField? = null
            var password: FillField? = null
            var newPassword: FillField? = null
            var otp: FillField? = null
            val otpCandidates = mutableListOf<FillField>()
            val singleDigits = mutableListOf<FillField>()
            val focusedForm = focused?.let { forms[it] }
            val candidates = textFields.filter {
                hosts[it] == rawDomain && (schemes[it] == scheme || (declaredScheme == null && schemes[it] == null)) &&
                    (focusedForm == null || forms[it] === focusedForm)
            }
            for (node in candidates) {
                val id = node.autofillId ?: continue
                val hints = fieldHints(node)
                val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
                val isPassword = hasPasswordInputType(node.inputType) || hints.contains("password")
                val isOtp = listOf("onetime", "one-time", "otp", "totp", "verification", "验证码", "authcode").any(hints::contains)
                val value = node.autofillValue?.takeIf { it.isText }?.textValue?.toString().orEmpty()
                if (value.length > 32768) return null
                val field = FillField(id, value)
                // 某些浏览器会经由框架传回带 null 的 HTML 属性。
                val html = node.htmlInfo?.attributes.orEmpty().mapNotNull { attribute ->
                    val name = attribute.first?.lowercase() ?: return@mapNotNull null
                    val value = attribute.second?.lowercase() ?: return@mapNotNull null
                    name to value
                }.toMap()
                if (html["maxlength"] == "1" && (inputClass == InputType.TYPE_CLASS_NUMBER || html["inputmode"] in listOf("numeric", "decimal") || isOtp)) singleDigits.add(field)
                when {
                    isOtp -> { otpCandidates.add(field); if (otp == null || node === focused) otp = field }
                    isPassword && (hints.contains("new-password") || hints.contains("newpassword") || hints.contains("confirm")) -> if (newPassword == null) newPassword = field
                    isPassword -> if (password == null || node === focused) password = field
                    isUsername(node, hints, compatibilityMode) -> if (username == null || node === focused) username = field
                }
            }
            val splitOtp = when {
                otp != null && singleDigits.size in 4..10 && singleDigits.any { it.id == otp?.id } -> singleDigits.toList()
                otpCandidates.size in 4..10 && otpCandidates.all { it.value.length <= 1 } -> otpCandidates.toList()
                else -> listOfNotNull(otp)
            }
            // 少数原生表单不提供用户名提示，仅在紧邻密码的文本框中回退。
            if (username == null && password != null) {
                val index = candidates.indexOfFirst { it.autofillId == password?.id }
                candidates.take(index.coerceAtLeast(0)).lastOrNull {
                    it.autofillType == View.AUTOFILL_TYPE_TEXT && !hasPasswordInputType(it.inputType) &&
                        splitOtp.none { field -> field.id == it.autofillId } && it.autofillId != newPassword?.id
                }?.let { username = FillField(it.autofillId!!, it.autofillValue?.takeIf { v -> v.isText }?.textValue?.toString().orEmpty()) }
            }
            if (username == null && password == null && newPassword == null && otp == null) return null
            return AutofillForm(packageName, domain, scheme, username, password, newPassword, otp, splitOtp, splitOtp.any { it.id == focused?.autofillId }, port, domain != null && declaredScheme == "https")
        }

        private fun fieldHints(node: AssistStructure.ViewNode): String {
            val htmlHints = node.htmlInfo?.attributes.orEmpty()
                .filter { it.first in listOf("autocomplete", "name", "id", "type") }.mapNotNull { it.second }
            return (node.autofillHints.orEmpty().toList() + node.idEntry.orEmpty() + node.hint.orEmpty() + htmlHints)
                .joinToString(" ").lowercase()
        }

        private fun isUsername(node: AssistStructure.ViewNode, hints: String, compatibilityMode: Boolean): Boolean {
            if (usernameHints.any(hints::contains)) return true
            if (!compatibilityMode) return false
            val description = node.contentDescription?.toString().orEmpty().lowercase()
            if (usernameHints.any(description::contains)) return true
            if ((node.inputType and InputType.TYPE_MASK_CLASS) != InputType.TYPE_CLASS_TEXT) return false
            val variation = node.inputType and InputType.TYPE_MASK_VARIATION
            return variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
        }

        private fun isEmptyCompatibilityField(node: AssistStructure.ViewNode): Boolean {
            if (node.autofillType != View.AUTOFILL_TYPE_NONE) return false
            // Android 从无障碍节点生成兼容结构时，空输入框可能没有 TEXT 标记。
            return hasPasswordInputType(node.inputType) ||
                (node.className == EditText::class.java.name && isUsername(node, fieldHints(node), compatibilityMode = true))
        }

        private fun hasPasswordInputType(inputType: Int): Boolean {
            val inputClass = inputType and InputType.TYPE_MASK_CLASS
            val variation = inputType and InputType.TYPE_MASK_VARIATION
            return when (inputClass) {
                InputType.TYPE_CLASS_TEXT -> variation in listOf(InputType.TYPE_TEXT_VARIATION_PASSWORD,
                    InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD, InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
                InputType.TYPE_CLASS_NUMBER -> variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
                else -> false
            }
        }
    }
}

/** 密码及表单只短暂保存在进程内；Intent 中只传一次性随机标识。 */
internal object AutofillRequests {
    data class Pending(
        val form: AutofillForm,
        val save: Boolean,
        val focusedId: AutofillId? = null,
        val compatibilityMode: Boolean = false,
        val created: Long = SystemClock.elapsedRealtime(),
        val check: AutofillCheck.Request? = null,
    )
    private val requests = mutableMapOf<String, Pending>()
    @Synchronized fun put(request: Pending): String {
        requests.entries.removeAll { SystemClock.elapsedRealtime() - it.value.created > 120_000 }
        if (requests.size >= 8) requests.remove(requests.keys.first())
        return UUID.randomUUID().toString().also { requests[it] = request }
    }
    @Synchronized fun take(id: String?): Pending? = requests.remove(id)?.takeIf { SystemClock.elapsedRealtime() - it.created < 120_000 }
    @Synchronized fun cancel(id: String) { requests.remove(id) }
}

class CredPivotAutofillService : AutofillService() {
    private companion object {
        const val SAVE_CHECK_SESSION = "com.credpivot.android.autofill.save_check_session"
    }

    private val strings by lazy { AndroidStrings(this) }
    private val unlockSuggestionFilter = Pattern.compile(".*", Pattern.DOTALL)
    private val debuggable: Boolean get() = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    private fun debug(message: () -> String) {
        if (debuggable) {
            Log.d("CredPivotAutofill", message())
        }
    }

    override fun onConnected() {
        super.onConnected()
        debug { "connected" }
    }

    private fun sender(token: String, save: Boolean = false): android.content.IntentSender {
        val activity = if (save) AutofillSaveActivity::class.java else AutofillActivity::class.java
        val intent = Intent(this, activity).putExtra("request", token)
            .setData(android.net.Uri.parse("credpivot-internal://autofill/$token"))
        val flags = PendingIntent.FLAG_CANCEL_CURRENT or
            (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
        return PendingIntent.getActivity(this, 0, intent, flags).intentSender
    }

    @Suppress("DEPRECATION")
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        var stage = "structure"
        var check: AutofillCheck.Request? = null
        try {
            val context = request.fillContexts.lastOrNull()
            val structure = context?.structure
            val focusedId = if (Build.VERSION.SDK_INT >= 29) context?.focusedId else null
            val compatibilityMode = (request.flags and FillRequest.FLAG_COMPATIBILITY_MODE_REQUEST) != 0
            val source = structure?.activityComponent?.packageName
            check = AutofillCheck.beginFill(source, compatibilityMode)
            debug { "request=${request.id} package=${structure?.activityComponent?.packageName} compat=$compatibilityMode focusProvided=${focusedId != null}" }
            stage = "parse"
            val diagnose: ((String) -> Unit)? = if (debuggable) {
                { detail -> debug { "request=${request.id} $detail" } }
            } else null
            val form = structure?.let { AutofillForm.parse(it, focusedId, compatibilityMode, diagnose) }
            if (cancellationSignal.isCanceled) {
                AutofillCheck.record(check, AutofillCheck.Stage.CANCELLED, fromService = true)
                debug { "request=${request.id} canceled" }
                return
            }
            if (form == null) {
                AutofillCheck.record(check, AutofillCheck.Stage.FORM_UNRECOGNIZED, fromService = true)
                debug { "request=${request.id} form_unrecognized" }
                callback.onSuccess(null)
                return
            }
            stage = "response"
            // 兼容模式可能只提交掩码，不能让系统将其作为实际密码保存。
            val saveInfo = if (compatibilityMode) null else form.saveInfo()
            val response = FillResponse.Builder().apply {
                if (saveInfo != null) {
                    setSaveInfo(saveInfo)
                    AutofillCheck.saveSession(check)?.let { session ->
                        setClientState(Bundle().apply { putString(SAVE_CHECK_SESSION, session) })
                    }
                }
            }
            val ids = form.ids
            debug {
                "request=${request.id} username=${form.username != null} password=${form.password != null} " +
                    "otpFields=${form.otpFields.size} focusCovered=${focusedId?.let { it in ids }}"
            }
            if (ids.isEmpty()) {
                AutofillCheck.record(check, AutofillCheck.Stage.FORM_UNRECOGNIZED, fromService = true)
                if (!cancellationSignal.isCanceled) callback.onSuccess(saveInfo?.let { response.build() })
                return
            }
            val token = AutofillRequests.put(AutofillRequests.Pending(form, save = false,
                focusedId = focusedId, compatibilityMode = compatibilityMode, check = check))
            val checkedRequest = check
            cancellationSignal.setOnCancelListener {
                AutofillRequests.cancel(token)
                AutofillCheck.record(checkedRequest, AutofillCheck.Stage.CANCELLED, fromService = true)
            }
            val presentation = RemoteViews(packageName, R.layout.autofill_suggestion).apply {
                setTextViewText(android.R.id.text1, strings.get(R.string.autofill_suggestion))
            }
            val dataset = Dataset.Builder(presentation).setAuthentication(sender(token)).apply {
                // 入口本身没有预设的账号值，用户已有输入时也应可选。
                ids.forEach { setValue(it, null, unlockSuggestionFilter) }
            }.build()
            response.addDataset(dataset)
            if (!cancellationSignal.isCanceled) {
                callback.onSuccess(response.build())
                AutofillCheck.record(check, AutofillCheck.Stage.CANDIDATE_OFFERED, fromService = true)
                debug { "request=${request.id} dataset_returned" }
            }
        } catch (error: Exception) {
            if (!cancellationSignal.isCanceled) AutofillCheck.record(check, AutofillCheck.Stage.FAILED, fromService = true)
            debug {
                val site = error.stackTrace.firstOrNull { it.className.startsWith("com.credpivot.android.") }
                "request=${request.id} stage=$stage error=${error.javaClass.simpleName} at=${site?.fileName}:${site?.lineNumber}"
            }
            if (!cancellationSignal.isCanceled) callback.onSuccess(null)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        var check: AutofillCheck.Request? = null
        try {
            val context = request.fillContexts.lastOrNull()
            val structure = context?.structure
            val source = structure?.activityComponent?.packageName
            val saveSession = runCatching { request.clientState?.getString(SAVE_CHECK_SESSION) }.getOrNull()
            check = AutofillCheck.beginSave(source, saveSession)
            val form = structure?.let { AutofillForm.parse(it) }
            if (form == null || form.savedPassword.isEmpty()) {
                AutofillCheck.record(check, AutofillCheck.Stage.FORM_UNRECOGNIZED, fromService = true)
                callback.onSuccess()
                return
            }
            val token = AutofillRequests.put(AutofillRequests.Pending(form, save = true, check = check))
            callback.onSuccess(sender(token, save = true))
        } catch (_: Exception) {
            AutofillCheck.record(check, AutofillCheck.Stage.FAILED, fromService = true)
            callback.onFailure(strings.get(R.string.autofill_save_failed))
        }
    }
}
