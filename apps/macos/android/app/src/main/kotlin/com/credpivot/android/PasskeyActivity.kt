package com.credpivot.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.TextUtils
import android.util.Base64
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.*
import androidx.annotation.RequiresApi
import androidx.credentials.*
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import io.flutter.plugin.common.MethodChannel
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

@RequiresApi(34)
class PasskeyActivity : Activity() {
    private val uiOwner = java.util.UUID.randomUUID().toString()
    private val strings by lazy { AndroidStrings(this) }
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val epoch = AtomicLong()
    private lateinit var verification: VaultAuthentication
    private lateinit var root: LinearLayout
    private lateinit var notice: TextView
    private lateinit var site: TextView
    private lateinit var progress: ProgressBar
    private lateinit var unlockButton: Button
    private lateinit var passwordButton: Button
    private lateinit var confirmButton: Button
    private lateinit var partitionControls: LinearLayout
    private lateinit var rows: LinearLayout
    private var selectedCredential = ""
    private val loginRows = mutableListOf<Pair<String, LinearLayout>>()
    private lateinit var info: CallingAppInfo
    private lateinit var options: JSONObject
    private var hash: ByteArray? = null
    private var source: PasskeyCaller.Source? = null
    private val origin: String get() = source?.origin.orEmpty()
    private var create = false
    private var partition = "00000000-0000-4000-8000-000000000001"
    private var active = true
    private var busy = false
    private var generation = 0
    private var preservingStop = false
    private var delivering = false
    private var stopped = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setFinishOnTouchOutside(true)
        setResult(RESULT_CANCELED)
        try {
            val creation = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
            if (creation != null) {
                val request = creation.callingRequest as? CreatePublicKeyCredentialRequest ?: throw IllegalArgumentException()
                require(request.requestJson.length <= 65536)
                create = true; info = creation.callingAppInfo; options = JSONObject(request.requestJson); hash = request.clientDataHash
            } else {
                val retrieval = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: throw IllegalArgumentException()
                val request = retrieval.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().singleOrNull() ?: throw IllegalArgumentException()
                require(request.requestJson.length <= 65536)
                info = retrieval.callingAppInfo; options = JSONObject(request.requestJson); hash = request.clientDataHash
            }
        } catch (_: Exception) { finish(); return }
        NativeAgent.activateUiSession(uiOwner)
        verification = VaultAuthentication(this, SecureStore(this), worker) { epoch.get() }
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(12))
        }
        setContentView(CredentialScroll(this).apply { addView(root) })
        root.addView(TextView(this).apply {
            text = strings.get(if (create) R.string.passkey_create else R.string.passkey_login_title)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(themeColor(android.R.attr.textColorPrimary, 0xFF1C1B1F.toInt()))
        })
        if (!create) root.addView(spaced(TextView(this).apply {
            text = strings.get(R.string.passkey_subtitle)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTextColor(themeColor(android.R.attr.textColorSecondary, 0xFF5C5F6A.toInt()))
            setLineSpacing(dp(2).toFloat(), 1f)
        }, 8))
        site = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTextColor(themeColor(android.R.attr.textColorPrimary, 0xFF1C1B1F.toInt()))
            setLineSpacing(dp(3).toFloat(), 1f)
            background = getDrawable(R.drawable.passkey_card)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            visibility = View.GONE
        }
        root.addView(spaced(site, 16))
        notice = TextView(this).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setLineSpacing(dp(2).toFloat(), 1f)
            visibility = View.GONE
        }
        root.addView(spaced(notice, 12))
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { isIndeterminate = true; visibility = View.GONE }
        root.addView(spaced(progress, 12))
        unlockButton = primaryButton(strings.get(R.string.autofill_unlock)) { prepare() }
        passwordButton = secondaryButton(strings.get(R.string.autofill_master_password)) { prepare("password") }
        root.addView(spaced(unlockButton, 8))
        root.addView(spaced(passwordButton, 8))
        partitionControls = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(partitionControls)
        rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(spaced(rows, 8))
        confirmButton = primaryButton(strings.get(R.string.passkey_confirm)) { authorizeSelection() }
        confirmButton.visibility = View.GONE
        val alternateButton = secondaryButton(strings.get(R.string.passkey_use_other)) { leaveRequest(rejected = false) }
        val rejectButton = secondaryButton(strings.get(R.string.passkey_reject)) { leaveRequest(rejected = true) }
        root.addView(spaced(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(rejectButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(alternateButton, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(12) })
        }, 16))
        root.addView(spaced(confirmButton, 8))
        prepare()
        main.postDelayed({ if (active && !isFinishing) finish() }, 120_000)
    }

    private fun leaveRequest(rejected: Boolean) {
        if (!active || isFinishing || delivering) return
        if (rejected) {
            val result = Intent()
            if (create) PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException())
            else PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException())
            setResult(RESULT_OK, result)
        } else {
            // Credential Manager 可重新显示提供方选择器，让用户继续原请求。
            setResult(RESULT_CANCELED)
        }
        endSession()
        finish()
    }

    private fun prepare(mode: String = "authenticateTouchId") {
        if (busy || !active) return
        generation++
        partitionControls.removeAllViews()
        clearEntries()
        source = null
        updateBusy(true)
        showNotice(strings.get(R.string.passkey_preparing), false)
        val requestEpoch = epoch.get()
        execute({
            val rp = if (create) options.getJSONObject("rp").getString("id") else options.getString("rpId")
            source = PasskeyCaller.origin(info, rp, hash) { epoch.get() == requestEpoch }
        }, stage = "source_validation") { updateBusy(false); authenticate(mode, unlockOnly = true) { load() } }
    }

    private fun updateBusy(value: Boolean) { busy = value; if (::progress.isInitialized) progress.visibility = if (value) View.VISIBLE else View.GONE }

    @Suppress("UNUSED_PARAMETER")
    private fun errorText(code: String, message: String?, details: Any?, stage: String): String {
        return when (code) {
            "locked" -> strings.get(R.string.passkey_locked)
            "auth_required" -> strings.get(R.string.passkey_auth_expired)
            "bad_unlock" -> strings.get(R.string.authentication_password_wrong)
            else -> message?.takeIf { it.isNotBlank() } ?: strings.get(R.string.passkey_failed)
        }
    }

    private fun execute(
        action: () -> Unit, stage: String = "credential_request", isCurrent: () -> Boolean = { true },
        complete: () -> Unit = {},
    ) {
        val current = epoch.get()
        worker.execute {
            try {
                if (!active || current != epoch.get()) return@execute
                action()
                main.post { if (active && !isFinishing && current == epoch.get() && isCurrent()) complete() }
            } catch (error: Exception) {
                main.post { if (active && !isFinishing && current == epoch.get() && isCurrent()) {
                    delivering = false
                    updateBusy(false)
                    if (error !is AgentFailure || !showOriginWarning(error.code, error.details)) {
                        showNotice(if (error is AgentFailure) errorText(error.code, error.message, error.details, stage)
                            else strings.get(R.string.passkey_failed), true)
                        showVerification()
                    }
                    releasePromptGuard()
                } }
            }
        }
    }

    private fun authenticate(mode: String = "authenticateTouchId", unlockOnly: Boolean = false, complete: () -> Unit) {
        if (busy || !active || origin.isEmpty()) return
        // 生物识别和主密码框会让系统凭据页进入 onStop。这段时间结束页面会丢掉已通过的验证。
        preservingStop = true
        updateBusy(true)
        val callback = object : MethodChannel.Result {
            override fun success(value: Any?) {
                if (!active) return
                if (value == true) releasePromptGuard { updateBusy(false); complete() } else {
                    updateBusy(false)
                    showNotice(strings.get(R.string.autofill_cancelled), true)
                    showVerification()
                    releasePromptGuard()
                }
            }
            override fun error(code: String, message: String?, details: Any?) {
                updateBusy(false)
                if (!active) return
                if (!showOriginWarning(code, details)) {
                    showNotice(errorText(code, message, details, "vault_authentication"), true)
                    showVerification()
                }
                releasePromptGuard()
            }
            override fun notImplemented() { updateBusy(false); releasePromptGuard() }
        }
        if (unlockOnly) {
            verification.unlock(uiOwner, mode, strings.get(R.string.passkey_verify), callback) {
                if (origin.startsWith("https://")) NativeAgent.call(passkeyRequest().put("validate_only", true))
            }
        } else verification.authenticate(mode, strings.get(R.string.passkey_verify), callback)
    }

    private fun passkeyRequest(complete: Boolean = false, credential: String = "", linkedLoginId: String = "") =
        JSONObject().put("type", "app_passkey").put("kind", if (create) "create" else "get")
            .put("origin", origin).put("package_name", info.packageName).put("options", options)
            .put("related_origins_document", source?.relatedOriginsDocument)
            .put("client_data_hash", hash?.let { Base64.encodeToString(it, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING) } ?: JSONObject.NULL)
            .put("complete", complete).put("credential_id", credential).put("linked_login_id", linkedLoginId)

    private fun call(partitionId: String, complete: Boolean = false, credential: String = "", linkedLoginId: String = ""): JSONObject =
        NativeAgent.call("partition_request", "partition_id" to partitionId, "request" to passkeyRequest(complete, credential, linkedLoginId))

    private fun load() {
        updateBusy(true)
        var partitions = JSONArray()
        execute({ partitions = NativeAgent.call("vault_manage", "action" to JSONObject().put("action", "partition_list")).getJSONArray("partitions") }) {
            val values = (0 until partitions.length()).map { partitions.getJSONObject(it) }
            if (values.isEmpty()) {
                updateBusy(false)
                showNotice(strings.get(R.string.autofill_no_results), true)
                showVerification()
                return@execute
            }
            unlockButton.visibility = View.GONE
            passwordButton.visibility = View.GONE
            if (values.none { it.getString("id") == partition }) partition = values.first().getString("id")
            if (values.size > 1) {
                partitionControls.addView(sectionLabel(strings.get(R.string.passkey_partition)))
                val names = values.map { it.getString("name") }.toTypedArray()
                partitionControls.addView(spaced(Button(this, null, 0, R.style.CredentialAction).apply {
                    fun selectedIndex() = values.indexOfFirst { it.getString("id") == partition }
                    fun updateLabel() { text = "${names[selectedIndex()]}  ▾" }
                    updateLabel()
                    setOnClickListener {
                        if (!active || busy || isFinishing) return@setOnClickListener
                        AlertDialog.Builder(this@PasskeyActivity, R.style.CredentialDialogTheme)
                            .setTitle(strings.get(R.string.passkey_partition))
                            .setSingleChoiceItems(names, selectedIndex()) { dialog, index ->
                                dialog.dismiss()
                                if (active && !busy && !isFinishing && index != selectedIndex()) {
                                    partition = values[index].getString("id")
                                    updateLabel()
                                    showEntries()
                                }
                            }
                            .setNegativeButton(android.R.string.cancel, null)
                            .create().apply {
                                window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                                show()
                            }
                    }
                }, 8))
            }
            showEntries()
        }
    }

    private var returning = false

    private fun clearEntries() {
        rows.removeAllViews()
        loginRows.clear()
        selectCredential("")
        confirmButton.visibility = View.GONE
    }

    private fun showEntries() {
        val requestGeneration = ++generation
        val requestedPartition = partition
        val isCurrent = { requestGeneration == generation && requestedPartition == partition }
        updateBusy(true)
        clearEntries()
        var result = JSONObject()
        var simplify = false
        execute({
            result = call(requestedPartition)
            simplify = !create && runCatching {
                NativeAgent.call("app_settings_get").getJSONObject("settings").optBoolean("simplify_single_confirmation", true)
            }.getOrDefault(false)
        }, isCurrent = isCurrent) {
            updateBusy(false)
            site.text = strings.get(R.string.passkey_target, result.getString("rp_id"), appLabel(), origin)
            site.visibility = View.VISIBLE
            showNotice("", false)
            if (create) {
                val blocked = result.optBoolean("excluded")
                val unavailable = result.optBoolean("login_candidates_unavailable")
                showNotice(listOfNotNull(
                    if (blocked) strings.get(R.string.passkey_excluded) else null,
                    if (unavailable) strings.get(R.string.passkey_accounts_unavailable) else null,
                ).joinToString("\n"), blocked)
                if (blocked) return@execute
                val candidates = result.optJSONArray("login_candidates") ?: JSONArray()
                val logins = (0 until candidates.length()).map { candidates.getJSONObject(it) }
                rows.addView(spaced(sectionLabel(strings.get(R.string.passkey_link_account)), 16))
                val choices = RadioGroup(this).apply { orientation = RadioGroup.VERTICAL }
                val labels = listOf(strings.get(R.string.passkey_no_account)) + logins.map {
                    "${it.getString("title")} · ${it.getString("username")} · ${it.getString("origin")}" }
                for ((index, label) in labels.withIndex()) {
                    val option = RadioButton(this).apply {
                        id = View.generateViewId(); text = label; tag = index
                        background = getDrawable(R.drawable.passkey_row)
                        minHeight = dp(48)
                        setPaddingRelative(dp(12), dp(8), dp(12), dp(8))
                    }
                    choices.addView(option, RadioGroup.LayoutParams(RadioGroup.LayoutParams.MATCH_PARENT, RadioGroup.LayoutParams.WRAP_CONTENT)
                        .apply { topMargin = dp(6) })
                    if (index == 0) choices.check(option.id)
                }
                rows.addView(choices)
                rows.addView(spaced(primaryButton(strings.get(R.string.passkey_create_account, result.optString("username"))) {
                    if (isCurrent() && !busy) {
                        val selected = choices.findViewById<RadioButton>(choices.checkedRadioButtonId)?.tag as? Int ?: 0
                        confirm(logins.getOrNull(selected - 1))
                    }
                }, 12))
            } else {
                val entries = result.optJSONArray("items") ?: JSONArray()
                rows.addView(spaced(sectionLabel(strings.get(R.string.passkey_accounts)), 16))
                if (entries.length() == 0) rows.addView(spaced(sectionLabel(strings.get(R.string.autofill_no_results)), 8))
                for (i in 0 until entries.length()) {
                    val entry = entries.getJSONObject(i)
                    val credentialId = entry.getString("credential_id")
                    val username = entry.optString("username")
                    val name = entry.optString("display_name")
                    val row = credentialRow(username.ifBlank { name.ifBlank { strings.get(R.string.passkey_accounts) } },
                        if (name == username) "" else name) { if (isCurrent() && !busy) selectCredential(credentialId) }
                    loginRows += credentialId to row
                    rows.addView(spaced(row, 8))
                }
                confirmButton.visibility = if (entries.length() == 0) View.GONE else View.VISIBLE
                selectCredential(if (entries.length() == 1) entries.getJSONObject(0).getString("credential_id") else "")
                if (simplify && !returning && entries.length() == 1 && selectedCredential.isNotEmpty() &&
                    entries.getJSONObject(0).optString("partition_id") == requestedPartition) {
                    returning = true
                    // 先显示候选；取消快捷验证后仍能手动确认同一次请求。
                    authorizeSelection()
                }
            }
        }
    }

    private fun selectCredential(credential: String) {
        selectedCredential = credential
        for ((id, row) in loginRows) {
            row.setBackgroundResource(if (id == credential) R.drawable.passkey_row_selected else R.drawable.passkey_row)
        }
        val enabled = credential.isNotEmpty()
        confirmButton.isEnabled = enabled
        confirmButton.alpha = if (enabled) 1f else 0.4f
    }

    private fun authorizeSelection() {
        if (create || busy || selectedCredential.isEmpty()) return
        val credential = selectedCredential
        val selectedPartition = partition
        val selectionGeneration = generation
        authenticate { finishSelection(credential, "", selectedPartition, selectionGeneration) }
    }

    private fun confirm(login: JSONObject?) {
        if (busy) return
        val selectedPartition = partition
        val selectionGeneration = generation
        val linkedLoginId = login?.getString("id").orEmpty()
        val association = if (!create) "" else "\n\n" + (
            if (login == null) strings.get(R.string.passkey_no_account)
            else strings.get(R.string.passkey_linked_account, "${login.getString("title")} · ${login.getString("username")} · ${login.getString("origin")}"))
        AlertDialog.Builder(this, R.style.CredentialDialogTheme).setTitle(strings.get(if (create) R.string.passkey_create else R.string.passkey_login_title))
            .setMessage(site.text.toString() + association).setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(strings.get(R.string.passkey_add)) { _, _ ->
                if (selectionGeneration == generation && selectedPartition == partition) {
                    authenticate { finishSelection("", linkedLoginId, selectedPartition, selectionGeneration) }
                }
            }.create().apply {
                window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                show()
            }
    }

    private fun finishSelection(credential: String, linkedLoginId: String, selectedPartition: String, selectionGeneration: Int) {
        if (!active || isFinishing) return
        if (selectedPartition != partition || selectionGeneration != generation) {
            showNotice(strings.get(R.string.passkey_failed), true)
            return
        }
        delivering = true
        updateBusy(true)
        var response = ""
        execute({ response = call(selectedPartition, true, credential, linkedLoginId).getJSONObject("result").toString() }) {
            try {
                val result = Intent()
                if (create) PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(response))
                else PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(response)))
                setResult(RESULT_OK, result); finish()
            } catch (_: Exception) {
                delivering = false
                returning = false
                updateBusy(false)
                showNotice(strings.get(R.string.passkey_response_invalid), true)
                releasePromptGuard()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        stopped = false
        val metrics = resources.displayMetrics
        window.setLayout(minOf(metrics.widthPixels - dp(40), dp(420)), WindowManager.LayoutParams.WRAP_CONTENT)
        window.setGravity(Gravity.CENTER)
    }

    override fun onResume() {
        super.onResume()
        stopped = false
        if (!delivering && !promptVisible()) preservingStop = false
    }

    private fun promptVisible() = ::verification.isInitialized && verification.isPrompting()

    private fun releasePromptGuard(complete: (() -> Unit)? = null) {
        // 等系统验证窗口关闭后的生命周期通知；仍在后台时结束会话，不能继续凭据操作。
        main.post { main.post release@{
            if (!active || delivering || promptVisible()) return@release
            if (stopped) {
                endSession()
                if (!isFinishing) finish()
                return@release
            }
            preservingStop = false
            complete?.invoke()
        } }
    }

    private fun endSession() {
        if (!active) return
        active = false; epoch.incrementAndGet(); generation++
        NativeAgent.deactivateUiSession(uiOwner)
        if (::verification.isInitialized) verification.cancelAuthentication()
        worker.execute { try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {} }
    }

    override fun onStop() {
        super.onStop()
        stopped = true
        // 系统生物识别和主密码框都会触发 onStop。这时结束页面会把已经通过的验证变成登录失败，而且来不及显示原因。
        if (preservingStop || delivering) return
        endSession()
        if (!isFinishing) finish()
    }
    override fun onDestroy() {
        endSession()
        main.removeCallbacksAndMessages(null); hash?.fill(0); worker.shutdown(); super.onDestroy()
    }

    private fun showNotice(text: String, error: Boolean) {
        notice.text = text
        notice.setTextColor(if (error) themeColor(android.R.attr.colorError, 0xFFB3261E.toInt())
            else themeColor(android.R.attr.textColorSecondary, 0xFF5C5F6A.toInt()))
        notice.visibility = if (text.isBlank()) View.GONE else View.VISIBLE
    }

    private fun showOriginWarning(code: String, details: Any?): Boolean {
        if (!create) return false
        val reason = when (code) {
            "related_origins_timeout" -> R.string.passkey_origin_timeout
            "related_origins_unavailable" -> R.string.passkey_origin_unavailable
            "passkey_origin_unverified" -> R.string.passkey_origin_not_authorized
            else -> return false
        }
        val sites = NativeAgent.value(details) as? Map<*, *> ?: return false
        val origin = sites["origin"] as? String ?: return false
        val rpId = sites["rp_id"] as? String ?: return false
        if (origin.isEmpty() || rpId.isEmpty()) return false
        site.text = strings.get(R.string.passkey_origin_target, origin, rpId)
        site.visibility = View.VISIBLE
        showNotice(strings.get(reason), true)
        unlockButton.visibility = View.GONE
        passwordButton.visibility = View.GONE
        partitionControls.removeAllViews()
        clearEntries()
        return true
    }

    private fun showVerification() {
        if (!::unlockButton.isInitialized) return
        unlockButton.visibility = View.VISIBLE
        passwordButton.visibility = View.VISIBLE
    }

    private fun appLabel(): String = try {
        packageManager.getApplicationLabel(packageManager.getApplicationInfo(info.packageName, 0)).toString()
    } catch (_: Exception) { info.packageName }

    private fun sectionLabel(text: String) = TextView(this).apply {
        this.text = text
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        setTypeface(typeface, Typeface.BOLD)
        setTextColor(themeColor(android.R.attr.textColorSecondary, 0xFF5C5F6A.toInt()))
    }

    private fun primaryButton(label: String, onClick: () -> Unit) = Button(this, null, 0, R.style.CredentialPrimaryAction).apply {
        text = label
        setOnClickListener { onClick() }
    }

    private fun secondaryButton(label: String, onClick: () -> Unit) = Button(this, null, 0, R.style.CredentialAction).apply {
        text = label
        setOnClickListener { onClick() }
    }

    private fun spaced(view: View, top: Int): View {
        val params = (view.layoutParams as? LinearLayout.LayoutParams) ?: LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
        params.width = LinearLayout.LayoutParams.MATCH_PARENT
        params.topMargin = dp(top)
        view.layoutParams = params
        return view
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun themeColor(attr: Int, fallback: Int): Int {
        val value = TypedValue()
        if (!theme.resolveAttribute(attr, value, true)) return fallback
        return if (value.resourceId != 0) getColor(value.resourceId) else value.data
    }
}

internal class CredentialScroll(context: Context) : ScrollView(context) {
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val mode = MeasureSpec.getMode(heightMeasureSpec)
        if (mode == MeasureSpec.EXACTLY) {
            super.onMeasure(widthMeasureSpec, heightMeasureSpec)
            return
        }
        val screenLimit = (resources.displayMetrics.heightPixels * 0.72f).toInt()
        val maxHeight = if (mode == MeasureSpec.UNSPECIFIED) screenLimit
            else minOf(screenLimit, MeasureSpec.getSize(heightMeasureSpec))
        super.onMeasure(widthMeasureSpec, MeasureSpec.makeMeasureSpec(maxHeight, MeasureSpec.AT_MOST))
    }
}

internal fun Context.credentialRow(title: String, subtitle: String, select: () -> Unit) = LinearLayout(this).apply {
    fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    orientation = LinearLayout.VERTICAL
    background = context.getDrawable(R.drawable.passkey_row)
    setPaddingRelative(dp(16), dp(12), dp(16), dp(12))
    minimumHeight = dp(56)
    isFocusable = true
    isScreenReaderFocusable = true
    setOnClickListener { select() }
    addView(TextView(context).apply {
        text = title
        setTextAppearance(android.R.style.TextAppearance_Material_Subhead)
        setTypeface(typeface, Typeface.BOLD)
        maxLines = 2
        ellipsize = TextUtils.TruncateAt.END
    })
    if (subtitle.isNotBlank()) addView(TextView(context).apply {
        setTextAppearance(android.R.style.TextAppearance_Material_Caption)
        text = subtitle
        textSize = 13f
        setPadding(0, dp(2), 0, 0)
        maxLines = 2
        ellipsize = TextUtils.TruncateAt.END
    })
}
