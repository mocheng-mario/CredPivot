package com.credpivot.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.text.Editable
import android.text.InputFilter
import android.text.InputType
import android.text.TextWatcher
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.window.OnBackInvokedDispatcher
import android.widget.*
import io.flutter.plugin.common.MethodChannel
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.security.MessageDigest
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.PasswordCredential
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest

/** 独立系统验证页，不把 Flutter 主窗口带到前台，也不通过剪贴板交付密码。 */
class AutofillActivity : Activity() {
    private class SaveWrite {
        private enum class State { QUEUED, RUNNING, CANCELLED }

        private val state = AtomicReference(State.QUEUED)
        private val main = Handler(Looper.getMainLooper())
        private var result: Result<Unit>? = null
        private var observer: ((Result<Unit>) -> Unit)? = null

        val running: Boolean get() = state.get() == State.RUNNING
        fun start() = state.compareAndSet(State.QUEUED, State.RUNNING)
        fun cancelQueued() = state.compareAndSet(State.QUEUED, State.CANCELLED)

        fun observe(observer: ((Result<Unit>) -> Unit)?) {
            this.observer = observer
            result?.let { observer?.invoke(it) }
        }

        fun complete(outcome: Result<Unit>) {
            main.post {
                result = outcome
                observer?.invoke(outcome)
            }
        }
    }

    // 跨配置变更只在进程内保留原请求和结果，避免把凭据写入系统保存状态。
    private data class RetainedSave(
        val request: AutofillRequests.Pending,
        val deadline: Long,
        val write: SaveWrite?,
    )

    private val uiOwner = java.util.UUID.randomUUID().toString()
    private val strings by lazy { AndroidStrings(this) }
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val epoch = AtomicLong()
    private lateinit var verification: VaultAuthentication
    private lateinit var secure: SecureStore
    private lateinit var pending: AutofillRequests.Pending
    private lateinit var container: LinearLayout
    private lateinit var notice: TextView
    private lateinit var rows: LinearLayout
    private var selectedPartition = "00000000-0000-4000-8000-000000000001"
    private var query = ""
    private var offset = 0
    private var listGeneration = 0
    private var otpMode = false
    private var active = true
    private var busy = false
        set(value) {
            field = value
            updateSaveControls?.invoke()
        }
    private var updateSaveControls: (() -> Unit)? = null
    private var saveForm: View? = null
    private var updatePicker: View? = null
    private var updateUsername = ""
    private var saveWrite: SaveWrite? = null
    private val saveWriteInProgress: Boolean get() = saveWrite != null
    private var deadline = 0L
    private var stopped = false
    private var searchTask: Runnable? = null
    private var providerCreate: ProviderCreateCredentialRequest? = null
    private var providerGet: ProviderGetCredentialRequest? = null
    private var submittedUsername = ""
    private var submittedPassword = ""
    private var allowedUsers = emptySet<String>()
    private var callerFingerprint: String? = null
    private var systemCallerFingerprint: String? = null
    private var verifiedWebsite = false
    private var manualSelection = false
    private val incomingUsername: String get() = if (providerCreate != null) submittedUsername else pending.form.username?.value.orEmpty()
    private val incomingPassword: String get() = if (providerCreate != null) submittedPassword else pending.form.savedPassword

    private fun receiveRequest(): AutofillRequests.Pending? {
        intent.getStringExtra("request")?.let { return AutofillRequests.take(it) }
        if (android.os.Build.VERSION.SDK_INT < 34) return null
        val creation = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val info = if (creation != null) {
            val request = creation.callingRequest as? CreatePasswordRequest ?: return null
            if (request.id.length > 32768 || request.password.length > 32768) return null
            providerCreate = creation; submittedUsername = request.id; submittedPassword = request.password
            creation.callingAppInfo
        } else {
            val retrieval = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return null
            val request = retrieval.credentialOptions.singleOrNull() as? GetPasswordOption ?: return null
            if (request.allowedUserIds.size > 1000) return null
            providerGet = retrieval; allowedUsers = request.allowedUserIds
            retrieval.callingAppInfo
        }
        val origin = PasskeyCaller.browserOrigin(info)?.let(android.net.Uri::parse)
        systemCallerFingerprint = info.signingInfo.apkContentsSigners.singleOrNull()?.let {
            PasskeyCaller.fingerprint(MessageDigest.getInstance("SHA-256").digest(it.toByteArray()))
        }
        return AutofillRequests.Pending(AutofillForm(info.packageName, origin?.host, origin?.scheme ?: "https",
            null, null, null, null, port = origin?.port?.takeIf { it > 0 }, secureWebsite = origin?.scheme == "https"), creation != null)
    }

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        val retained = lastNonConfigurationInstance as? RetainedSave
        val request = try {
            if (retained != null && intent.hasExtra("request")) retained.request else receiveRequest()
        } catch (_: Exception) { null }
        if (request == null) { finish(); return }
        pending = request
        deadline = retained?.deadline ?: (SystemClock.elapsedRealtime() + 120_000)
        saveWrite = retained?.write?.takeIf { it.running }
        if (saveWrite == null && requestExpired()) { finish(); return }
        // 系统补入的结构若已切换到别的页面，不能继续使用原来的授权。
        @Suppress("DEPRECATION")
        val structure = intent.getParcelableExtra<android.app.assist.AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        if (structure != null && providerGet == null && providerCreate == null) {
            val current = AutofillForm.parse(structure)
            if (current == null || current.packageName != pending.form.packageName || current.origin != pending.form.origin ||
                current.secureWebsite != pending.form.secureWebsite || current.ids.toSet() != pending.form.ids.toSet()) {
                finish(); return
            }
        }
        NativeAgent.activateUiSession(uiOwner)
        secure = SecureStore(this)
        verification = VaultAuthentication(this, secure, worker) { epoch.get() }
        if (pending.save) {
            window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
            if (Build.VERSION.SDK_INT >= 33) {
                onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT) {
                    backFromSave()
                }
            }
        }
        container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            if (pending.save) {
                setPadding(dp(20), dp(20), dp(20), dp(20))
                isFocusableInTouchMode = true
            } else setPadding(24, 32, 24, 24)
        }
        setContentView(ScrollView(this).apply {
            if (pending.save) fitsSystemWindows = true
            addView(container)
        })
        container.addView(TextView(this).apply { text = strings.get(if (pending.save) R.string.autofill_save_title else R.string.autofill_title); textSize = 24f })
        container.addView(TextView(this).apply { text = targetDescription(); setPadding(0, 16, 0, 16) })
        notice = TextView(this).apply {
            setPadding(0, 8, 0, 16)
            if (pending.save) accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        container.addView(notice)
        val retry = Button(this).apply { text = strings.get(R.string.autofill_unlock); setOnClickListener { unlock() } }
        container.addView(retry)
        container.addView(Button(this).apply { text = strings.get(R.string.autofill_master_password); setOnClickListener { authenticate("password", unlockOnly = true) { showPicker() } } })
        container.addView(Button(this).apply {
            text = strings.get(android.R.string.cancel)
            setOnClickListener { if (pending.save) backFromSave() else finish() }
        })
        val write = saveWrite
        if (write == null) unlock() else {
            busy = true
            observeSave(write, onFailure = ::unlock)
        }
        main.postDelayed(::expireRequest, (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0))
    }

    private fun appLabel(): String {
        val name = pending.form.packageName
        return try { packageManager.getApplicationLabel(packageManager.getApplicationInfo(name, 0)).toString() } catch (_: Exception) { name }
    }

    private fun targetDescription(): String {
        val form = pending.form
        return strings.get(R.string.autofill_target, appLabel(), form.packageName, form.origin ?: strings.get(R.string.autofill_native_target))
    }

    @Suppress("DEPRECATION")
    private fun currentFingerprint(): String? {
        val packageInfo = try {
            packageManager.getPackageInfo(pending.form.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        } catch (_: PackageManager.NameNotFoundException) {
            // Credential Manager 可提供系统已核对的发起方签名，即使包对本 App 不可见。
            return systemCallerFingerprint
        }
        return packageInfo.signingInfo?.apkContentsSigners?.singleOrNull()?.let {
            PasskeyCaller.fingerprint(MessageDigest.getInstance("SHA-256").digest(it.toByteArray()))
        }
    }

    private fun verifyTarget() {
        val form = pending.form
        val fingerprint = currentFingerprint()
        if ((callerFingerprint != null && callerFingerprint != fingerprint) ||
            (systemCallerFingerprint != null && systemCallerFingerprint != fingerprint))
            throw AgentFailure("account_changed", strings.get(R.string.autofill_target_changed))
        callerFingerprint = fingerprint
        verifiedWebsite = false
        if (fingerprint == null) return
        val domain = form.domain ?: return
        if (!form.secureWebsite) return
        verifiedWebsite = PasskeyCaller.isTrustedBrowser(form.packageName, fingerprint) ||
            ((form.port == null || form.port == 443) && domain.contains('.') &&
                runCatching { PasskeyCaller.verifyAssetLinks(domain, form.packageName, fingerprint, 3000) }.isSuccess)
    }

    private fun checkTarget() {
        val fingerprint = callerFingerprint
        if (fingerprint != null && currentFingerprint() != fingerprint)
            throw AgentFailure("account_changed", strings.get(R.string.autofill_target_changed))
    }

    private fun execute(
        action: () -> Unit,
        isCurrent: () -> Boolean = { true },
        onFailure: () -> Unit = {},
        complete: () -> Unit = {},
    ) {
        if (!active || isFinishing) return
        val generation = epoch.get()
        worker.execute {
            try {
                if (!active || generation != epoch.get()) return@execute
                action()
                main.post { if (active && !isFinishing && generation == epoch.get() && isCurrent()) complete() }
            } catch (error: Exception) {
                main.post { if (active && !isFinishing && generation == epoch.get() && isCurrent()) {
                    busy = false
                    notice.text = if (error is AgentFailure && error.code in listOf("otp_fields", "account_changed")) error.message
                        else strings.get(R.string.autofill_operation_failed)
                    if (pending.save) (container.parent as? ScrollView)?.smoothScrollTo(0, 0)
                    onFailure()
                } }
            }
        }
    }

    private fun authenticate(
        mode: String = "authenticateTouchId",
        unlockOnly: Boolean = false,
        onFailure: () -> Unit = {},
        complete: () -> Unit,
    ) {
        if (busy || !active || isFinishing) return
        busy = true
        val callback = object : MethodChannel.Result {
            override fun success(value: Any?) {
                if (!active || isFinishing) return
                busy = false
                if (value == true) complete()
                else {
                    notice.text = strings.get(R.string.autofill_cancelled)
                    onFailure()
                }
            }
            override fun error(code: String, message: String?, details: Any?) {
                if (!active || isFinishing) return
                busy = false
                notice.text = message ?: strings.get(R.string.autofill_operation_failed)
                onFailure()
            }
            override fun notImplemented() {
                if (!active || isFinishing) return
                busy = false
                onFailure()
            }
        }
        if (unlockOnly) verification.unlock(uiOwner, mode, strings.get(R.string.autofill_verify_reason), callback)
        else verification.authenticate(mode, strings.get(R.string.autofill_verify_reason), callback)
    }

    private fun unlock() = authenticate(unlockOnly = true) { showPicker() }

    private fun autofillLogin(partition: String, id: String, revision: String? = null): JSONObject =
        NativeAgent.call("partition_request", "partition_id" to partition, "request" to JSONObject()
            .put("type", "app_autofill_login").put("credential_id", id).put("expected_revision", revision))

    private fun selectionKey(): String? {
        val form = pending.form
        val fingerprint = callerFingerprint ?: return null
        val vault = NativeAgent.call("status").getString("vault_id")
        val input = "$vault\n${form.packageName}\n$fingerprint\n${form.origin.orEmpty()}".toByteArray()
        return "autofill-" + java.security.MessageDigest.getInstance("SHA-256").digest(input).joinToString("") { "%02x".format(it) }
    }

    private fun selection(): JSONObject {
        return try {
            val bytes = secure.read(selectionKey() ?: return JSONObject()) ?: return JSONObject()
            try { JSONObject(bytes.toString(Charsets.UTF_8)) } finally { bytes.fill(0) }
        } catch (_: Exception) { JSONObject() }
    }

    private fun rememberLogin(id: String, partition: String, bindNative: Boolean = false) {
        if (!verifiedWebsite && !bindNative) return
        try {
            val key = selectionKey() ?: return
            val bytes = JSONObject().put("partition", partition).put("login", id).toString().toByteArray()
            try { secure.write(key, bytes) } finally { bytes.fill(0) }
        } catch (_: Exception) { /* 记忆账号失败不影响本次已授权的填充。 */ }
    }

    private fun showPicker() {
        busy = true
        var choices = emptyList<JSONObject>()
        var previous = ""
        execute({
            verifyTarget()
            val partitions = NativeAgent.call("vault_manage", "action" to JSONObject().put("action", "partition_list"))
                .getJSONArray("partitions")
            choices = (0 until partitions.length()).map { partitions.getJSONObject(it) }
            previous = selection().optString("partition")
        }) {
            if (choices.isEmpty()) {
                busy = false
                if (pending.save) notice.text = strings.get(R.string.autofill_operation_failed)
                return@execute
            }
            if (previous.isNotEmpty() && !::rows.isInitialized) selectedPartition = previous
            if (choices.none { it.optString("id") == selectedPartition }) selectedPartition = choices.first().getString("id")
            container.removeViews(3, container.childCount - 3)
            if (pending.save) showSaveForm(choices) else showAccountPicker(choices)
        }
    }

    private fun showAccountPicker(choices: List<JSONObject>? = null) {
        val picker = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        container.addView(picker)
        if (choices == null) {
            saveForm?.visibility = View.GONE
            updatePicker = picker
            picker.addView(TextView(this).apply {
                text = strings.get(R.string.autofill_update_existing)
                textSize = 20f
                setTypeface(typeface, Typeface.BOLD)
            })
        } else {
            picker.addView(Spinner(this).apply {
                adapter = ArrayAdapter(this@AutofillActivity, android.R.layout.simple_spinner_dropdown_item, choices.map { it.getString("name") })
                setSelection(choices.indexOfFirst { it.getString("id") == selectedPartition })
                onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                    override fun onNothingSelected(parent: AdapterView<*>?) {}
                    override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                        selectedPartition = choices[position].getString("id")
                        offset = 0
                        loadRows()
                    }
                }
            })
        }
        otpMode = !pending.save && (pending.form.otpFocused ||
            (pending.form.otp != null && pending.form.password == null && pending.form.username == null))
        if (!pending.save && pending.form.otp != null && (pending.form.password != null || pending.form.username != null)) {
            picker.addView(Switch(this).apply { text = strings.get(R.string.autofill_otp); isChecked = otpMode
                setOnCheckedChangeListener { _, checked -> otpMode = checked; offset = 0; loadRows() } })
        }
        picker.addView(EditText(this).apply {
            hint = strings.get(R.string.autofill_search); setSingleLine()
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    query = s?.toString().orEmpty().take(256); offset = 0
                    searchTask?.let(main::removeCallbacks)
                    searchTask = Runnable { loadRows() }.also { main.postDelayed(it, 250) }
                }
                override fun afterTextChanged(s: Editable?) {}
            })
        })
        rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        picker.addView(rows)
        picker.addView(Button(this).apply {
            text = strings.get(R.string.autofill_choose_manually)
            setOnClickListener {
                if (pending.save && busy) return@setOnClickListener
                manualSelection = !manualSelection
                text = strings.get(if (manualSelection) R.string.autofill_show_recommended else R.string.autofill_choose_manually)
                offset = 0
                loadRows()
            }
        })
        picker.addView(Button(this).apply {
            text = strings.get(if (pending.save) R.string.autofill_back_to_save else android.R.string.cancel)
            setOnClickListener { if (pending.save) closeUpdatePicker() else finish() }
        })
        busy = false
        loadRows()
    }

    private fun closeUpdatePicker() {
        if (busy) return
        val picker = updatePicker ?: return
        listGeneration++
        searchTask?.let(main::removeCallbacks)
        container.removeView(picker)
        updatePicker = null
        updateUsername = ""
        query = ""
        offset = 0
        manualSelection = false
        notice.text = ""
        saveForm?.visibility = View.VISIBLE
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (::pending.isInitialized && pending.save) backFromSave() else super.onBackPressed()
    }

    private fun backFromSave() {
        if (updatePicker != null) closeUpdatePicker()
        else if (!saveWriteInProgress) finish()
    }

    private fun restoreUpdateRows() {
        searchTask?.let(main::removeCallbacks)
        searchTask = null
        loadRows(keepNotice = true)
    }

    private fun loadRows(keepNotice: Boolean = false) {
        if (!::rows.isInitialized || !active || isFinishing) return
        if (pending.save && (busy || updatePicker == null)) return
        rows.removeAllViews()
        val generation = ++listGeneration
        val partition = selectedPartition; val search = query; val pageOffset = offset; val totp = otpMode
        val manual = manualSelection
        var items = emptyList<JSONObject>()
        var fetchedCount = 0
        execute({
            val result = NativeAgent.call("partition_request", "partition_id" to partition,
                "request" to JSONObject().put("type", if (totp) "totp_list" else "credential_list")
                    .put("query", search).put("limit", 100).put("offset", pageOffset))
            val array = result.optJSONArray("items") ?: JSONArray()
            // 后续账号过滤或插入网站推荐会改变展示数量，分页必须以原始页为准。
            fetchedCount = array.length()
            items = (0 until array.length()).map { array.getJSONObject(it) }
            if (totp) items = items.filter { "${it.optString("issuer")} ${it.optString("account")}".contains(search, true) }
            val domain = pending.form.domain
            if (verifiedWebsite && domain != null) {
                val remembered = selection().takeIf { it.optString("partition") == partition }?.optString("login").orEmpty()
                val suggestion = try {
                    NativeAgent.call(if (totp) "browser_mfa_suggest" else "credential_suggest", "origin" to pending.form.origin,
                        "credential_id" to (if (totp) remembered else ""), "include_other_matches" to remembered.isEmpty())
                } catch (error: AgentFailure) {
                    if (!totp || remembered.isEmpty() || error.code == "locked") throw error
                    // 账号删除、迁移或网站规则修改后，旧记忆不能阻断独立 MFA。
                    NativeAgent.call("browser_mfa_suggest", "origin" to pending.form.origin, "include_other_matches" to true)
                }
                val suggested = suggestion.optJSONArray("candidates") ?: JSONArray()
                if (pageOffset == 0) {
                    val matching = (0 until suggested.length()).map { suggested.getJSONObject(it) }.filter { it.optString("partition_id") == partition }
                    val ids = matching.map { it.getString("id") }.toSet()
                    val filtered = matching.filter {
                        search.isBlank() || "${it.optString("title")} ${it.optString("display_name")} ${it.optString("username")} ${it.optString("issuer")} ${it.optString("account")}".contains(search, true)
                    }
                    items = if (manual) filtered + items.filter { it.getString("id") !in ids } else filtered
                } else if (!manual) {
                    items = emptyList()
                }
            } else if (!manual) {
                val binding = if (domain == null && !totp) selection() else JSONObject()
                val id = binding.takeIf { it.optString("partition") == partition }?.optString("login").orEmpty()
                items = if (id.isEmpty()) emptyList() else {
                    try {
                        val item = autofillLogin(partition, id).getJSONObject("item")
                        listOf(item).filter { search.isBlank() || "${it.optString("title")} ${it.optString("username")}".contains(search, true) }
                    } catch (error: AgentFailure) {
                        if (error.code != "account_changed") throw error
                        emptyList()
                    }
                }
            }
            if (providerGet != null && allowedUsers.isNotEmpty()) items = items.filter { it.optString("username") in allowedUsers }
        }, isCurrent = { generation == listGeneration && (!pending.save || !busy) }) {
            rows.removeAllViews()
            if (!keepNotice) notice.text = strings.get(
                if (verifiedWebsite && !manual) R.string.autofill_verified_target else R.string.autofill_manual_notice)
            for (item in items) {
                rows.addView(Button(this).apply {
                    text = if (totp) "${item.optString("issuer")} · ${item.optString("account")}" else
                        "${item.optString("title", item.optString("display_name", item.optString("origin")))}\n${item.optString("username")} · ${item.optString("origin")}"
                    isAllCaps = false
                    setOnClickListener { confirmSelection(item, totp) }
                })
            }
            if (items.isEmpty()) rows.addView(TextView(this).apply {
                text = strings.get(if (pending.save) R.string.autofill_no_update_results else R.string.autofill_no_results)
            })
            if (!totp && manual) {
                if (pageOffset > 0) rows.addView(Button(this).apply { text = strings.get(R.string.autofill_previous); setOnClickListener { offset = (offset - 100).coerceAtLeast(0); loadRows() } })
                if (fetchedCount >= 100) rows.addView(Button(this).apply { text = strings.get(R.string.autofill_next); setOnClickListener { offset += 100; loadRows() } })
            }
        }
    }

    private fun confirmSelection(item: JSONObject, totp: Boolean) {
        if (busy) return
        val partitionAtSelection = selectedPartition
        val title = if (totp) "${item.optString("issuer")} · ${item.optString("account")}" else
            "${item.optString("title", item.optString("display_name", item.optString("origin")))} · ${item.optString("username")}"
        // 仅在系统未提供账号且表单值未变时保留已有账号。
        val submitted = when {
            !pending.save -> ""
            updateUsername.isBlank() && updateUsername == incomingUsername -> item.optString("username")
            else -> updateUsername
        }
        val confirmation = strings.get(R.string.autofill_confirm, title, targetDescription()) +
            (if (!verifiedWebsite || manualSelection) "\n\n" + strings.get(R.string.autofill_manual_notice) else "") +
            if (pending.save) "\n" + strings.get(R.string.autofill_submitted_account, submitted) else ""
        val bindNative = if (!pending.save && !totp && pending.form.domain == null && callerFingerprint != null && manualSelection) {
            CheckBox(this).apply { text = strings.get(R.string.autofill_bind_native); setPadding(48, 16, 32, 16) }
        } else null
        AlertDialog.Builder(this).setTitle(strings.get(if (pending.save) R.string.autofill_update_title else R.string.autofill_confirm_title))
            .setMessage(confirmation).apply { if (bindNative != null) setView(bindNative) }
            .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok) { _, _ ->
                authenticate(onFailure = { if (pending.save) restoreUpdateRows() }) {
                    if (partitionAtSelection != selectedPartition) { notice.text = strings.get(R.string.autofill_operation_failed); return@authenticate }
                    if (pending.save) {
                        writeCredential(onFailure = ::restoreUpdateRows) {
                            checkTarget()
                            NativeAgent.call("app_credential_password_update", "credential_id" to item.getString("id"),
                                "expected_revision" to item.getString("current_revision"),
                                "username" to submitted,
                                "password" to incomingPassword)
                        }
                    } else {
                        busy = true
                        fill(item, totp, partitionAtSelection, bindNative?.isChecked == true)
                    }
                }
            }.show().window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    @Suppress("DEPRECATION")
    private fun fill(item: JSONObject, totp: Boolean, partition: String, bindNative: Boolean) {
        var response: FillResponse? = null
        var credentialResult: Intent? = null
        execute({
            checkTarget()
            val form = pending.form
            if (providerGet != null) {
                val secret = autofillLogin(partition, item.getString("id"), item.getString("current_revision"))
                val username = secret.getString("username")
                if (allowedUsers.isNotEmpty() && username !in allowedUsers) throw AgentFailure("account_changed", strings.get(R.string.autofill_operation_failed))
                credentialResult = Intent().also { result -> PendingIntentHandler.setGetCredentialResponse(result,
                    GetCredentialResponse(PasswordCredential(username, secret.getString("password")))) }
                rememberLogin(item.getString("id"), partition, bindNative)
                return@execute
            }
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, if (totp) item.optString("issuer") else item.optString("username"))
            }
            val dataset = Dataset.Builder(presentation)
            if (totp) {
                val code = NativeAgent.call("vault_manage", "action" to JSONObject().put("action", "totp_status")
                    .put("id", item.getString("id")).put("min_valid_seconds", 0).put("passive", false)).getString("code")
                if (form.otpFields.size > 1) {
                    if (form.otpFields.size != code.length) throw AgentFailure("otp_fields", strings.get(R.string.autofill_otp_length))
                    form.otpFields.forEachIndexed { index, field -> dataset.setValue(field.id, AutofillValue.forText(code[index].toString())) }
                } else dataset.setValue(form.otp!!.id, AutofillValue.forText(code))
            } else {
                val secret = autofillLogin(partition, item.getString("id"), item.getString("current_revision"))
                form.username?.let { dataset.setValue(it.id, AutofillValue.forText(secret.getString("username"))) }
                form.password?.let { dataset.setValue(it.id, AutofillValue.forText(secret.getString("password"))) }
                rememberLogin(item.getString("id"), partition, bindNative)
            }
            response = FillResponse.Builder().addDataset(dataset.build()).apply { form.saveInfo()?.let(::setSaveInfo) }.build()
        }) {
            setResult(RESULT_OK, credentialResult ?: Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
            finish()
        }
    }

    private fun showSaveForm(choices: List<JSONObject>) {
        val verifiedOrigin = pending.form.origin?.takeIf { verifiedWebsite }
        val app = appLabel()
        val source = strings.get(R.string.autofill_source_app, app, pending.form.packageName)
        (container.getChildAt(0) as TextView).apply {
            text = strings.get(R.string.autofill_save_credential)
            setTypeface(typeface, Typeface.BOLD)
        }
        (container.getChildAt(1) as TextView).apply {
            text = if (verifiedOrigin == null) source else
                "$source\n${strings.get(R.string.autofill_source_website, verifiedOrigin)}"
            background = getDrawable(R.drawable.passkey_card)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            (layoutParams as LinearLayout.LayoutParams).topMargin = dp(12)
        }

        val defaultName = verifiedOrigin?.let { pending.form.domain } ?: app
        val name = saveField(defaultName, 256, InputType.TYPE_TEXT_FLAG_CAP_SENTENCES)
        val account = saveField(incomingUsername, 32768, InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        val partition = Spinner(this).apply {
            adapter = ArrayAdapter(this@AutofillActivity, android.R.layout.simple_spinner_dropdown_item, choices.map { it.getString("name") })
            setSelection(choices.indexOfFirst { it.getString("id") == selectedPartition })
            minimumHeight = dp(48)
        }
        val group = Spinner(this).apply { minimumHeight = dp(48) }
        val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { isIndeterminate = true }
        val save = saveButton(R.string.autofill_save_action, primary = true)
        val update = saveButton(R.string.autofill_update_existing).apply {
            setOnClickListener {
                if (!busy) {
                    updateUsername = account.text.toString()
                    showAccountPicker()
                }
            }
        }
        val retry = saveButton(R.string.autofill_retry_destination)
        val cancel = saveButton(android.R.string.cancel).apply { setOnClickListener { backFromSave() } }

        val form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addSaveField(R.string.autofill_name, name)
            addSaveField(R.string.autofill_account, account)
            addSaveField(R.string.autofill_password, TextView(this@AutofillActivity).apply {
                text = "••••••••"
                textSize = 18f
                contentDescription = strings.get(R.string.autofill_password_hidden)
                setPadding(0, dp(6), 0, dp(6))
            })
            addSaveField(R.string.autofill_save_partition, partition)
            addSaveField(R.string.autofill_save_group, group)
            addSpaced(progress, 8)
            addSpaced(save, 12)
            addSpaced(update, 8)
            addSpaced(retry, 8)
            addSpaced(cancel, 8)
        }
        saveForm = form
        container.addView(form)
        container.requestFocus()

        var groups = emptyList<JSONObject>()
        var destinationReady = false
        var hasExisting = false
        updateSaveControls = {
            for (field in listOf(name, account, partition)) field.isEnabled = !busy
            cancel.isEnabled = !saveWriteInProgress
            save.isEnabled = destinationReady && !busy
            save.alpha = if (save.isEnabled) 1f else 0.45f
            group.isEnabled = destinationReady && !busy && groups.isNotEmpty()
            update.isEnabled = !busy
            update.visibility = if (destinationReady && hasExisting) View.VISIBLE else View.GONE
            retry.visibility = if (!destinationReady && !busy) View.VISIBLE else View.GONE
            progress.visibility = if (busy) View.VISIBLE else View.GONE
        }

        fun loadDestination() {
            val partitionId = selectedPartition
            destinationReady = false
            busy = true
            notice.text = ""
            var fetchedGroups = emptyList<JSONObject>()
            var foundExisting = false
            execute({
                val result = NativeAgent.call("partition_request", "partition_id" to partitionId,
                    "request" to JSONObject().put("type", "credential_group_list").put("scope", "login"))
                val rows = result.getJSONArray("items")
                fetchedGroups = (0 until rows.length()).map { rows.getJSONObject(it) }
                foundExisting = runCatching {
                    val credentials = NativeAgent.call("partition_request", "partition_id" to partitionId,
                        "request" to JSONObject().put("type", "credential_list").put("limit", 1))
                    credentials.getJSONArray("items").length() > 0
                }.getOrDefault(true)
            }, isCurrent = { partitionId == selectedPartition }) {
                groups = fetchedGroups
                hasExisting = foundExisting
                group.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item,
                    listOf(strings.get(R.string.autofill_ungrouped)) + groups.map { it.getString("name") })
                destinationReady = true
                busy = false
            }
        }

        partition.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onNothingSelected(parent: AdapterView<*>?) {}
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                val target = choices[position].getString("id")
                if (target == selectedPartition) return
                selectedPartition = target
                group.adapter = ArrayAdapter(this@AutofillActivity, android.R.layout.simple_spinner_dropdown_item, emptyList<String>())
                loadDestination()
            }
        }
        retry.setOnClickListener { authenticate(unlockOnly = true) { loadDestination() } }
        save.setOnClickListener {
            if (busy || !destinationReady) return@setOnClickListener
            val partitionId = selectedPartition
            val title = name.text.toString()
            val username = account.text.toString()
            val groupId = groups.getOrNull(group.selectedItemPosition - 1)?.getString("id")
            notice.text = ""
            authenticate {
                if (partitionId != selectedPartition) {
                    notice.text = strings.get(R.string.autofill_operation_failed)
                    return@authenticate
                }
                writeCredential {
                    checkTarget()
                    val requestId = intent.getStringExtra("request") ?: intent.data?.lastPathSegment
                        ?: throw AgentFailure("bad_args", strings.get(R.string.autofill_operation_failed))
                    val request = JSONObject()
                        .put("type", "credential_save")
                        .put("request_id", "android-system-save:$requestId")
                        .put("origin", verifiedOrigin.orEmpty())
                        .put("display_name", title)
                        .put("username", username)
                        .put("password", incomingPassword)
                        .put("group_id", groupId ?: JSONObject.NULL)
                    NativeAgent.call("partition_request", "partition_id" to partitionId, "request" to request)
                }
            }
        }
        loadDestination()
    }

    private fun saveField(value: String, maxLength: Int, variation: Int) = EditText(this).apply {
        inputType = InputType.TYPE_CLASS_TEXT or variation
        setSingleLine()
        filters = arrayOf(InputFilter.LengthFilter(maxLength))
        setText(value)
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        isSaveEnabled = false
    }

    private fun LinearLayout.addSaveField(label: Int, field: View) {
        field.id = View.generateViewId()
        addSpaced(TextView(this@AutofillActivity).apply {
            text = strings.get(label)
            labelFor = field.id
            setTypeface(typeface, Typeface.BOLD)
        }, 12)
        addView(field)
    }

    private fun LinearLayout.addSpaced(child: View, top: Int) {
        addView(child, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = dp(top) })
    }

    private fun saveButton(label: Int, primary: Boolean = false) = Button(this).apply {
        text = strings.get(label)
        isAllCaps = false
        minHeight = dp(48)
        minimumHeight = dp(48)
        if (primary) {
            background = getDrawable(R.drawable.passkey_primary)
            backgroundTintList = null
            setTextColor(android.graphics.Color.WHITE)
        }
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun requestExpired() = SystemClock.elapsedRealtime() >= deadline

    private fun expireRequest() {
        if (!active || isFinishing || !requestExpired()) return
        saveWrite?.cancelQueued()
        if (saveWrite?.running == true) return
        endSession()
        finish()
    }

    private fun writeCredential(onFailure: () -> Unit = {}, action: () -> Unit) {
        if (!active || isFinishing || saveWriteInProgress) return
        if (requestExpired()) { expireRequest(); return }
        val write = SaveWrite()
        saveWrite = write
        busy = true
        observeSave(write, onFailure)
        worker.execute {
            if (write.start()) write.complete(runCatching {
                check(!requestExpired())
                action()
            })
        }
    }

    private fun observeSave(write: SaveWrite, onFailure: () -> Unit) {
        write.observe { outcome ->
            if (!active || isFinishing || saveWrite !== write) return@observe
            saveWrite = null
            write.observe(null)
            val error = outcome.exceptionOrNull()
            if (error == null) {
                saved()
                endSession()
            } else if (stopped || requestExpired()) {
                endSession()
                finish()
            } else {
                busy = false
                notice.text = if (error is AgentFailure && error.code == "account_changed") error.message
                    else strings.get(R.string.autofill_operation_failed)
                (container.parent as? ScrollView)?.smoothScrollTo(0, 0)
                onFailure()
            }
        }
    }

    private fun saved() {
        if (providerCreate != null) {
            setResult(RESULT_OK, Intent().also { PendingIntentHandler.setCreateCredentialResponse(it, CreatePasswordResponse()) })
        } else {
            Toast.makeText(this, strings.get(R.string.autofill_saved), Toast.LENGTH_SHORT).show()
        }
        finish()
    }

    private fun endSession(afterWrite: Boolean = false) {
        if (!active) return
        active = false; epoch.incrementAndGet(); listGeneration++
        if (!afterWrite) NativeAgent.deactivateUiSession(uiOwner)
        searchTask?.let(main::removeCallbacks)
        if (::verification.isInitialized) verification.cancelAuthentication()
        worker.execute {
            if (afterWrite) NativeAgent.deactivateUiSession(uiOwner)
            try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {}
        }
    }

    override fun onStart() {
        super.onStart()
        stopped = false
    }

    override fun onStop() {
        super.onStop()
        stopped = true
        if (saveWrite?.cancelQueued() == true) {
            saveWrite?.observe(null)
            saveWrite = null
        }
        if (isChangingConfigurations && ::pending.isInitialized && pending.save && !isFinishing) {
            saveWrite?.observe(null)
            return
        }
        // 已开始的写入保留授权，直到交付提交结果。尚在排队的请求随页面取消。
        if (!isFinishing && saveWrite?.running == true) return
        endSession()
        if (!isFinishing) finish()
    }

    @Suppress("DEPRECATION")
    override fun onRetainNonConfigurationInstance(): Any? =
        if (::pending.isInitialized && pending.save) RetainedSave(pending, deadline, saveWrite) else null

    override fun onDestroy() {
        // onCreate 中提前结束的页面可能不会经过 onStop。
        saveWrite?.observe(null)
        // 只让已开始的写入完成，旧页面的授权随后由同一个工作队列清除。
        endSession(afterWrite = isChangingConfigurations && saveWrite?.running == true)
        main.removeCallbacksAndMessages(null); worker.shutdown(); super.onDestroy()
    }
}
