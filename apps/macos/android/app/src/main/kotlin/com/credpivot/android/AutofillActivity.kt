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
import android.text.Editable
import android.text.InputFilter
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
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
import java.security.MessageDigest
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.PasswordCredential
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderGetCredentialRequest

/** 独立系统验证页，不把 Flutter 主窗口带到前台，也不通过剪贴板交付密码。 */
open class AutofillActivity : Activity() {
    private val uiOwner = java.util.UUID.randomUUID().toString()
    private val strings by lazy { AndroidStrings(this) }
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val epoch = AtomicLong()
    private lateinit var verification: VaultAuthentication
    private lateinit var secure: SecureStore
    private lateinit var pending: AutofillRequests.Pending
    private lateinit var container: LinearLayout
    private lateinit var sourceInfo: TextView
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
    private var destinationDialog: AlertDialog? = null
    private var updatePicker: View? = null
    private var systemSave: SystemPasswordSave? = null
    private var stopped = false
    private var searchTask: Runnable? = null
    private var providerGet: ProviderGetCredentialRequest? = null
    private var allowedUsers = emptySet<String>()
    private var callerFingerprint: String? = null
    private var systemCallerFingerprint: String? = null
    private var verifiedWebsite = false
    private var manualSelection = false
    private val currentPartition: String get() = systemSave?.draft?.partitionId ?: selectedPartition

    private fun recordCheck(stage: AutofillCheck.Stage) {
        AutofillCheck.record(systemSave?.check ?: if (::pending.isInitialized) pending.check else null, stage)
    }

    private fun cancelRequest() {
        recordCheck(AutofillCheck.Stage.CANCELLED)
        finish()
    }

    private fun bindSave(save: SystemPasswordSave): Boolean {
        if (!save.attach(uiOwner)) return false
        systemSave = save
        return true
    }

    private fun receiveRequest(): AutofillRequests.Pending? {
        intent.getStringExtra("request")?.let { token ->
            val request = AutofillRequests.take(token) ?: return null
            if (request.save && !bindSave(SystemPasswordSave.open(request, token))) return null
            return request
        }
        if (android.os.Build.VERSION.SDK_INT < 34) return null
        val creation = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
        val password = if (creation != null) {
            (creation.callingRequest as? CreatePasswordRequest)?.takeIf { it.id.length <= 32768 && it.password.length <= 32768 }
                ?: return null
        } else null
        val info = if (creation != null) {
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
        val request = AutofillRequests.Pending(AutofillForm(info.packageName, origin?.host, origin?.scheme ?: "https",
            null, null, null, null, port = origin?.port?.takeIf { it > 0 }, secureWebsite = origin?.scheme == "https"), creation != null)
        if (password != null) {
            val id = intent.data?.lastPathSegment ?: return null
            val provider = SystemPasswordSave.ProviderPassword(password.id, password.password, systemCallerFingerprint)
            if (!bindSave(SystemPasswordSave.open(request, id, provider))) return null
        }
        return request
    }

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        val id = intent.getStringExtra("request")
            ?: intent.data?.lastPathSegment?.takeIf { intent.action == "password_create" }
        val recovered = id?.let { SystemPasswordSave.find(it) }
        if (recovered != null) {
            if (!bindSave(recovered)) { finish(); return }
            if (recovered.original == null) {
                observeSave(recovered) {}
                return
            }
        } else if (savedInstanceState != null && intent.action == "password_create") {
            finish(); return
        }
        val request = try { recovered?.original ?: receiveRequest() } catch (_: Exception) { null }
        if (request == null) { finish(); return }
        pending = request
        AutofillCheck.opened(request.check)
        manualSelection = request.compatibilityMode
        val save = systemSave
        val fillDeadline = SystemClock.elapsedRealtime() + 120_000
        if (save?.expired == true && !save.awaitingResult) {
            recordCheck(AutofillCheck.Stage.EXPIRED)
            save.close(); finish(); return
        }
        if (save?.fromProvider == true) systemCallerFingerprint = save.fingerprint
        // 已提交的请求只接续回执，编辑中的请求仍校验系统补入的表单。
        if (recovered?.awaitingResult != true) {
            val structure = intent.getParcelableExtra<android.app.assist.AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
            if (structure != null && providerGet == null && save?.fromProvider != true) {
                val current = AutofillForm.parse(structure, request.focusedId, request.compatibilityMode)
                if (current == null || current.packageName != pending.form.packageName || current.origin != pending.form.origin ||
                    current.secureWebsite != pending.form.secureWebsite || current.ids.toSet() != pending.form.ids.toSet()) {
                    recordCheck(AutofillCheck.Stage.TARGET_CHANGED)
                    finish(); return
                }
            }
        }
        NativeAgent.activateUiSession(uiOwner)
        secure = SecureStore(this)
        verification = VaultAuthentication(this, secure, worker) { epoch.get() }
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE or WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)
        if (pending.save) {
            if (Build.VERSION.SDK_INT >= 33) {
                onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT) {
                    backFromSave()
                }
            }
        }
        container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(20), dp(20), dp(16))
            isFocusableInTouchMode = true
        }
        val scroll = if (pending.save) ScrollView(this).apply { fitsSystemWindows = true } else CredentialScroll(this)
        setContentView(scroll.apply {
            isVerticalScrollBarEnabled = false
            addView(container)
        })
        if (!pending.save) {
            val width = minOf(dp(440), resources.displayMetrics.widthPixels - dp(32)).coerceAtLeast(1)
            window.setLayout(width, WindowManager.LayoutParams.WRAP_CONTENT)
        }
        container.requestFocus()
        container.addView(TextView(this).apply {
            text = strings.get(if (pending.save) R.string.autofill_save_credential else R.string.autofill_title)
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
            isAccessibilityHeading = true
        })
        sourceInfo = TextView(this).apply {
            text = if (pending.save) targetDescription() else fillSourceSummary()
            textSize = 14f
            background = getDrawable(R.drawable.passkey_card)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setLineSpacing(dp(2).toFloat(), 1f)
        }
        container.addSpaced(sourceInfo, 12)
        notice = TextView(this).apply {
            textSize = 13f
            setLineSpacing(dp(2).toFloat(), 1f)
            visibility = View.GONE
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        container.addSpaced(notice, 12)
        container.addSpaced(actionButton(R.string.autofill_unlock, R.style.CredentialPrimaryAction).apply { setOnClickListener { unlock() } }, 16)
        container.addSpaced(actionButton(R.string.autofill_master_password).apply {
            setOnClickListener { authenticate("password", unlockOnly = true) { showPicker() } }
        }, 8)
        container.addSpaced(actionButton(android.R.string.cancel, R.style.CredentialQuietAction).apply {
            setOnClickListener { if (pending.save) backFromSave() else cancelRequest() }
        }, 4)
        if (save?.awaitingResult != true) unlock() else {
            busy = true
            observeSave(save, onFailure = ::unlock)
        }
        if (save == null) {
            main.postDelayed({
                if (active && !isFinishing) {
                    recordCheck(AutofillCheck.Stage.EXPIRED)
                    finish()
                }
            }, (fillDeadline - SystemClock.elapsedRealtime()).coerceAtLeast(0))
        } else {
            main.postDelayed(::expireSave, save.remainingMs)
        }
    }

    private fun appLabel(): String {
        val name = pending.form.packageName
        return try { packageManager.getApplicationLabel(packageManager.getApplicationInfo(name, 0)).toString() } catch (_: Exception) { name }
    }

    private fun fillSourceSummary(): String {
        val origin = pending.form.origin ?: return appLabel()
        return if (verifiedWebsite) strings.get(R.string.autofill_source_website, origin) else origin
    }

    private fun showNotice(message: CharSequence?) {
        notice.text = message
        notice.visibility = if (message.isNullOrBlank()) View.GONE else View.VISIBLE
    }

    private fun targetDescription(): String {
        val form = pending.form
        val website = form.origin ?: strings.get(
            if (pending.compatibilityMode) R.string.autofill_unknown_website else R.string.autofill_native_target,
        )
        return strings.get(R.string.autofill_target, appLabel(), form.packageName, website)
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

    private fun verifyTarget(saveTarget: SystemPasswordSave.Target?) {
        val requestEpoch = epoch.get()
        val form = pending.form
        val fingerprint = currentFingerprint()
        if ((saveTarget != null && saveTarget.fingerprint != fingerprint) ||
            (callerFingerprint != null && callerFingerprint != fingerprint) ||
            (systemCallerFingerprint != null && systemCallerFingerprint != fingerprint))
            throw AgentFailure("account_changed", strings.get(R.string.autofill_target_changed))
        callerFingerprint = fingerprint
        verifiedWebsite = false
        if (fingerprint == null) return
        val domain = form.domain ?: return
        if (pending.compatibilityMode || !form.secureWebsite) return
        verifiedWebsite = PasskeyCaller.isTrustedBrowser(form.packageName, fingerprint) ||
            ((form.port == null || form.port == 443) && domain.contains('.') &&
                runCatching {
                    PasskeyCaller.verifyAssetLinks(domain, form.packageName, fingerprint, 3000) { epoch.get() == requestEpoch }
                }.isSuccess)
    }

    private fun checkTarget(saveTarget: SystemPasswordSave.Target? = null) {
        val fingerprint = if (saveTarget == null) callerFingerprint else saveTarget.fingerprint
        if ((saveTarget != null || fingerprint != null) && currentFingerprint() != fingerprint)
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
                    recordCheck(if (error is AgentFailure && (error.code == "vault_changed" || error.code == "account_changed"))
                        AutofillCheck.Stage.TARGET_CHANGED else AutofillCheck.Stage.FAILED)
                    if (pending.save && error is AgentFailure && error.code == "vault_changed") {
                        finishChangedVault()
                        return@post
                    }
                    busy = false
                    showNotice(if (error is AgentFailure && error.code in listOf("otp_fields", "account_changed")) error.message
                        else strings.get(R.string.autofill_operation_failed))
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
        if (systemSave?.expired == true) { expireSave(); return }
        busy = true
        recordCheck(AutofillCheck.Stage.AUTHENTICATING)
        val callback = object : MethodChannel.Result {
            override fun success(value: Any?) {
                if (!active || isFinishing) return
                busy = false
                if (value == true) {
                    recordCheck(AutofillCheck.Stage.AUTHENTICATED)
                    complete()
                } else {
                    recordCheck(AutofillCheck.Stage.AUTH_CANCELLED)
                    showNotice(strings.get(R.string.autofill_cancelled))
                    onFailure()
                }
            }
            override fun error(code: String, message: String?, details: Any?) {
                if (!active || isFinishing) return
                busy = false
                recordCheck(AutofillCheck.Stage.AUTH_FAILED)
                showNotice(message ?: strings.get(R.string.autofill_operation_failed))
                onFailure()
            }
            override fun notImplemented() {
                if (!active || isFinishing) return
                busy = false
                recordCheck(AutofillCheck.Stage.AUTH_FAILED)
                onFailure()
            }
        }
        if (unlockOnly) verification.unlock(uiOwner, mode, strings.get(R.string.autofill_verify_reason), callback)
        else verification.authenticate(mode, strings.get(R.string.autofill_verify_reason), callback)
    }

    private fun unlock() = authenticate(unlockOnly = true) { showPicker() }

    private fun readTarget(vault: SystemPasswordSave.Vault?, partition: String?, request: JSONObject): JSONObject = when {
        vault != null -> NativeAgent.readPasswordSave(vault, partition, request)
        partition != null -> NativeAgent.call("partition_request", "partition_id" to partition, "request" to request)
        else -> NativeAgent.call(request)
    }

    private fun autofillLogin(partition: String, id: String, revision: String? = null, vault: SystemPasswordSave.Vault? = null): JSONObject =
        readTarget(vault, partition, JSONObject()
            .put("type", "app_autofill_login").put("credential_id", id).put("expected_revision", revision))

    private fun selectionKey(vaultId: String? = null): String? {
        val form = pending.form
        val fingerprint = callerFingerprint ?: return null
        val vault = vaultId ?: NativeAgent.call("status").getString("vault_id")
        val input = "$vault\n${form.packageName}\n$fingerprint\n${form.origin.orEmpty()}".toByteArray()
        return "autofill-" + java.security.MessageDigest.getInstance("SHA-256").digest(input).joinToString("") { "%02x".format(it) }
    }

    private fun selection(vaultId: String? = null): JSONObject {
        return try {
            val bytes = secure.read(selectionKey(vaultId) ?: return JSONObject()) ?: return JSONObject()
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
        val save = systemSave
        var target = save?.target
        var choices = emptyList<JSONObject>()
        var previous = ""
        execute({
            verifyTarget(target)
            if (save != null && target == null) {
                target = SystemPasswordSave.Target(NativeAgent.passwordSaveVault(), callerFingerprint)
            }
            val vault = target?.vault
            val partitions = readTarget(vault, null, JSONObject().put("type", "vault_manage")
                .put("action", JSONObject().put("action", "partition_list")))
                .getJSONArray("partitions")
            choices = (0 until partitions.length()).map { partitions.getJSONObject(it) }
            previous = selection(vault?.id).optString("partition")
        }) {
            if (choices.isEmpty()) {
                busy = false
                recordCheck(AutofillCheck.Stage.FAILED)
                showNotice(strings.get(R.string.autofill_operation_failed))
                return@execute
            }
            container.removeViews(3, container.childCount - 3)
            showNotice("")
            if (save != null) {
                save.target = checkNotNull(target)
                val preferred = previous.ifEmpty { selectedPartition }
                val initialPartition = choices.firstOrNull { it.getString("id") == preferred } ?: choices.first()
                showSaveForm(choices, initialPartition.getString("id"))
            } else {
                sourceInfo.text = fillSourceSummary()
                if (previous.isNotEmpty() && !::rows.isInitialized) selectedPartition = previous
                if (choices.none { it.optString("id") == selectedPartition }) selectedPartition = choices.first().getString("id")
                showAccountPicker(choices)
            }
        }
    }

    private fun showAccountPicker(choices: List<JSONObject>? = null) {
        val picker = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        container.addSpaced(picker, 16)
        if (choices == null) {
            saveForm?.visibility = View.GONE
            updatePicker = picker
            picker.addView(TextView(this).apply {
                text = strings.get(R.string.autofill_update_existing)
                textSize = 20f
                setTypeface(typeface, Typeface.BOLD)
            })
        } else if (choices.size > 1) {
            val partitions = choices.map { DestinationChoice(it.getString("id"), it.getString("name")) }
            picker.addView(actionButton(R.string.passkey_partition).apply {
                fun updateLabel() { text = "${partitions.first { it.id == selectedPartition }.name}  ▾" }
                updateLabel()
                setOnClickListener {
                    chooseDestination(R.string.passkey_partition, partitions, selectedPartition) { id ->
                        if (id == null || id == selectedPartition) return@chooseDestination
                        selectedPartition = id
                        updateLabel()
                        offset = 0
                        loadRows()
                    }
                }
            })
        }
        otpMode = !pending.save && (pending.form.otpFocused ||
            (pending.form.otp != null && pending.form.password == null && pending.form.username == null))
        if (!pending.save && pending.form.otp != null && (pending.form.password != null || pending.form.username != null)) {
            picker.addSpaced(Switch(this).apply {
                text = strings.get(R.string.autofill_otp)
                isChecked = otpMode
                minHeight = dp(48)
                background = getDrawable(R.drawable.passkey_card)
                setPaddingRelative(dp(14), dp(8), dp(14), dp(8))
                setOnCheckedChangeListener { _, checked -> otpMode = checked; offset = 0; loadRows() }
            }, if (picker.childCount == 0) 0 else 8)
        }
        picker.addSpaced(EditText(this, null, 0, R.style.CredentialField).apply {
            hint = strings.get(R.string.autofill_search)
            setSingleLine()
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
        }, if (picker.childCount == 0) 0 else 8)
        rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        picker.addSpaced(rows, 4)
        if (!pending.compatibilityMode) {
            picker.addSpaced(actionButton(R.string.autofill_choose_manually).apply {
                setOnClickListener {
                    if (pending.save && busy) return@setOnClickListener
                    manualSelection = !manualSelection
                    text = strings.get(if (manualSelection) R.string.autofill_show_recommended else R.string.autofill_choose_manually)
                    offset = 0
                    loadRows()
                }
            }, 12)
        }
        picker.addSpaced(actionButton(if (pending.save) R.string.autofill_back_to_save else android.R.string.cancel, R.style.CredentialQuietAction).apply {
            setOnClickListener { if (pending.save) closeUpdatePicker() else cancelRequest() }
        }, 4)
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
        query = ""
        offset = 0
        manualSelection = false
        showNotice("")
        saveForm?.visibility = View.VISIBLE
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (::pending.isInitialized && pending.save) backFromSave()
        else {
            recordCheck(AutofillCheck.Stage.CANCELLED)
            super.onBackPressed()
        }
    }

    private fun backFromSave() {
        if (updatePicker != null) closeUpdatePicker()
        else if (systemSave?.awaitingResult != true) cancelRequest()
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
        val partition = currentPartition; val search = query; val pageOffset = offset; val totp = otpMode
        val vault = systemSave?.target?.vault
        val manual = manualSelection
        var items = emptyList<JSONObject>()
        var fetchedCount = 0
        execute({
            val result = readTarget(vault, partition, JSONObject().put("type", if (totp) "totp_list" else "credential_list")
                    .put("query", search).put("limit", 100).put("offset", pageOffset))
            val array = result.optJSONArray("items") ?: JSONArray()
            // 后续账号过滤或插入网站推荐会改变展示数量，分页必须以原始页为准。
            fetchedCount = array.length()
            items = (0 until array.length()).map { array.getJSONObject(it) }
            if (totp) items = items.filter { "${it.optString("issuer")} ${it.optString("account")}".contains(search, true) }
            val domain = pending.form.domain
            if (verifiedWebsite && domain != null) {
                val remembered = selection(vault?.id).takeIf { it.optString("partition") == partition }?.optString("login").orEmpty()
                val suggestion = try {
                    readTarget(vault, null, JSONObject().put("type", if (totp) "browser_mfa_suggest" else "credential_suggest")
                        .put("origin", pending.form.origin).put("credential_id", if (totp) remembered else "")
                        .put("include_other_matches", remembered.isEmpty()))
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
                val binding = if (domain == null && !totp) selection(vault?.id) else JSONObject()
                val id = binding.takeIf { it.optString("partition") == partition }?.optString("login").orEmpty()
                items = if (id.isEmpty()) emptyList() else {
                    try {
                        val item = autofillLogin(partition, id, vault = vault).getJSONObject("item")
                        listOf(item).filter { search.isBlank() || "${it.optString("title")} ${it.optString("username")}".contains(search, true) }
                    } catch (error: AgentFailure) {
                        if (error.code != "account_changed") throw error
                        emptyList()
                    }
                }
            }
            if (providerGet != null && allowedUsers.isNotEmpty()) items = items.filter { it.optString("username") in allowedUsers }
        }, isCurrent = { generation == listGeneration && (!pending.save || (!busy && partition == currentPartition)) }) {
            rows.removeAllViews()
            if (!pending.save) recordCheck(if (items.isEmpty()) AutofillCheck.Stage.NO_MATCHES else AutofillCheck.Stage.ACCOUNT_SELECTION)
            if (!keepNotice) showNotice(if (verifiedWebsite && !manual) "" else strings.get(R.string.autofill_manual_notice))
            for (item in items) {
                val account = item.optString(if (totp) "account" else "username")
                val origin = item.optString("origin")
                val title = if (totp) item.optString("issuer") else
                    item.optString("title").ifBlank { item.optString("display_name") }
                val label = title.ifBlank { account.ifBlank { origin } }
                val subtitle = listOf(account, origin.takeUnless { it == pending.form.origin }.orEmpty())
                    .filter { it.isNotBlank() && it != label }.distinct().joinToString(" · ")
                rows.addSpaced(credentialRow(label, subtitle) { confirmSelection(item, totp) }, 8)
            }
            if (items.isEmpty()) rows.addSpaced(TextView(this).apply {
                text = strings.get(if (pending.save) R.string.autofill_no_update_results else R.string.autofill_no_results)
                textSize = 14f
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(16), dp(12), dp(16))
                background = getDrawable(R.drawable.passkey_card)
            }, 8)
            if (!totp && manual) {
                if (pageOffset > 0) rows.addSpaced(actionButton(R.string.autofill_previous).apply {
                    setOnClickListener { offset = (offset - 100).coerceAtLeast(0); loadRows() }
                }, 8)
                if (fetchedCount >= 100) rows.addSpaced(actionButton(R.string.autofill_next).apply {
                    setOnClickListener { offset += 100; loadRows() }
                }, 8)
            }
        }
    }

    private fun confirmSelection(item: JSONObject, totp: Boolean) {
        if (busy) return
        val partitionAtSelection = currentPartition
        val save = systemSave
        val title = if (totp) "${item.optString("issuer")} · ${item.optString("account")}" else
            "${item.optString("title", item.optString("display_name", item.optString("origin")))} · ${item.optString("username")}"
        // 仅在系统未提供账号且表单值未变时保留已有账号。
        val submitted = save?.let {
            val username = it.draft?.username ?: it.username
            if (username.isBlank() && username == it.username) item.optString("username") else username
        }.orEmpty()
        val confirmation = strings.get(if (pending.save) R.string.autofill_confirm else R.string.autofill_fill_confirm, title, targetDescription()) +
            (if (!verifiedWebsite || manualSelection) "\n\n" + strings.get(R.string.autofill_manual_notice) else "") +
            if (pending.save) "\n" + strings.get(R.string.autofill_submitted_account, submitted) else ""
        val bindNative = if (!pending.save && !pending.compatibilityMode && !totp && pending.form.domain == null && callerFingerprint != null && manualSelection) {
            CheckBox(this).apply { text = strings.get(R.string.autofill_bind_native); setPadding(48, 16, 32, 16) }
        } else null
        AlertDialog.Builder(this, R.style.CredentialDialogTheme).setTitle(strings.get(if (pending.save) R.string.autofill_update_title else R.string.autofill_confirm_title))
            .setMessage(confirmation).apply { if (bindNative != null) setView(bindNative) }
            .setNegativeButton(android.R.string.cancel, null).setPositiveButton(strings.get(if (pending.save) android.R.string.ok else R.string.autofill_fill_action)) { _, _ ->
                authenticate(onFailure = { if (pending.save) restoreUpdateRows() }) {
                    if (partitionAtSelection != currentPartition) { showNotice(strings.get(R.string.autofill_operation_failed)); return@authenticate }
                    if (save != null) {
                        writeCredential(partitionAtSelection, onFailure = ::restoreUpdateRows) { password ->
                            JSONObject().put("type", "app_credential_password_update")
                                .put("credential_id", item.getString("id"))
                                .put("expected_revision", item.getString("current_revision"))
                                .put("username", submitted)
                                .put("password", password)
                        }
                    } else {
                        busy = true
                        fill(item, totp, partitionAtSelection, bindNative?.isChecked == true)
                    }
                }
            }.create().apply {
                window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                show()
            }
    }

    @Suppress("DEPRECATION")
    private fun fill(item: JSONObject, totp: Boolean, partition: String, bindNative: Boolean) {
        var result: Intent? = null
        execute({
            checkTarget()
            val form = pending.form
            if (providerGet != null) {
                val secret = autofillLogin(partition, item.getString("id"), item.getString("current_revision"))
                val username = secret.getString("username")
                if (allowedUsers.isNotEmpty() && username !in allowedUsers) throw AgentFailure("account_changed", strings.get(R.string.autofill_operation_failed))
                result = Intent().also { intent -> PendingIntentHandler.setGetCredentialResponse(intent,
                    GetCredentialResponse(PasswordCredential(username, secret.getString("password")))) }
                rememberLogin(item.getString("id"), partition, bindNative)
                return@execute
            }
            val dataset = Dataset.Builder()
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
            result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build())
        }) {
            setResult(RESULT_OK, result)
            recordCheck(AutofillCheck.Stage.FILL_RETURNED)
            finish()
        }
    }

    private data class DestinationChoice(val id: String?, val name: String)

    private fun showSaveForm(choices: List<JSONObject>, initialPartition: String) {
        val request = systemSave ?: return
        val vault = checkNotNull(request.target).vault
        val verifiedOrigin = pending.form.origin?.takeIf { verifiedWebsite }
        val app = appLabel()
        val source = strings.get(R.string.autofill_source_app, app, pending.form.packageName)
        sourceInfo.text = if (verifiedOrigin == null) source else "$source\n${strings.get(R.string.autofill_source_website, verifiedOrigin)}"

        val defaultName = verifiedOrigin?.let { pending.form.domain } ?: app
        val draft = request.draft ?: SystemPasswordSave.Draft(defaultName, request.username, initialPartition)
            .also { request.draft = it }
        val name = saveField(draft.name, 256, InputType.TYPE_TEXT_FLAG_CAP_SENTENCES) { if (active) draft.name = it }
        val account = saveField(draft.username, 32768, InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS) { if (active) draft.username = it }
        val partitions = choices.map { DestinationChoice(it.getString("id"), it.getString("name")) }
        val partition = saveButton(R.string.autofill_save_partition)
        val group = saveButton(R.string.autofill_save_group)
        val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { isIndeterminate = true }
        val save = saveButton(R.string.autofill_save_action, primary = true)
        val update = saveButton(R.string.autofill_update_existing)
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
        recordCheck(AutofillCheck.Stage.SAVE_CONFIRMATION)
        container.requestFocus()

        var groups = emptyList<DestinationChoice>()
        var loadedPartition: String? = null
        var hasExisting = false
        fun validPartition() = partitions.any { it.id == draft.partitionId }
        fun destinationReady() = loadedPartition == draft.partitionId
        fun validGroup() = groups.any { it.id == draft.groupId }
        updateSaveControls = {
            val ready = destinationReady()
            val reselect = strings.get(R.string.autofill_reselect_destination)
            partition.text = partitions.firstOrNull { it.id == draft.partitionId }?.name ?: reselect
            group.text = if (ready) groups.firstOrNull { it.id == draft.groupId }?.name ?: reselect
                else strings.get(R.string.autofill_save_group)
            for (field in listOf(name, account, partition)) field.isEnabled = !busy
            cancel.isEnabled = !request.awaitingResult
            save.isEnabled = ready && validGroup() && !busy
            save.alpha = if (save.isEnabled) 1f else 0.45f
            group.isEnabled = ready && !busy && (groups.size > 1 || !validGroup())
            update.isEnabled = !busy
            update.visibility = if (ready && hasExisting) View.VISIBLE else View.GONE
            retry.visibility = if (!ready && validPartition() && !busy) View.VISIBLE else View.GONE
            progress.visibility = if (busy) View.VISIBLE else View.GONE
        }

        fun loadDestination() {
            val partitionId = draft.partitionId
            loadedPartition = null
            if (!validPartition()) {
                busy = false
                return
            }
            busy = true
            showNotice("")
            var fetchedGroups = emptyList<JSONObject>()
            var foundExisting = false
            execute({
                val result = readTarget(vault, partitionId, JSONObject().put("type", "credential_group_list").put("scope", "login"))
                val rows = result.getJSONArray("items")
                fetchedGroups = (0 until rows.length()).map { rows.getJSONObject(it) }
                    .filter { it.optString("partition_id") == partitionId }
                foundExisting = runCatching {
                    val credentials = readTarget(vault, partitionId, JSONObject().put("type", "credential_list").put("limit", 1))
                    credentials.getJSONArray("items").length() > 0
                }.getOrElse {
                    if (it is AgentFailure && it.code == "vault_changed") throw it
                    true
                }
            }, isCurrent = { partitionId == draft.partitionId }) {
                groups = listOf(DestinationChoice(null, strings.get(R.string.autofill_ungrouped))) +
                    fetchedGroups.map { DestinationChoice(it.getString("id"), it.getString("name")) }
                hasExisting = foundExisting
                loadedPartition = partitionId
                recordCheck(AutofillCheck.Stage.SAVE_CONFIRMATION)
                busy = false
            }
        }

        group.setOnClickListener {
            chooseDestination(R.string.autofill_save_group, groups, draft.groupId) { id ->
                draft.groupId = id
                showNotice("")
                updateSaveControls?.invoke()
            }
        }
        partition.setOnClickListener {
            chooseDestination(R.string.autofill_save_partition, partitions, draft.partitionId) { id ->
                if (id == null || id == draft.partitionId) return@chooseDestination
                draft.partitionId = id
                draft.groupId = null
                loadDestination()
            }
        }
        update.setOnClickListener { if (!busy && destinationReady()) showAccountPicker() }
        retry.setOnClickListener { authenticate(unlockOnly = true) { loadDestination() } }
        save.setOnClickListener {
            if (busy || !destinationReady() || !validGroup()) return@setOnClickListener
            val partitionId = draft.partitionId
            val title = draft.name
            val username = draft.username
            val groupId = draft.groupId
            showNotice("")
            authenticate {
                if (partitionId != draft.partitionId || groupId != draft.groupId) {
                    showNotice(strings.get(R.string.autofill_operation_failed))
                    return@authenticate
                }
                writeCredential(partitionId) { password ->
                    JSONObject()
                        .put("type", "credential_save")
                        .put("request_id", "android-system-save:${request.id}")
                        .put("origin", verifiedOrigin.orEmpty())
                        .put("display_name", title)
                        .put("username", username)
                        .put("password", password)
                        .put("group_id", groupId ?: JSONObject.NULL)
                }
            }
        }
        loadDestination()
    }

    private fun chooseDestination(label: Int, choices: List<DestinationChoice>, selectedId: String?, select: (String?) -> Unit) {
        if (busy || !active || isFinishing || destinationDialog != null) return
        val picker = AlertDialog.Builder(this, R.style.CredentialDialogTheme).setTitle(strings.get(label))
            .setSingleChoiceItems(choices.map { it.name }.toTypedArray(), choices.indexOfFirst { it.id == selectedId }) { dialog, position ->
                if (active && !isFinishing && !busy) select(choices[position].id)
                dialog.dismiss()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        destinationDialog = picker
        picker.setOnDismissListener { if (destinationDialog === picker) destinationDialog = null }
        picker.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        picker.show()
    }

    private fun saveField(value: String, maxLength: Int, variation: Int, onChanged: (String) -> Unit) = EditText(this, null, 0, R.style.CredentialField).apply {
        inputType = InputType.TYPE_CLASS_TEXT or variation
        setSingleLine()
        filters = arrayOf(InputFilter.LengthFilter(maxLength))
        setText(value)
        onChanged(text.toString())
        addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { onChanged(s?.toString().orEmpty()) }
            override fun afterTextChanged(s: Editable?) {}
        })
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
        addSpaced(field, 6)
    }

    private fun LinearLayout.addSpaced(child: View, top: Int) {
        addView(child, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = dp(top) })
    }

    private fun actionButton(label: Int, style: Int = R.style.CredentialAction) = Button(this, null, 0, style).apply {
        text = strings.get(label)
    }

    private fun saveButton(label: Int, primary: Boolean = false) = actionButton(label,
        if (primary) R.style.CredentialPrimaryAction else R.style.CredentialAction)

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun expireSave() {
        val save = systemSave ?: return
        if (!active || isFinishing || !save.expired || !save.cancelWaiting()) return
        recordCheck(AutofillCheck.Stage.EXPIRED)
        save.close()
        endSession()
        finish()
    }

    private fun writeCredential(partition: String, onFailure: () -> Unit = {}, body: (String) -> JSONObject) {
        val save = systemSave ?: return
        val target = save.target ?: return
        if (!active || isFinishing) return
        if (save.expired) { expireSave(); return }
        val submission = save.queue() ?: return
        recordCheck(AutofillCheck.Stage.WRITING)
        val password = save.password
        busy = true
        observeSave(save, onFailure)
        worker.execute {
            save.complete(submission, runCatching {
                NativeAgent.submitPasswordSave(target.vault, partition, body(password), submission) { checkTarget(target) }
            })
        }
    }

    private fun observeSave(save: SystemPasswordSave, onFailure: () -> Unit) {
        save.observe { outcome ->
            if (!active || isFinishing || systemSave !== save) return@observe
            val error = outcome.exceptionOrNull()
            if (error == null) {
                save.close()
                saved(save)
                endSession()
            } else if (stopped || save.expired) {
                save.close()
                endSession()
                finish()
            } else if (error is AgentFailure && error.code == "vault_changed") {
                finishChangedVault()
            } else {
                busy = false
                showNotice(if (error is AgentFailure && error.code == "account_changed") error.message
                    else strings.get(R.string.autofill_operation_failed))
                (container.parent as? ScrollView)?.smoothScrollTo(0, 0)
                onFailure()
            }
        }
    }

    private fun finishChangedVault() {
        Toast.makeText(this, strings.get(R.string.autofill_vault_changed), Toast.LENGTH_SHORT).show()
        systemSave?.close()
        endSession()
        finish()
    }

    private fun saved(save: SystemPasswordSave) {
        if (save.fromProvider) {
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
        destinationDialog?.dismiss()
        destinationDialog = null
        if (::verification.isInitialized) verification.cancelAuthentication()
        worker.execute {
            if (afterWrite) NativeAgent.deactivateUiSession(uiOwner)
            try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {}
        }
    }

    override fun onStart() {
        super.onStart()
        stopped = false
        expireSave()
    }

    override fun onStop() {
        super.onStop()
        stopped = true
        val save = systemSave
        val submitted = save?.cancelWaiting() == false
        if (!isFinishing && (submitted || (isChangingConfigurations && save != null))) return
        if (!submitted) recordCheck(AutofillCheck.Stage.CANCELLED)
        save?.close()
        endSession()
        if (!isFinishing) finish()
    }

    override fun onDestroy() {
        // onCreate 中提前结束的页面可能不会经过 onStop。
        val save = systemSave
        val submitted = save?.cancelWaiting() == false
        if (save != null) {
            if (!isFinishing && (isChangingConfigurations || save.awaitingResult)) save.detach(uiOwner)
            else save.close()
        }
        // 页面被回收时，已提交的写入保留旧会话至完成，回执由请求对象交给重建页面。
        endSession(afterWrite = submitted && !isFinishing)
        main.removeCallbacksAndMessages(null); worker.shutdown(); super.onDestroy()
    }
}

class AutofillSaveActivity : AutofillActivity()
