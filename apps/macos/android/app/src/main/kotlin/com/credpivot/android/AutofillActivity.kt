package com.credpivot.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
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
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest

/** 独立系统验证页，不把 Flutter 主窗口带到前台，也不通过剪贴板交付密码。 */
class AutofillActivity : Activity() {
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        val request = try { receiveRequest() } catch (_: Exception) { null }
        if (request == null) { finish(); return }
        pending = request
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
        container = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(24, 32, 24, 24) }
        setContentView(ScrollView(this).apply { addView(container) })
        container.addView(TextView(this).apply { text = strings.get(if (pending.save) R.string.autofill_save_title else R.string.autofill_title); textSize = 24f })
        container.addView(TextView(this).apply { text = targetDescription(); setPadding(0, 16, 0, 16) })
        notice = TextView(this).apply { setPadding(0, 8, 0, 16) }; container.addView(notice)
        val retry = Button(this).apply { text = strings.get(R.string.autofill_unlock); setOnClickListener { unlock() } }
        container.addView(retry)
        container.addView(Button(this).apply { text = strings.get(R.string.autofill_master_password); setOnClickListener { authenticate("password", unlockOnly = true) { showPicker() } } })
        container.addView(Button(this).apply { text = strings.get(android.R.string.cancel); setOnClickListener { finish() } })
        unlock()
        main.postDelayed({ if (active && !isFinishing) finish() }, 120_000)
    }

    private fun targetDescription(): String {
        val form = pending.form
        val label = try { packageManager.getApplicationLabel(packageManager.getApplicationInfo(form.packageName, 0)).toString() } catch (_: Exception) { form.packageName }
        return strings.get(R.string.autofill_target, label, form.packageName, form.origin ?: strings.get(R.string.autofill_native_target))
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

    private fun execute(action: () -> Unit, complete: () -> Unit = {}) {
        if (!active) return
        val generation = epoch.get()
        worker.execute {
            try {
                if (!active || generation != epoch.get()) return@execute
                action()
                main.post { if (active && generation == epoch.get()) complete() }
            } catch (error: Exception) {
                main.post { if (active && generation == epoch.get()) {
                    busy = false
                    notice.text = if (error is AgentFailure && error.code in listOf("otp_fields", "account_changed")) error.message
                        else strings.get(R.string.autofill_operation_failed)
                } }
            }
        }
    }

    private fun authenticate(mode: String = "authenticateTouchId", unlockOnly: Boolean = false, complete: () -> Unit) {
        if (busy || !active) return
        busy = true
        val callback = object : MethodChannel.Result {
            override fun success(value: Any?) {
                busy = false
                if (active && value == true) complete()
                else if (active) notice.text = strings.get(R.string.autofill_cancelled)
            }
            override fun error(code: String, message: String?, details: Any?) {
                busy = false
                if (active) notice.text = message ?: strings.get(R.string.autofill_operation_failed)
            }
            override fun notImplemented() { busy = false }
        }
        if (unlockOnly) verification.unlock(uiOwner, mode, strings.get(R.string.autofill_verify_reason), callback)
        else verification.authenticate(mode, strings.get(R.string.autofill_verify_reason), callback)
    }

    private fun unlock() = authenticate(unlockOnly = true) { showPicker() }

    private fun scoped(type: String, vararg args: Pair<String, Any?>): JSONObject = NativeAgent.call("partition_request",
        "partition_id" to selectedPartition, "request" to JSONObject(mapOf("type" to type, *args)))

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
        var partitions = JSONArray()
        execute({
            verifyTarget()
            partitions = NativeAgent.call("vault_manage", "action" to JSONObject().put("action", "partition_list")).getJSONArray("partitions")
            val previous = selection().optString("partition")
            if (previous.isNotEmpty() && !::rows.isInitialized) selectedPartition = previous
        }) {
            container.removeViews(3, container.childCount - 3)
            val choices = (0 until partitions.length()).map { partitions.getJSONObject(it) }
            if (choices.isEmpty()) { busy = false; return@execute }
            if (choices.none { it.optString("id") == selectedPartition }) selectedPartition = choices.first().getString("id")
            container.addView(Spinner(this).apply {
                adapter = ArrayAdapter(this@AutofillActivity, android.R.layout.simple_spinner_dropdown_item, choices.map { it.getString("name") })
                setSelection(choices.indexOfFirst { it.getString("id") == selectedPartition })
                onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                    override fun onNothingSelected(parent: AdapterView<*>?) {}
                    override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                        selectedPartition = choices[position].getString("id"); offset = 0; loadRows()
                    }
                }
            })
            otpMode = pending.form.otpFocused || (pending.form.otp != null && pending.form.password == null && pending.form.username == null)
            if (!pending.save && pending.form.otp != null && (pending.form.password != null || pending.form.username != null)) {
                container.addView(Switch(this).apply { text = strings.get(R.string.autofill_otp); isChecked = otpMode
                    setOnCheckedChangeListener { _, checked -> otpMode = checked; offset = 0; loadRows() } })
            }
            container.addView(EditText(this).apply {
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
            rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }; container.addView(rows)
            container.addView(Button(this).apply {
                text = strings.get(R.string.autofill_choose_manually)
                setOnClickListener {
                    manualSelection = !manualSelection
                    text = strings.get(if (manualSelection) R.string.autofill_show_recommended else R.string.autofill_choose_manually)
                    offset = 0
                    loadRows()
                }
            })
            container.addView(Button(this).apply { text = strings.get(android.R.string.cancel); setOnClickListener { finish() } })
            busy = false; loadRows()
        }
    }

    private fun loadRows() {
        if (!::rows.isInitialized || !active) return
        rows.removeAllViews()
        val generation = ++listGeneration
        val partition = selectedPartition; val search = query; val pageOffset = offset; val totp = otpMode
        val manual = manualSelection
        var items = emptyList<JSONObject>()
        var fetchedCount = 0
        var groups = emptyList<JSONObject>()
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
            if (pending.save) {
                val arrayGroups = NativeAgent.call("partition_request", "partition_id" to partition,
                    "request" to JSONObject().put("type", "credential_group_list").put("scope", "login")).optJSONArray("items") ?: JSONArray()
                groups = (0 until arrayGroups.length()).map { arrayGroups.getJSONObject(it) }
            }
        }) {
            if (generation != listGeneration) return@execute
            rows.removeAllViews(); notice.text = strings.get(
                if (verifiedWebsite && !manual) R.string.autofill_verified_target else R.string.autofill_manual_notice)
            if (pending.save) rows.addView(Button(this).apply {
                text = strings.get(R.string.autofill_save_new)
                setOnClickListener { saveNew(groups) }
            })
            for (item in items) {
                rows.addView(Button(this).apply {
                    text = if (totp) "${item.optString("issuer")} · ${item.optString("account")}" else
                        "${item.optString("title", item.optString("display_name", item.optString("origin")))}\n${item.optString("username")} · ${item.optString("origin")}"
                    isAllCaps = false
                    setOnClickListener { confirmSelection(item, totp) }
                })
            }
            if (items.isEmpty()) rows.addView(TextView(this).apply { text = strings.get(R.string.autofill_no_results) })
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
        val submitted = incomingUsername.ifBlank { item.optString("username") }
        val confirmation = strings.get(R.string.autofill_confirm, title, targetDescription()) +
            (if (!verifiedWebsite || manualSelection) "\n\n" + strings.get(R.string.autofill_manual_notice) else "") +
            if (pending.save) "\n" + strings.get(R.string.autofill_submitted_account, submitted) else ""
        val bindNative = if (!pending.save && !totp && pending.form.domain == null && callerFingerprint != null && manualSelection) {
            CheckBox(this).apply { text = strings.get(R.string.autofill_bind_native); setPadding(48, 16, 32, 16) }
        } else null
        AlertDialog.Builder(this).setTitle(strings.get(if (pending.save) R.string.autofill_update_title else R.string.autofill_confirm_title))
            .setMessage(confirmation).apply { if (bindNative != null) setView(bindNative) }
            .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok) { _, _ ->
                authenticate {
                    if (partitionAtSelection != selectedPartition) { notice.text = strings.get(R.string.autofill_operation_failed); return@authenticate }
                    busy = true
                    if (pending.save) execute({
                        checkTarget()
                        NativeAgent.call("app_credential_password_update", "credential_id" to item.getString("id"),
                            "expected_revision" to item.getString("current_revision"),
                            "username" to submitted,
                            "password" to incomingPassword)
                    }) { saved() }
                    else fill(item, totp, partitionAtSelection, bindNative?.isChecked == true)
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

    private fun saveNew(groups: List<JSONObject>) {
        if (busy) return
        val partitionAtSelection = selectedPartition
        val form = pending.form
        val name = EditText(this).apply { hint = strings.get(R.string.autofill_name); setText(form.domain ?: form.packageName); importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO }
        val user = EditText(this).apply { hint = strings.get(R.string.autofill_account); setText(incomingUsername); importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO }
        val group = Spinner(this).apply { adapter = ArrayAdapter(this@AutofillActivity, android.R.layout.simple_spinner_dropdown_item,
            listOf(strings.get(R.string.autofill_ungrouped)) + groups.map { it.getString("name") }) }
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(24, 8, 24, 8); addView(name); addView(user); addView(group) }
        AlertDialog.Builder(this).setTitle(strings.get(R.string.autofill_save_new)).setView(content)
            .setMessage(strings.get(R.string.autofill_save_confirm, targetDescription()))
            .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok) { _, _ ->
                val title = name.text.toString().take(256); val username = user.text.toString()
                val groupId = groups.getOrNull(group.selectedItemPosition - 1)?.getString("id")
                authenticate {
                    if (partitionAtSelection != selectedPartition) { notice.text = strings.get(R.string.autofill_operation_failed); return@authenticate }
                    busy = true
                    execute({
                        checkTarget()
                        scoped("credential_save", "request_id" to java.util.UUID.randomUUID().toString(),
                        "origin" to (form.origin?.takeIf { verifiedWebsite } ?: ""), "display_name" to title,
                        "username" to username, "password" to incomingPassword, "group_id" to groupId) }) { saved() }
                }
            }.show().window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    private fun saved() {
        busy = false
        if (providerCreate != null) setResult(RESULT_OK, Intent().also { PendingIntentHandler.setCreateCredentialResponse(it, CreatePasswordResponse()) })
        notice.text = strings.get(R.string.autofill_saved)
        AlertDialog.Builder(this).setMessage(strings.get(R.string.autofill_saved)).setPositiveButton(android.R.string.ok) { _, _ -> finish() }
            .setOnCancelListener { finish() }.show()
    }

    override fun onStop() {
        super.onStop()
        NativeAgent.deactivateUiSession(uiOwner)
        active = false; epoch.incrementAndGet(); listGeneration++
        searchTask?.let(main::removeCallbacks)
        if (::verification.isInitialized) verification.cancelAuthentication()
        // 结束本页请求；若没有其他 CredPivot 前台页面，再清除共享保险库授权。
        worker.execute { try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {} }
        if (!isFinishing) finish()
    }

    override fun onDestroy() {
        // onCreate 中提前结束的页面可能不会经过 onStop。
        if (active) {
            active = false; epoch.incrementAndGet()
            NativeAgent.deactivateUiSession(uiOwner)
            if (::verification.isInitialized) verification.cancelAuthentication()
            worker.execute { try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {} }
        }
        main.removeCallbacksAndMessages(null); worker.shutdown(); super.onDestroy()
    }
}
