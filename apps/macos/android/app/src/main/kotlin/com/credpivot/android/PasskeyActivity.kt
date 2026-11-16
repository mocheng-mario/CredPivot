package com.credpivot.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Base64
import android.view.View
import android.view.WindowManager
import android.widget.*
import androidx.annotation.RequiresApi
import androidx.credentials.*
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
    private lateinit var progress: ProgressBar
    private lateinit var rows: LinearLayout
    private lateinit var info: CallingAppInfo
    private lateinit var options: JSONObject
    private var hash: ByteArray? = null
    private var origin = ""
    private var create = false
    private var partition = "00000000-0000-4000-8000-000000000001"
    private var active = true
    private var busy = false
    private var generation = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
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
        root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(24, 32, 24, 24) }
        setContentView(ScrollView(this).apply { addView(root) })
        root.addView(TextView(this).apply { text = strings.get(if (create) R.string.passkey_create else R.string.passkey_choose); textSize = 24f })
        notice = TextView(this).apply { setPadding(0, 16, 0, 16); setTextIsSelectable(true) }; root.addView(notice)
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { isIndeterminate = true; visibility = View.GONE }
        root.addView(progress)
        root.addView(Button(this).apply { text = strings.get(R.string.autofill_unlock); setOnClickListener { prepare() } })
        root.addView(Button(this).apply { text = strings.get(R.string.autofill_master_password); setOnClickListener { prepare("password") } })
        rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }; root.addView(rows)
        root.addView(Button(this).apply { text = strings.get(android.R.string.cancel); setOnClickListener { finish() } })
        prepare()
        main.postDelayed({ if (active && !isFinishing) finish() }, 120_000)
    }

    private fun prepare(mode: String = "authenticateTouchId") {
        if (busy || !active) return
        updateBusy(true)
        notice.text = strings.get(R.string.passkey_preparing)
        execute({
            val rp = if (create) options.getJSONObject("rp").getString("id") else options.getString("rpId")
            origin = PasskeyCaller.origin(info, rp, hash)
        }, stage = "source_validation") { updateBusy(false); authenticate(mode, unlockOnly = true) { load() } }
    }

    private fun updateBusy(value: Boolean) { busy = value; if (::progress.isInitialized) progress.visibility = if (value) View.VISIBLE else View.GONE }

    private fun errorText(code: String, message: String?, details: Any?, stage: String): String {
        // 只显示诊断字段，不输出完整请求、challenge、凭据或客户端 hash 内容。
        val diagnostic = JSONObject().put("stage", stage).put("code", code)
            .put("operation", if (create) "create" else "get").put("package_name", info.packageName)
            .put("rp_id", if (create) options.optJSONObject("rp")?.optString("id") else options.optString("rpId"))
            .put("client_data_hash_present", hash != null).put("client_data_hash_bytes", hash?.size ?: JSONObject.NULL)
        val metadata = when (details) {
            is JSONObject -> details
            is Map<*, *> -> JSONObject(details)
            else -> null
        }
        for (key in listOf("origin", "origin_host", "origin_scheme", "origin_port", "origin_has_user_info",
            "origin_has_path", "origin_has_query", "origin_has_fragment", "normalized_rp_id",
            "origin_host_matches_rp_id", "expected_client_data_hash_bytes", "exception_type")) {
            if (metadata?.has(key) == true) diagnostic.put(key, metadata.opt(key))
        }
        return (message ?: strings.get(R.string.passkey_failed)) + "\n\n" + diagnostic.toString(2)
    }

    private fun execute(action: () -> Unit, stage: String = "credential_request", complete: () -> Unit = {}) {
        val current = epoch.get()
        worker.execute {
            try {
                if (!active || current != epoch.get()) return@execute
                action()
                main.post { if (active && current == epoch.get()) complete() }
            } catch (error: Exception) {
                main.post { if (active && current == epoch.get()) { updateBusy(false)
                    notice.text = if (error is AgentFailure) errorText(error.code, error.message, error.details, stage)
                        else errorText("unexpected_error", strings.get(R.string.passkey_failed),
                            JSONObject().put("exception_type", error.javaClass.simpleName), stage)
                } }
            }
        }
    }

    private fun authenticate(mode: String = "authenticateTouchId", unlockOnly: Boolean = false, complete: () -> Unit) {
        if (busy || !active || origin.isEmpty()) return
        updateBusy(true)
        val callback = object : MethodChannel.Result {
            override fun success(value: Any?) { updateBusy(false); if (active && value == true) complete() else if (active) notice.text = strings.get(R.string.autofill_cancelled) }
            override fun error(code: String, message: String?, details: Any?) { updateBusy(false); if (active) notice.text = errorText(code, message, details, "vault_authentication") }
            override fun notImplemented() { updateBusy(false) }
        }
        if (unlockOnly) verification.unlock(uiOwner, mode, strings.get(R.string.passkey_verify), callback)
        else verification.authenticate(mode, strings.get(R.string.passkey_verify), callback)
    }

    private fun call(complete: Boolean = false, credential: String = "", linkedLoginId: String = ""): JSONObject = NativeAgent.call("partition_request", "partition_id" to partition,
        "request" to JSONObject().put("type", "app_passkey").put("kind", if (create) "create" else "get")
            .put("origin", origin).put("package_name", info.packageName).put("options", options)
            .put("client_data_hash", hash?.let { Base64.encodeToString(it, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING) } ?: JSONObject.NULL)
            .put("complete", complete).put("credential_id", credential).put("linked_login_id", linkedLoginId))

    private fun load() {
        updateBusy(true)
        var partitions = JSONArray()
        execute({ partitions = NativeAgent.call("vault_manage", "action" to JSONObject().put("action", "partition_list")).getJSONArray("partitions") }) {
            rows.removeAllViews()
            val values = (0 until partitions.length()).map { partitions.getJSONObject(it) }
            if (values.isEmpty()) { updateBusy(false); return@execute }
            if (values.none { it.getString("id") == partition }) partition = values.first().getString("id")
            rows.addView(Spinner(this).apply {
                adapter = ArrayAdapter(this@PasskeyActivity, android.R.layout.simple_spinner_dropdown_item, values.map { it.getString("name") })
                setSelection(values.indexOfFirst { it.getString("id") == partition })
                onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                    override fun onNothingSelected(parent: AdapterView<*>?) {}
                    override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) { partition = values[position].getString("id"); showEntries() }
                }
            })
            updateBusy(false); showEntries()
        }
    }

    private fun showEntries() {
        val requestGeneration = ++generation
        var result = JSONObject()
        execute({ result = call() }) {
            if (requestGeneration != generation) return@execute
            if (rows.childCount > 1) rows.removeViews(1, rows.childCount - 1)
            notice.text = strings.get(R.string.passkey_target, result.getString("rp_id"), info.packageName, origin)
            if (create) {
                if (result.optBoolean("excluded")) { notice.append("\n" + strings.get(R.string.passkey_excluded)); return@execute }
                if (result.optBoolean("login_candidates_unavailable")) notice.append("\n" + strings.get(R.string.passkey_accounts_unavailable))
                val candidates = result.optJSONArray("login_candidates") ?: JSONArray()
                val logins = (0 until candidates.length()).map { candidates.getJSONObject(it) }
                rows.addView(TextView(this).apply { text = strings.get(R.string.passkey_link_account) })
                val choices = RadioGroup(this).apply { orientation = RadioGroup.VERTICAL }
                val labels = listOf(strings.get(R.string.passkey_no_account)) + logins.map {
                    "${it.getString("title")} · ${it.getString("username")} · ${it.getString("origin")}" }
                for ((index, label) in labels.withIndex()) {
                    val option = RadioButton(this).apply { id = View.generateViewId(); text = label; tag = index }
                    choices.addView(option)
                    if (index == 0) choices.check(option.id)
                }
                rows.addView(choices)
                rows.addView(Button(this).apply {
                    text = strings.get(R.string.passkey_create_account, result.optString("username"))
                    setOnClickListener {
                        if (requestGeneration == generation) {
                            val selected = choices.findViewById<RadioButton>(choices.checkedRadioButtonId)?.tag as? Int ?: 0
                            confirm("", logins.getOrNull(selected - 1))
                        }
                    }
                })
            } else {
                val entries = result.optJSONArray("items") ?: JSONArray()
                if (entries.length() == 0) rows.addView(TextView(this).apply { text = strings.get(R.string.autofill_no_results) })
                for (i in 0 until entries.length()) {
                    val entry = entries.getJSONObject(i)
                    rows.addView(Button(this).apply { isAllCaps = false
                        text = "${entry.getString("username")} · ${entry.optString("display_name")}"
                        setOnClickListener { confirm(entry.getString("credential_id")) }
                    })
                }
            }
        }
    }

    private fun confirm(credential: String, login: JSONObject? = null) {
        if (busy) return
        val selectedPartition = partition
        val linkedLoginId = login?.getString("id").orEmpty()
        val association = if (!create) "" else "\n\n" + (
            if (login == null) strings.get(R.string.passkey_no_account)
            else strings.get(R.string.passkey_linked_account, "${login.getString("title")} · ${login.getString("username")} · ${login.getString("origin")}"))
        AlertDialog.Builder(this).setTitle(strings.get(if (create) R.string.passkey_create else R.string.passkey_choose))
            .setMessage(notice.text.toString() + association).setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ -> authenticate {
                if (selectedPartition != partition) { notice.text = strings.get(R.string.passkey_failed); return@authenticate }
                updateBusy(true)
                var response = ""
                execute({ response = call(true, credential, linkedLoginId).getJSONObject("result").toString() }) {
                    val result = Intent()
                    if (create) PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(response))
                    else PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(response)))
                    setResult(RESULT_OK, result); finish()
                }
            } }.show().window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun onStop() {
        super.onStop(); active = false; epoch.incrementAndGet(); generation++
        NativeAgent.deactivateUiSession(uiOwner)
        if (::verification.isInitialized) verification.cancelAuthentication()
        worker.execute { try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {} }
        if (!isFinishing) finish()
    }
    override fun onDestroy() {
        if (active) {
            active = false; epoch.incrementAndGet()
            NativeAgent.deactivateUiSession(uiOwner)
            if (::verification.isInitialized) verification.cancelAuthentication()
            worker.execute { try { NativeAgent.lockUiSession(uiOwner) } catch (_: Exception) {} }
        }
        main.removeCallbacksAndMessages(null); hash?.fill(0); worker.shutdown(); super.onDestroy()
    }
}
