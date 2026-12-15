package com.credpivot.android

import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicReference

internal class AgentFailure(val code: String, override val message: String, val details: Any? = null) : Exception(message)

internal object NativeAgent {
    private class UiOwner(val id: String)
    private data class UiSessions(val owners: Map<String, UiOwner> = emptyMap(), val lockGeneration: Long = 0)

    private val uiSessions = AtomicReference(UiSessions())
    private val requestOwner = ThreadLocal<UiOwner>()
    private var appliedLockGeneration = 0L
    init { System.loadLibrary("credpivot_android") }
    fun initialize(directory: String, temporary: String): Int = initializeWithDeviceName(
        directory, temporary, "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}")
    private external fun initializeWithDeviceName(directory: String, temporary: String, deviceName: String): Int
    external fun start(): Int
    external fun stop(): Int
    external fun isRunning(): Int
    external fun webDavError(operation: Int, phase: Int, directory: Int, status: Int, reason: Int)
    private external fun request(body: ByteArray): ByteArray?

    // 多窗口下 App 和系统凭据页可能同时可见，共享保险库，但各自保留请求有效期。
    fun activateUiSession(owner: String) {
        uiSessions.updateAndGet { state ->
            if (owner in state.owners) state
            else state.copy(owners = state.owners + (owner to UiOwner(owner)))
        }
    }

    fun deactivateUiSession(owner: String, lockWhenLast: Boolean = true) {
        uiSessions.updateAndGet { state ->
            if (owner !in state.owners) state
            else {
                val remaining = state.owners - owner
                // 保留全部窗口曾退出的事实，即使后台锁执行前已有窗口重新进入。
                val generation = if (remaining.isEmpty() && lockWhenLast) state.lockGeneration + 1 else state.lockGeneration
                UiSessions(remaining, generation)
            }
        }
    }

    /** 绑定当前工作线程，不因切换到另一个 CredPivot 页面主动锁库。 */
    @Synchronized fun claimUiSession(owner: String) {
        val state = uiSessions.get()
        val session = state.owners[owner] ?: throw uiSessionEnded()
        applyPendingLock(state.lockGeneration)
        if (!isActive(session)) throw uiSessionEnded()
        requestOwner.set(session)
    }

    @Synchronized fun lockUiSession(owner: String) {
        try {
            applyPendingLock(uiSessions.get().lockGeneration)
        } finally {
            if (requestOwner.get()?.id == owner) requestOwner.remove()
        }
    }

    private fun applyPendingLock(generation: Long) {
        if (generation == appliedLockGeneration) return
        if (isRunning() == 1) payload(JSONObject(exchange("{\"type\":\"lock\"}")))
        appliedLockGeneration = generation
    }

    private fun isActive(owner: UiOwner) = uiSessions.get().owners[owner.id] === owner

    private fun uiSessionEnded() = AgentFailure("locked", "当前验证页面已结束，请重新发起操作")

    private fun authorizedOwner(): UiOwner {
        val owner = requestOwner.get() ?: throw uiSessionEnded()
        val state = uiSessions.get()
        if (state.owners[owner.id] !== owner) throw uiSessionEnded()
        applyPendingLock(state.lockGeneration)
        if (!isActive(owner)) throw uiSessionEnded()
        return owner
    }

    // These two exact app-only requests release the process monitor. Never route a wrapped request here.
    fun rehearse(body: JSONObject): String {
        require(body.optString("type") == "vault_rehearse_ovb" && body.has("vault_lock_generation"))
        val owner = synchronized(this) { authorizedOwner() }
        val response = exchange(body.toString())
        if (!isActive(owner)) throw uiSessionEnded()
        return response
    }

    fun verifyS3Read(body: JSONObject): String {
        require(body.optString("type") == "sync_s3_verify" && body.optJSONObject("proof") != null)
        val owner = synchronized(this) { authorizedOwner() }
        val response = exchange(body.toString())
        if (!isActive(owner)) throw uiSessionEnded()
        return response
    }

    @Synchronized fun raw(body: String): String {
        val owner = authorizedOwner()
        val response = exchange(body)
        if (!isActive(owner)) {
            lockUiSession(owner.id)
            throw uiSessionEnded()
        }
        return response
    }

    fun passwordSaveVault(): SystemPasswordSave.Vault {
        val status = call("status")
        if (!status.optBoolean("unlocked") || !status.optBoolean("database_attached")) {
            throw AgentFailure("locked", "保险库已锁定")
        }
        return SystemPasswordSave.Vault(status.getString("vault_id"), status.getString("vault_path"))
    }

    private fun passwordSaveRequest(vault: SystemPasswordSave.Vault, partition: String?, body: JSONObject): JSONObject =
        JSONObject().put("type", "android_password_save")
            .put("vault", JSONObject().put("id", vault.id).put("path", vault.path))
            .put("partition_id", partition)
            .put("request", body)

    fun readPasswordSave(vault: SystemPasswordSave.Vault, partition: String?, body: JSONObject): JSONObject =
        call(passwordSaveRequest(vault, partition, body))

    @Synchronized fun submitPasswordSave(
        vault: SystemPasswordSave.Vault, partition: String, body: JSONObject, submission: SystemPasswordSave.Submission,
        checkSource: () -> Unit,
    ) {
        authorizedOwner()
        checkSource()
        // 提交后的返回值只表示写入结果。旧页面的会话由它自己的工作队列清理。
        payload(JSONObject(exchange(passwordSaveRequest(vault, partition, body).toString(), submission)))
    }

    private fun exchange(body: String, submission: SystemPasswordSave.Submission? = null): String {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val response = try {
            submission?.enterAgent()
            request(bytes)
        } finally { bytes.fill(0) }
            ?: throw AgentFailure("ffi_error", "Agent 未返回结果")
        return try { response.toString(Charsets.UTF_8) } finally { response.fill(0) }
    }

    // Only release a previously issued private staging ticket; never accept a path, vault operation or arbitrary request.
    fun endCloudTransfer(id: String) { payload(JSONObject(exchange(JSONObject().put("type","cloud_stage_end").put("id",id).toString()))) }
    fun call(type: String, vararg values: Pair<String, Any?>): JSONObject = call(JSONObject(mapOf("type" to type, *values)))

    fun call(body: JSONObject): JSONObject {
        return payload(JSONObject(raw(body.toString())))
    }

    private fun payload(response: JSONObject): JSONObject {
        if (response.optString("type") == "err") {
            throw AgentFailure(response.optString("code", "error"), response.optString("message", "操作失败"), value(response.opt("details")))
        }
        return response.optJSONObject("payload") ?: response
    }

    fun value(input: Any?): Any? = when (input) {
        null, JSONObject.NULL -> null
        is JSONObject -> input.keys().asSequence().associateWith { value(input.opt(it)) }
        is JSONArray -> (0 until input.length()).map { value(input.opt(it)) }
        else -> input
    }
}
