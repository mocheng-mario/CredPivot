package com.credpivot.android

import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicReference

internal class AgentFailure(val code: String, override val message: String, val details: Any? = null) : Exception(message)

internal object NativeAgent {
    private val activeUiOwners = AtomicReference<Set<String>>(emptySet())
    private val requestOwner = ThreadLocal<String>()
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
    fun activateUiSession(owner: String) { activeUiOwners.updateAndGet { it + owner } }

    fun deactivateUiSession(owner: String) {
        activeUiOwners.updateAndGet { it - owner }
    }

    /** 绑定当前工作线程，不因切换到另一个 CredPivot 页面主动锁库。 */
    @Synchronized fun claimUiSession(owner: String) {
        if (owner !in activeUiOwners.get()) throw AgentFailure("locked", "当前验证页面已结束，请重新发起操作")
        requestOwner.set(owner)
    }

    @Synchronized fun lockUiSession(owner: String) {
        // 旧窗口的退出不能锁定仍在前台使用的 App 或凭据页。
        if (activeUiOwners.get().isEmpty() && isRunning() == 1) lockAgent()
        if (requestOwner.get() == owner) requestOwner.remove()
    }

    private fun lockAgent() { payload(JSONObject(exchange("{\"type\":\"lock\"}"))) }

    @Synchronized fun raw(body: String): String {
        val owner = requestOwner.get()
        if (owner == null || owner !in activeUiOwners.get()) throw AgentFailure("locked", "当前验证页面已结束，请重新发起操作")
        val response = exchange(body)
        if (owner !in activeUiOwners.get()) {
            // 丢弃已退出页面的结果；所有 CredPivot 窗口均退出时再清除保险库授权。
            lockUiSession(owner)
            throw AgentFailure("locked", "当前验证页面已结束，请重新发起操作")
        }
        return response
    }

    private fun exchange(body: String): String {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val response = try { request(bytes) } finally { bytes.fill(0) }
            ?: throw AgentFailure("ffi_error", "Agent 未返回结果")
        return try { response.toString(Charsets.UTF_8) } finally { response.fill(0) }
    }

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
