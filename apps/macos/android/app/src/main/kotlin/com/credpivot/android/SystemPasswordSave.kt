package com.credpivot.android

import android.os.Handler
import android.os.Looper
import android.os.SystemClock

/** 系统新建和更新共用一次请求，在 Activity 重建时仅通过进程内对象接续。 */
internal class SystemPasswordSave private constructor(
    original: AutofillRequests.Pending,
    val id: String,
    provider: ProviderPassword?,
) {
    class ProviderPassword(val username: String, val password: String, val fingerprint: String?)

    companion object {
        private const val RECEIPT_RETENTION_MS = 10 * 60_000L
        // 只在主线程登记和查找，原请求和回执都不写入系统保存状态。
        private val requests = mutableMapOf<String, SystemPasswordSave>()

        fun find(id: String): SystemPasswordSave? = requests[id]?.takeUnless { it.expireReceipt() }

        fun open(original: AutofillRequests.Pending, id: String, provider: ProviderPassword? = null): SystemPasswordSave =
            requests.getOrPut(id) { SystemPasswordSave(original, id, provider) }
    }

    data class Vault(val id: String, val path: String)
    data class Target(val vault: Vault, val fingerprint: String?)

    class Draft(
        var name: String,
        var username: String,
        var partitionId: String,
        var groupId: String? = null,
    )

    class Submission(private val deadline: Long) {
        private enum class State { WAITING, SUBMITTED, CANCELLED }

        @Volatile private var state = State.WAITING
        val submitted: Boolean get() = state == State.SUBMITTED

        @Synchronized fun cancel(): Boolean {
            if (submitted) return false
            state = State.CANCELLED
            return true
        }

        // 只有 NativeAgent 取得共享锁、准备调用 JNI 后才能越过提交分界。
        @Synchronized fun enterAgent() {
            if (state != State.WAITING || SystemClock.elapsedRealtime() >= deadline) {
                throw AgentFailure("save_expired", "保存请求已取消或过期")
            }
            state = State.SUBMITTED
        }
    }

    private val deadline = original.created + 120_000
    private val main = Handler(Looper.getMainLooper())
    private var activityOwner: String? = null
    private var submission: Submission? = null
    private var outcome: Result<Unit>? = null
    private var receiptDeadline: Long? = null
    private var observer: ((Result<Unit>) -> Unit)? = null
    private var provider = provider
    var original: AutofillRequests.Pending? = original
        private set
    val fromProvider = provider != null
    val fingerprint = provider?.fingerprint
    val check = original.check

    val username: String get() = provider?.username ?: original?.form?.username?.value.orEmpty()
    val password: String get() = provider?.password ?: checkNotNull(original).form.savedPassword
    val remainingMs: Long get() = (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0)
    val expired: Boolean get() = remainingMs == 0L
    val awaitingResult: Boolean get() = submission != null || outcome != null
    var draft: Draft? = null
    var target: Target? = null

    // 除 Submission 的提交分界外，其余状态只由主线程读写。
    fun attach(owner: String): Boolean {
        if (activityOwner != null) return false
        activityOwner = owner
        main.removeCallbacks(detachedExpiry)
        return true
    }

    fun detach(owner: String) {
        if (activityOwner != owner) return
        activityOwner = null
        observer = null
        if (original != null) main.postDelayed(detachedExpiry, remainingMs)
    }

    private val detachedExpiry = Runnable(::expireDetached)

    private fun expireDetached() {
        if (activityOwner != null || original == null) return
        if (!expired) {
            main.postDelayed(detachedExpiry, remainingMs)
        } else if (cancelWaiting()) {
            if (outcome == null) {
                AutofillCheck.record(check, AutofillCheck.Stage.EXPIRED)
                close()
            } else discardInput()
        }
    }

    fun queue(): Submission? {
        if (original == null || expired || awaitingResult) return null
        return Submission(deadline).also { submission = it }
    }

    fun cancelWaiting(): Boolean {
        if (submission?.cancel() == false) return false
        submission = null
        return true
    }

    fun observe(observer: (Result<Unit>) -> Unit) {
        this.observer = observer
        deliver()
    }

    fun complete(attempt: Submission, result: Result<Unit>) {
        main.post {
            if (submission !== attempt) return@post
            submission = null
            val stage = if (result.isSuccess) AutofillCheck.Stage.SAVED else {
                when ((result.exceptionOrNull() as? AgentFailure)?.code) {
                    "save_expired" -> AutofillCheck.Stage.EXPIRED
                    "account_changed", "vault_changed" -> AutofillCheck.Stage.TARGET_CHANGED
                    else -> AutofillCheck.Stage.WRITE_FAILED
                }
            }
            AutofillCheck.record(check, stage)
            // 没有重试机会时只保留回执，等待页面重新接入。
            if (result.isSuccess || expired) discardInput()
            outcome = result
            if (observer == null) {
                receiptDeadline = SystemClock.elapsedRealtime() + RECEIPT_RETENTION_MS
                main.postDelayed(receiptExpiry, RECEIPT_RETENTION_MS)
            }
            deliver()
        }
    }

    fun close() {
        submission?.cancel()
        submission = null
        activityOwner = null
        observer = null
        outcome = null
        clearReceiptDeadline()
        discardInput()
        if (requests[id] === this) requests.remove(id)
    }

    private fun discardInput() {
        main.removeCallbacks(detachedExpiry)
        original = null
        provider = null
        draft = null
        target = null
    }

    private val receiptExpiry = Runnable { expireReceipt() }

    private fun expireReceipt(): Boolean {
        val deadline = receiptDeadline ?: return false
        val remaining = deadline - SystemClock.elapsedRealtime()
        if (remaining > 0) {
            main.removeCallbacks(receiptExpiry)
            main.postDelayed(receiptExpiry, remaining)
            return false
        }
        close()
        return true
    }

    private fun clearReceiptDeadline() {
        receiptDeadline = null
        main.removeCallbacks(receiptExpiry)
    }

    private fun deliver() {
        val listener = observer ?: return
        val result = outcome ?: return
        outcome = null
        observer = null
        clearReceiptDeadline()
        listener(result)
    }
}
