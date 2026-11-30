package com.credpivot.android

import android.os.Handler
import android.os.Looper
import android.os.SystemClock

/** 一次用户主动发起的自检。这里只接收包名、请求标识和固定阶段。 */
internal object AutofillCheck {
    private const val DURATION_MS = 3 * 60_000L

    enum class Stage(val key: String) {
        WAITING("waiting"),
        REQUEST_RECEIVED("requestReceived"),
        FORM_UNRECOGNIZED("formUnrecognized"),
        CANDIDATE_OFFERED("candidateOffered"),
        OPENED("opened"),
        AUTHENTICATING("authenticating"),
        AUTHENTICATED("authenticated"),
        AUTH_CANCELLED("authCancelled"),
        AUTH_FAILED("authFailed"),
        NO_MATCHES("noMatches"),
        ACCOUNT_SELECTION("accountSelection"),
        FILL_RETURNED("fillReturned"),
        SAVE_UNAVAILABLE("saveUnavailable"),
        SAVE_CONFIRMATION("saveConfirmation"),
        WRITING("writing"),
        SAVED("saved"),
        WRITE_FAILED("writeFailed"),
        TARGET_CHANGED("targetChanged"),
        CANCELLED("cancelled"),
        EXPIRED("expired"),
        FAILED("failed"),
    }

    data class Request(val session: Long, val id: Long, val save: Boolean, val compatibility: Boolean)

    private class Flow {
        var requestId = 0L
        var opened = false
        var stage = Stage.WAITING
        var updatedAt: Long? = null

        fun update(stage: Stage) {
            this.stage = stage
            updatedAt = System.currentTimeMillis()
        }
    }

    private class Session(val id: Long, val deadline: Long) {
        var targetPackage: String? = null
        var fillCompatibility = false
        val fill = Flow()
        val save = Flow()
        val saveSources = mutableSetOf<Int>()

        fun flow(request: Request) = if (request.save) save else fill
    }

    private val main = Handler(Looper.getMainLooper())
    private var nextId = 0L
    private var session: Session? = null
    private val expiry = Runnable { synchronized(this) { activeSession() } }
    private val cancellableStages = setOf(Stage.REQUEST_RECEIVED, Stage.OPENED, Stage.AUTHENTICATING,
        Stage.AUTHENTICATED, Stage.ACCOUNT_SELECTION, Stage.SAVE_CONFIRMATION, Stage.WRITING)

    @Synchronized fun start(): Map<String, Any?>? {
        session = Session(++nextId, SystemClock.elapsedRealtime() + DURATION_MS)
        main.removeCallbacks(expiry)
        main.postDelayed(expiry, DURATION_MS)
        return snapshot()
    }

    @Synchronized fun stop() {
        session = null
        main.removeCallbacks(expiry)
    }

    @Synchronized fun snapshot(): Map<String, Any?>? {
        val current = activeSession() ?: return null
        val compatibility = current.save.stage == Stage.WAITING && current.fillCompatibility
        return mapOf(
            "package" to current.targetPackage,
            "remainingMs" to (current.deadline - SystemClock.elapsedRealtime()).coerceAtLeast(0),
            "fill" to current.fill.stage.key,
            "fillUpdatedAt" to current.fill.updatedAt,
            "save" to (if (compatibility) Stage.SAVE_UNAVAILABLE else current.save.stage).key,
            "saveUpdatedAt" to (if (compatibility) current.fill.updatedAt else current.save.updatedAt),
        )
    }

    @Synchronized fun beginFill(source: String?, compatibility: Boolean): Request? {
        if (source.isNullOrBlank() || source == "com.credpivot.android" || source == "com.credpivot.android.debug") return null
        val current = activeSession() ?: return null
        if (current.targetPackage == null) current.targetPackage = source
        if (current.targetPackage != source) return null
        return begin(current, save = false, compatibility = compatibility)
    }

    @Synchronized fun recordSaveSource(request: Request?, fillRequestId: Int) {
        if (request == null || request.save) return
        val current = activeSession()?.takeIf { it.id == request.session } ?: return
        current.saveSources.add(fillRequestId)
    }

    @Synchronized fun beginSave(source: String?, fillRequestId: Int?): Request? {
        val current = activeSession() ?: return null
        // 系统保存回调可能在自检重开后才到达，必须回溯到本次自检发出的填充响应。
        if (source == null || source != current.targetPackage) return null
        if (fillRequestId == null || fillRequestId !in current.saveSources) return null
        return begin(current, save = true, compatibility = false)
    }

    private fun begin(current: Session, save: Boolean, compatibility: Boolean): Request {
        val request = Request(current.id, ++nextId, save, compatibility)
        val flow = current.flow(request)
        // 输入框重新获取焦点可能派发新的填充请求。保留用户实际打开过的那次结果。
        if (save || !flow.opened) {
            flow.requestId = request.id
            flow.opened = false
            flow.update(Stage.REQUEST_RECEIVED)
            if (!save) current.fillCompatibility = compatibility
        }
        return request
    }

    @Synchronized fun opened(request: Request?) {
        if (request == null) return
        val current = activeSession()?.takeIf { it.id == request.session } ?: return
        val flow = current.flow(request)
        if (flow.opened && flow.requestId == request.id) return
        if (flow.requestId > request.id && (request.save || flow.opened)) return
        flow.requestId = request.id
        flow.opened = true
        flow.update(Stage.OPENED)
        if (!request.save) current.fillCompatibility = request.compatibility
    }

    @Synchronized fun record(request: Request?, stage: Stage, fromService: Boolean = false) {
        if (request == null) return
        val current = activeSession()?.takeIf { it.id == request.session } ?: return
        val flow = current.flow(request)
        if (flow.requestId != request.id || (fromService && (flow.opened || flow.stage == Stage.CANCELLED))) return
        // 用户退出窗口后仍应看到此前的诊断结果，例如验证取消或无匹配账号。
        if (stage == Stage.CANCELLED && flow.stage !in cancellableStages) return
        flow.update(stage)
    }

    private fun activeSession(): Session? {
        val current = session ?: return null
        if (SystemClock.elapsedRealtime() < current.deadline) return current
        session = null
        return null
    }
}
