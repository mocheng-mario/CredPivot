import Foundation
import Darwin

@_silgen_name("credpivot_macos_debug_build")
private func credpivot_macos_debug_build() -> Int32

@_silgen_name("credpivot_agent_start")
private func credpivot_agent_start() -> Int32

@_silgen_name("credpivot_agent_stop")
private func credpivot_agent_stop() -> Int32

@_silgen_name("credpivot_agent_is_running")
private func credpivot_agent_is_running() -> Int32

@_silgen_name("credpivot_agent_restart")
private func credpivot_agent_restart() -> Int32

@_silgen_name("credpivot_agent_request_json")
private func credpivot_agent_request_json(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

@_silgen_name("credpivot_vault_lock_generation")
private func credpivot_vault_lock_generation() -> UInt64

@_silgen_name("credpivot_agent_request_json_for_generation")
private func credpivot_agent_request_json_for_generation(_ request: UnsafePointer<CChar>, _ generation: UInt64) -> UnsafeMutablePointer<CChar>?

@_silgen_name("credpivot_string_free")
private func credpivot_string_free(_ ptr: UnsafeMutablePointer<CChar>)

@_silgen_name("credpivot_browser_auth_event")
private func credpivot_browser_auth_event(_ stage: UInt32, _ elapsedMs: UInt64)

@_silgen_name("credpivot_webdav_error")
private func credpivot_webdav_error(_ operation: UInt32, _ phase: UInt32, _ directory: UInt32, _ status: UInt32, _ reason: UInt32)

@_silgen_name("credpivot_webdav_concurrent_probe")
private func credpivot_webdav_concurrent_probe(_ first: Int32, _ second: Int32, _ firstMs: UInt64, _ secondMs: UInt64,
                                               _ readback: Int32, _ matched: UInt32, _ passed: UInt32)

enum CredPivotRustFFI {
  static var matchesAppBuild: Bool { (credpivot_macos_debug_build() == 1) == AppDelegate.isDebugBuild }

  private static let requestQueue = DispatchQueue(label: "credpivot.agent.requests", qos: .userInitiated)

  static func perform<T>(_ work: @escaping () -> T, completion: @escaping (T) -> Void) {
    // 保留提交顺序，尤其不能让取消先于尚未开始的恢复预览执行。
    requestQueue.async {
      let finished = DispatchSemaphore(value: 0)
      let worker = Thread {
        let value = autoreleasepool(invoking: work)
        DispatchQueue.main.async {
          // 先处理本次返回的切库/策略副作用，再启动下一项重计算，避免主线程反向等锁。
          defer { finished.signal() }
          completion(value)
        }
      }
      // Rust block_on 在调用线程执行；Debug 解密/恢复不能使用 GCD 的小栈。
      worker.name = "credpivot.agent.worker"
      worker.qualityOfService = .userInitiated
      worker.stackSize = 8 * 1024 * 1024
      worker.start()
      finished.wait()
    }
  }

  static func perform<T>(_ work: @escaping () -> T) async -> T {
    await withCheckedContinuation { continuation in
      perform(work) { continuation.resume(returning: $0) }
    }
  }

  static func submittedRequest(_ json: String) -> () -> String {
    let data = json.data(using: .utf8)
    let request = data.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }
    guard let type = request?["type"] as? String,
          ["vault_create", "vault_create_from_template", "vault_create_at", "unlock_password", "unlock_local"].contains(type) else {
      return { credpivotAgentRequestJsonString(json) }
    }
    // Capture before enqueueing; reading a fresh status inside the worker would miss a prior lock.
    let generation = credpivot_vault_lock_generation()
    return {
      json.withCString { request in
        guard let out = credpivot_agent_request_json_for_generation(request, generation) else { return "" }
        defer { credpivot_string_free(out) }
        return String(cString: out)
      }
    }
  }

  private static let webDAVLogQueue = DispatchQueue(label: "credpivot.webdav.log", qos: .utility)
  static func logWebDAVConcurrentProbe(_ first: Int, _ second: Int, _ firstMs: UInt64, _ secondMs: UInt64,
                                     readbackStatus: Int, matched: Bool, passed: Bool) {
    webDAVLogQueue.async {
      credpivot_webdav_concurrent_probe(Int32(clamping:first), Int32(clamping:second), firstMs, secondMs,
        Int32(clamping:readbackStatus), matched ? 1 : 0, passed ? 1 : 0)
    }
  }
  static func logWebDAVCleanup(_ phase: UInt32, status: Int = 0, reason: UInt32 = 5, gate: Bool = false) {
    let code = UInt32((100...599).contains(status) ? status : 0)
    // 固定阶段/原因编码，不记录 URL、目录名、认证信息或服务端正文；串行写入保留事件顺序。
    webDAVLogQueue.async { credpivot_webdav_error(6, phase, gate ? 6 : 5, code, reason) }
  }
  static func logBrowserAuth(_ stage: UInt32, since started: TimeInterval) {
    let elapsed = UInt64(max(0, (ProcessInfo.processInfo.systemUptime - started) * 1000))
    // 日志文件锁和磁盘写入也不能占用负责展示/关闭系统验证窗口的主线程。
    DispatchQueue.global(qos: .utility).async { credpivot_browser_auth_event(stage, elapsed) }
  }
  static func start() -> Int32 {
    installPrivateCloudVerifier()
    let name = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
    setenv("CREDPIVOT_DEVICE_NAME", name, 1)
    let code = credpivot_agent_start()
    if code == 0 {
      LocalVaultUnlock.restorePolicy()
    }
    return code
  }
  static func stop() -> Int32 { credpivot_agent_stop() }
  static func isRunning() -> Bool { credpivot_agent_is_running() == 1 }
  static func restart() -> Int32 {
    TouchIdGate.invalidateInFlightAuthentication()
    let code = credpivot_agent_restart()
    if code == 0 {
      LocalVaultUnlock.restorePolicy()
    }
    return code
  }
}

func credpivotAgentRequestJsonString(_ body: String) -> String {
  body.withCString { ptr -> String in
    guard let out = credpivot_agent_request_json(ptr) else { return "" }
    let s = String(cString: out)
    credpivot_string_free(out)
    return s
  }
}
