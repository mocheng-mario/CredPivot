#!/usr/bin/env python3
"""Compile real worker/unlock Swift method bodies with synthetic authentication boundaries.
No App launch, Rust startup, keychain, vault, network, or GUI interaction.
This verifies scheduling/binding, not an end-to-end sync or biometric integration.
"""
from pathlib import Path
import hashlib
import os
import subprocess

root = Path(__file__).resolve().parents[1]
runner = root / 'apps/macos/macos/Runner'
ffi = (runner / 'CredPivotRustFFI.swift').read_text()
platform = (runner / 'CredPivotPlatform.swift').read_text()
worker = ffi[ffi.index('  private static let requestQueue ='):ffi.index('  private static let webDAVLogQueue =')]
unlock = platform[platform.index('  static func unlockPassword('):platform.index('  static func verifyPassword(')]
cipher_begin = platform[platform.index('private final class SyncCiphertextFile:'):platform.index('  static func inspect(_ ticket:')] + '\n}\n'
body = r'''
import Foundation
import Darwin

enum CredPivotRustFFI {
WORKER_BODY
}
enum QueuedSession {
  static let lock = NSLock()
  static var generation: UInt64 = 1
  static var unlocked = false
  static func current() -> UInt64 { lock.lock(); defer { lock.unlock() }; return generation }
  static func lockVault() { lock.lock(); defer { lock.unlock() }; generation += 1; unlocked = false }
  static func create(_ expected: UInt64) -> String {
    lock.lock(); defer { lock.unlock() }
    guard expected == generation else { return "stale" }
    unlocked = true; return "created"
  }
}
func credpivot_vault_lock_generation() -> UInt64 { QueuedSession.current() }
func credpivot_agent_request_json_for_generation(_ request: UnsafePointer<CChar>, _ generation: UInt64) -> UnsafeMutablePointer<CChar>? {
  strdup(QueuedSession.create(generation))
}
func credpivot_string_free(_ value: UnsafeMutablePointer<CChar>) { free(value) }
func credpivotAgentRequestJsonString(_ json: String) -> String { fatalError("unbound queued session request") }
enum TouchIdGate {
  static var authenticationEpoch: UInt64 = 0
  static var isAuthenticating = false
  static func beginAuthentication() -> UInt64 {
    authenticationEpoch += 1; isAuthenticating = true; return authenticationEpoch
  }
  static func invalidateInFlightAuthentication() { authenticationEpoch += 1; isAuthenticating = false }
  static func endAuthentication(_ epoch: UInt64) -> Bool {
    guard epoch == authenticationEpoch else { return false }
    isAuthenticating = false; return true
  }
  static func resetAutomaticPromptCancellations() {}
}
final class Backend {
  static let shared = Backend()
  private let lock = NSLock()
  private var vault = "first-vault"
  private var generation = 1
  private var unlocked = false
  private var mode = "normal"
  private var seen: [String:Any] = [:]
  func reset(_ value: String) {
    lock.lock(); defer { lock.unlock() }
    vault = "first-vault"; generation = 1; unlocked = false; mode = value; seen = [:]
  }
  func observed() -> [String:Any] { lock.lock(); defer { lock.unlock() }; return seen }
  func request(_ body: [String:Any]) -> [String:Any]? {
    precondition(!Thread.isMainThread, "Synthetic native request ran on main")
    lock.lock(); defer { lock.unlock() }
    switch body["type"] as? String {
    case "status":
      return ["vault_id":vault, "vault_lock_generation":NSNumber(value:generation), "unlocked":unlocked]
    case "unlock_password":
      seen = body
      if mode == "switch" { vault = "second-vault"; generation = 2 }
      // Mirrors the existing Rust expected-vault/generation boundary, without any actual vault.
      guard body["expected_vault_id"] as? String == vault,
            body["expected_generation"] as? NSNumber == NSNumber(value:generation) else { return nil }
      if mode == "late" {
        DispatchQueue.main.async { TouchIdGate.invalidateInFlightAuthentication() }
        Thread.sleep(forTimeInterval:0.15)
      }
      unlocked = true
      return ["unlocked":true]
    default: preconditionFailure("Unexpected synthetic request")
    }
  }
}
struct WebDAVFailure: Error { let key: String; init(_ key: String) { self.key = key } }
final class FileBeginBackend {
  static var expired = false
  static var calls: [[String:Any]] = []
  static var locks = 0
  static var restorePoints = 0
  static func reset(expired: Bool) {
    self.expired = expired; calls = []; locks = 0; restorePoints = 0
  }
  static func request(_ body: [String:Any]) -> [String:Any]? {
    calls.append(body)
    switch body["type"] as? String {
    case "status":
      if expired { locks += 1; restorePoints += 1 }
      return ["vault_lock_generation": NSNumber(value:7)]
    case "sync_ciphertext_begin":
      if expired { return nil }
      return ["file":["id":"synthetic-file", "generation":NSNumber(value:7)], "path":"/synthetic-only/ciphertext"]
    default: preconditionFailure("Unexpected native file allocation request")
    }
  }
}
CIPHER_BEGIN_BODY
enum LocalVaultUnlock {
  static var enrollmentCount = 0
  static func request(_ body: [String:Any]) -> [String:Any]? { FileBeginBackend.request(body) }
  static func requestAsync(_ body: [String:Any]) async -> [String:Any]? {
    await CredPivotRustFFI.perform { Backend.shared.request(body) }
  }
  static func enroll(completion: @escaping () -> Void) {
    precondition(Thread.isMainThread)
    enrollmentCount += 1
    completion()
  }
UNLOCK_BODY
}

func check(_ condition: Bool, _ label: String) {
  if !condition { print("FAILED: \(label)"); exit(1) }
  print("PASS: \(label)")
}
final class Marks {
  let lock = NSLock()
  var values: [String] = []
  func add(_ value: String) { lock.lock(); values.append(value); lock.unlock() }
  func get() -> [String] { lock.lock(); defer { lock.unlock() }; return values }
}
FileBeginBackend.reset(expired:false)
private let normalFile = try! SyncCiphertextFile.begin()
check(FileBeginBackend.calls.count == 1 && FileBeginBackend.calls[0]["type"] as? String == "sync_ciphertext_begin" &&
  FileBeginBackend.calls[0]["generation"] == nil && normalFile.ticket["generation"] as? NSNumber == NSNumber(value:7),
  "native file allocation obtains generation without ordinary status")
FileBeginBackend.reset(expired:true)
private let expiredFile = try? SyncCiphertextFile.begin()
check(expiredFile == nil && FileBeginBackend.calls.count == 1 && FileBeginBackend.locks == 0 && FileBeginBackend.restorePoints == 0,
  "expired native file allocation rejects without status or restore-point side effects")
var finished = false
var queuedSessionFinished = false
let submittedCreation = CredPivotRustFFI.submittedRequest("{\"type\":\"vault_create\",\"password\":\"synthetic-only\"}")
DispatchQueue.main.asyncAfter(deadline:.now() + 0.05) { QueuedSession.lockVault() }
let marks = Marks()
var pulses = 0
var firstCompleted = false
let timer = Timer.scheduledTimer(withTimeInterval:0.01, repeats:true) { _ in
  if !firstCompleted { pulses += 1 }
}
CredPivotRustFFI.perform({
  precondition(!Thread.isMainThread)
  precondition(Thread.current.stackSize >= 8 * 1024 * 1024)
  marks.add("prepare")
  Thread.sleep(forTimeInterval:0.30)
  return 7
}) { value in
  check(Thread.isMainThread && value == 7, "worker off main, result delivered on main")
  check(pulses >= 5, "main run loop remained responsive during 300 ms worker")
  firstCompleted = true
  marks.add("postprocess")
}
CredPivotRustFFI.perform({ marks.add("cancel"); return marks.get() }) { order in
  check(order == ["prepare", "postprocess", "cancel"], "FIFO includes result side effects before cancellation")
  timer.invalidate()
  CredPivotRustFFI.perform(submittedCreation) { result in
    check(result == "stale" && !QueuedSession.unlocked, "queued create retains submission generation after lock")
    let fresh = CredPivotRustFFI.submittedRequest("{\"type\":\"vault_create\",\"password\":\"synthetic-only\"}")
    CredPivotRustFFI.perform(fresh) { result in
      check(result == "created" && QueuedSession.unlocked, "fresh queued create preserves successful creation")
      queuedSessionFinished = true
    }
  }
  Task { @MainActor in
    for mode in ["normal", "switch", "late", "restored"] {
      Backend.shared.reset(mode)
      TouchIdGate.invalidateInFlightAuthentication()
      LocalVaultUnlock.enrollmentCount = 0
      let expected: [String:Any] = mode == "restored"
        ? ["expected_vault_id":"restored-vault", "expected_generation":NSNumber(value:99)] : [:]
      let result: Bool = await withCheckedContinuation { continuation in
        LocalVaultUnlock.unlockPassword("synthetic-only", expected:expected) { continuation.resume(returning:$0) }
      }
      switch mode {
      case "normal": check(result && LocalVaultUnlock.enrollmentCount == 1, "normal unlock preserves successful completion")
      case "switch": check(!result && LocalVaultUnlock.enrollmentCount == 0, "changed vault/generation rejects original password request")
      case "late": check(!result && LocalVaultUnlock.enrollmentCount == 0, "invalidated authentication rejects late success before enrollment")
      case "restored":
        let request = Backend.shared.observed()
        check(!result && request["expected_vault_id"] as? String == "restored-vault" &&
          request["expected_generation"] as? NSNumber == NSNumber(value:99), "restored binding is not overwritten by current status")
      default: preconditionFailure()
      }
    }
    finished = true
  }
}
let deadline = Date().addingTimeInterval(15)
while (!finished || !queuedSessionFinished) && Date() < deadline {
  _ = RunLoop.current.run(mode:.default, before:Date().addingTimeInterval(0.01))
}
check(finished && queuedSessionFinished, "all asynchronous verification completed without hanging")
'''.replace('WORKER_BODY', worker).replace('UNLOCK_BODY', unlock).replace('CIPHER_BEGIN_BODY', cipher_begin)
folder = root / 'target/native-ui-review'
folder.mkdir(parents=True, exist_ok=True)
source = folder / 'NativeThreadingCheck.swift'
source.write_text(body)
print('Extracted production methods SHA256:', hashlib.sha256((worker + unlock + cipher_begin).encode()).hexdigest(), flush=True)
env = os.environ.copy()
env.setdefault('DEVELOPER_DIR', '/Applications/Xcode-27.1.0.app/Contents/Developer')
result = subprocess.run(['/usr/bin/xcrun', 'swift', '-module-cache-path', str(folder / 'module-cache'), str(source)], env=env, timeout=90)
raise SystemExit(result.returncode)
