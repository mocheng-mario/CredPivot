import Darwin

enum ProcessMemory {
  /// 当前进程 resident_size（与活动监视器「内存」列同类指标）。
  static func residentBytes() -> Int {
    var info = mach_task_basic_info()
    var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
    let kerr: kern_return_t = withUnsafeMutablePointer(to: &info) {
      $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
      }
    }
    guard kerr == KERN_SUCCESS else { return 0 }
    return Int(info.resident_size)
  }
}

import Foundation

/// The recorder accepts only these roles and integers. Provider paths, account and HTTP
/// content never cross into the statistics accumulator. No persisted data or per-object log.
enum CleanupHTTPRole: String, CaseIterable {
  case listing, metadata, snapshot, delete, write, auth
  static func webDAV(method: String, path: String) -> Self {
    switch method {
    case "PROPFIND": return .listing
    case "DELETE": return .delete
    case "GET": return path.hasPrefix("snapshots/") && path.hasSuffix(".ovb") ? .snapshot : .metadata
    case "HEAD": return .metadata
    default: return .write
    }
  }
}

struct CleanupHTTPSample {
  let id: Int, role: CleanupHTTPRole, waitUs: Int, bodyUs: Int, received: Int, sent: Int
  let noHeaders: Bool, interrupted: Bool
}

/// One instance per started transfer. Header/data/completion run on that URLSession's
/// serial delegate queue. Start is recorded immediately before task.resume(), not before
/// credential checks or scheduling; actual delivered bytes include partial/error responses.
final class CleanupHTTPAttempt {
  private let id: Int, role: CleanupHTTPRole, start: UInt64
  private var header: UInt64?, received = 0
  init(id: Int, role: CleanupHTTPRole, at: UInt64 = DispatchTime.now().uptimeNanoseconds) {
    self.id = id; self.role = role; self.start = at
  }
  func headers(at time: UInt64 = DispatchTime.now().uptimeNanoseconds) {
    if header == nil { header = max(start, time) }
  }
  func data(_ count: Int) {
    // Auth grants are never measured for size, even indirectly.
    if role != .auth && count > 0 { received = min(1 << 40, received + min(count, 1 << 40)) }
  }
  func finish(sent: Int64, interrupted: Bool, at time: UInt64 = DispatchTime.now().uptimeNanoseconds) -> CleanupHTTPSample {
    let end = max(start, time), split = min(end, header ?? end)
    return CleanupHTTPSample(id: id, role: role, waitUs: Int((split-start)/1000), bodyUs: Int((end-split)/1000),
      received: received, sent: role == .auth ? 0 : Int(clamping: max(0, sent)), noHeaders: header == nil, interrupted: interrupted)
  }
}

private struct CleanupHTTPTotals {
  var count = 0, missing = 0, partial = 0, wait = 0, body = 0, rx = 0, tx = 0
  static let cap = (1 << 52) - 1 // Safe in the method codec and Dart; no unbounded event lists.
  private func add(_ a: Int, _ b: Int) -> Int { min(Self.cap, a + min(Self.cap,max(0,b))) }
  mutating func record(_ s: CleanupHTTPSample) {
    count = add(count,1); missing = add(missing,s.noHeaders ? 1 : 0); partial = add(partial,s.interrupted ? 1 : 0)
    wait = add(wait,s.waitUs); body = add(body,s.bodyUs); rx = add(rx,s.received); tx = add(tx,s.sent)
  }
  var numbers: [String:Int] {
    ["count": count, "missing": missing, "partial": partial, "wait_us": wait, "body_us": body, "rx": rx, "tx": tx]
  }
}

/// Process-wide RSS, sampled without UI/Flutter/FFI/vault locks. Only one ephemeral active run.
final class SyncMemorySamples {
  static let shared = SyncMemorySamples()
  private let queue = DispatchQueue(label:"io.credpivot.sync.resource-sampling",qos:.utility)
  private var timer: DispatchSourceTimer?
  private var id: Int?, first=0, peak=0
  private var phase="status", atPeak="status"
  private var cleanupObserved = false
  private var cleanup = [CleanupHTTPRole:CleanupHTTPTotals]()
  private var networkObserved = false
  private var network = CleanupHTTPTotals()
  private let visibility = NSLock()
  private var visibleRun: Int?
  /// Snapshot for HTTP timing. The sampling queue is not entered, so a transfer cannot deadlock it.
  func activeRun() -> Int? {
    visibility.lock(); defer { visibility.unlock() }
    return visibleRun
  }
  private func showRun(_ value: Int?) {
    visibility.lock(); visibleRun = value; visibility.unlock()
  }
  func recordCleanup(_ sample: CleanupHTTPSample) {
    queue.async { [self] in
      guard id == sample.id else { return }  // A late/cancelled request cannot attach to another run.
      cleanupObserved = true
      cleanup[sample.role, default: CleanupHTTPTotals()].record(sample)
    }
  }
  func recordNetwork(_ sample: CleanupHTTPSample) {
    queue.async { [self] in
      guard id == sample.id else { return }
      networkObserved = true
      network.record(sample)
    }
  }
  private let phases:Set<String> = ["status","probe","download","prepare","prewrite","apply","publish","ack","cleanup","settings"]
  private func sample() -> Int {
    let bytes=ProcessMemory.residentBytes()
    if bytes > peak { peak=bytes; atPeak=phase }
    return bytes
  }
  func update(id:Int,step:String,stage:String?,done:@escaping ([String:Any]?)->Void) {
    queue.async { [self] in
      switch step {
      case "begin":
        self.cleanup.removeAll(keepingCapacity:true); self.cleanupObserved=false
        self.network=CleanupHTTPTotals(); self.networkObserved=false
        self.timer?.cancel(); self.id=id; self.showRun(id); self.phase="status"; self.peak=0; self.atPeak="status"; self.first=self.sample()
        let timer=DispatchSource.makeTimerSource(queue:self.queue)
        timer.schedule(deadline:.now()+0.25,repeating:0.25,leeway:.milliseconds(50))
        timer.setEventHandler { [weak self] in _ = self?.sample() }; self.timer=timer; timer.resume()
        done(nil)
      case "stage" where self.id == id:
        _=self.sample(); if let stage, self.phases.contains(stage) { self.phase=stage }
        if stage == "cleanup" { self.cleanupObserved=true }; done(nil)
      case "end" where self.id == id:
        let last=self.sample(); self.timer?.cancel(); self.timer=nil; self.id=nil; self.showRun(nil)
        var row: [String:Any] = ["start":self.first,"peak":self.peak,"end":last,"phase":self.atPeak]
        if self.cleanupObserved {
          row["cleanup_http"] = Dictionary(uniqueKeysWithValues:self.cleanup.map { ($0.key.rawValue,$0.value.numbers) })
        }
        if self.networkObserved && (self.network.numbers["count"] ?? 0) != 0 {
          row["network_http"] = self.network.numbers
        }
        self.cleanup.removeAll(keepingCapacity:true); self.cleanupObserved=false
        self.network=CleanupHTTPTotals(); self.networkObserved=false
        done(row)
      default: done(nil)
      }
    }
  }
}
