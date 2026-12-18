import Cocoa
import CloudKit
import Vision
import Darwin
import notify
import CryptoKit
import OSLog
import FlutterMacOS
import UniformTypeIdentifiers
import LocalAuthentication
import Security
import ServiceManagement

// Native CloudKit is opt-in. Merely building this source neither selects a team nor enables a capability.
private enum CPPrivateCloud {
  struct Failure: Error {let code:String;init(_ c:String){code=c}}
  static func containers()->[String] {
    var myself:SecCode?;var signed:SecStaticCode?;var info:CFDictionary?
    guard SecCodeCopySelf([], &myself)==errSecSuccess,let myself,
      SecCodeCopyStaticCode(myself, [], &signed)==errSecSuccess,let signed,
      SecCodeCopySigningInformation(signed, SecCSFlags(rawValue:kSecCSSigningInformation), &info)==errSecSuccess,
      let ent=(info as? [String:Any])?[kSecCodeInfoEntitlementsDict as String] as? [String:Any],
      (ent["com.apple.developer.icloud-services"] as? [String])?.contains("CloudKit")==true else{return []}
    return (ent["com.apple.developer.icloud-container-identifiers"] as? [String] ?? []).filter{$0.range(of:"^iCloud\\.[A-Za-z0-9.-]{1,168}$",options:.regularExpression) != nil}
  }
  static func session(_ fresh:Bool,_ epoch:Int64)->Bool{
    guard let s=LocalVaultUnlock.request(["type":"status"]), (s["vault_lock_generation"] as? NSNumber)?.int64Value==epoch else{return false}
    return fresh ? s["vault_exists"] as? Bool==false && s["unlocked"] as? Bool==false : s["unlocked"] as? Bool==true
  }
  static func tag(_ r:CKRecord)throws->String{guard let x=r.recordChangeTag,!x.isEmpty,x.utf8.count<=256 else{throw Failure("integrity")};return x}
  static func code(_ e:Error)->String{
    if let f=e as? Failure{return f.code};switch (e as? CKError)?.code{
    case .serverRecordChanged,.batchRequestFailed,.constraintViolation:return "conflict"
    case .permissionFailure,.notAuthenticated,.missingEntitlement:return "denied"
    default:return "network"}
  }
  static func readAsset(_ url:URL, limit:Int, output:SyncCiphertextFile?, fresh:Bool, epoch:Int64) throws -> (Int,String) {
    let fd=Darwin.open(url.path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
    guard fd>=0 else{throw Failure("integrity")}
    let input=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    defer{try? input.close()}
    var info=stat()
    guard fstat(fd,&info)==0,info.st_mode & mode_t(S_IFMT)==mode_t(S_IFREG),info.st_size>0,info.st_size<=Int64(limit) else{throw Failure("integrity")}
    let sink=try output.map{try SyncCiphertextFile.output($0.path)}
    defer{try? sink?.close()}
    var hash=SHA256(),count=0
    let magic:[UInt8]=[79,86,66,49]
    while let chunk=try input.read(upToCount:64*1024),!chunk.isEmpty {
      guard !Task.isCancelled,chunk.count<=limit-count else{throw Failure("cancelled")}
      if count<4 {for (i,b) in chunk.prefix(4-count).enumerated(){guard b==magic[count+i] else{throw Failure("integrity")}}}
      try sink?.write(contentsOf:chunk);hash.update(data:chunk);count+=chunk.count
      if count % (1024*1024)==0,!session(fresh,epoch){throw Failure("cancelled")}
    }
    guard Int64(count)==info.st_size,count>=4,session(fresh,epoch) else{throw Failure("integrity")}
    return (count,hash.finalize().map{String(format:"%02x",$0)}.joined())
  }
  static func run(_ op:String,_ a:[String:Any]) async throws->Any {
    let ids=containers()
    if op=="cloudKitContainers" {return ids}
    guard let name=a["app"] as? String,ids.contains(name),let epoch=(a["generation"] as? NSNumber)?.int64Value else{throw Failure("capability")}
    let fresh=a["bootstrap"] as? Bool==true
    guard session(fresh,epoch) else{throw Failure("cancelled")}
    let con=CKContainer(identifier:name)
    guard try await con.accountStatus() == .available else{throw Failure("denied")}
    let owner=try await con.userRecordID().recordName, db=con.privateCloudDatabase
    if op=="cloudKitIdentity"{guard session(fresh,epoch) else{throw Failure("cancelled")};return owner}
    guard !owner.isEmpty,a["owner"] as? String==owner,let key=a["key"] as? String,key.utf8.count<=200,
          key=="head.json" || key.range(of:"^snapshots/credpivot_[A-Za-z0-9_-]{1,140}\\.ovb$",options:.regularExpression) != nil ||
          key.range(of:"^history/protected/v1/[a-f0-9]{64}/(head\\.json|snapshot\\.ovb)$",options:.regularExpression) != nil else{throw Failure("identity")}
    let id=CKRecord.ID(recordName:"cp-v1-"+SHA256.hash(data:Data(key.utf8)).map{String(format:"%02x",$0)}.joined())
    let limit=key.hasSuffix(".json") ? 65536 : 64*1024*1024
    var prior:CKRecord?
    do{prior=try await db.record(for:id)}catch{if (error as? CKError)?.code != .unknownItem{throw error}}
    guard session(fresh,epoch) else{throw Failure("cancelled")}
    if op=="cloudKitRead" {
      guard let r=prior else{return ["missing":true]}
      guard r.recordType=="CredPivotObject",let asset=r["payload"] as? CKAsset,let url=asset.fileURL,let size=(try FileManager.default.attributesOfItem(atPath:url.path)[.size] as? NSNumber)?.intValue,
            size>0,size<=limit else{throw Failure("integrity")}
      if a["output_file"] != nil || a["digest_only"] as? Bool==true {
        guard key.hasSuffix(".ovb") else{throw Failure("integrity")}
        var output:SyncCiphertextFile?
        if a["output_file"] != nil {
          guard let ticket=a["output_file"] as? [String:Any] else{throw Failure("staging")}
          output=try await SyncCiphertextFile.inspect(ticket,metadataOnly:true)
        }
        let (count,digest)=try readAsset(url,limit:limit,output:output,fresh:fresh,epoch:epoch)
        guard count==size,session(fresh,epoch),try await con.userRecordID().recordName==owner else{throw Failure("cancelled")}
        return ["revision":try tag(r),"byte_count":count,"digest":digest]
      }
      let data=try Data(contentsOf:url,options:.mappedIfSafe)
      guard data.count==size,session(fresh,epoch),try await con.userRecordID().recordName==owner else{throw Failure("cancelled")}
      return ["revision":try tag(r),"bytes":FlutterStandardTypedData(bytes:data)]
    }
    guard op=="cloudKitPut",!fresh else{throw Failure("size")}
    let data=(a["bytes"] as? FlutterStandardTypedData)?.data
    let file:SyncCiphertextFile?
    if a["body_file"] != nil {
      guard data==nil,key.hasSuffix(".ovb"),let ticket=a["body_file"] as? [String:Any] else{throw Failure("staging")}
      file=try await SyncCiphertextFile.inspect(ticket)
      guard let size=file?.bytes,size>0,size<=limit else{throw Failure("size")}
    } else {
      guard let data,!data.isEmpty,data.count<=limit else{throw Failure("size")};file=nil
    }
    let r:CKRecord
    if let expected=a["expected"] as? String {
      guard let p=prior,p.recordType=="CredPivotObject",try tag(p)==expected else{throw Failure("conflict")};r=p
    }else{guard prior==nil else{throw Failure("conflict")};r=CKRecord(recordType:"CredPivotObject",recordID:id)}
    var stageID:String?
    defer {if let stageID,LocalVaultUnlock.request(["type":"cloud_stage_end","id":stageID])?["released"] as? Bool != true {
      NSLog("CredPivot: private ciphertext cleanup incomplete; will retry")
    }}
    var upload:FileHandle?
    defer { try? upload?.close() }
    let url:URL
    if let file {
      let input=try file.input();upload=input
      url=URL(fileURLWithPath:"/dev/fd/\(input.fileDescriptor)")
    } else {
      let id=UUID().uuidString.lowercased();stageID=id
      guard let data,let stage=LocalVaultUnlock.request(["type":"cloud_stage_begin","id":id,"generation":epoch,"empty":false]),
            stage["id"] as? String==id,let path=stage["path"] as? String else {throw Failure("staging")}
      let output=try SyncCiphertextFile.output(path)
      do{try output.write(contentsOf:data);try output.seek(toOffset:0);upload=output;url=URL(fileURLWithPath:"/dev/fd/\(output.fileDescriptor)")}catch{try? output.close();throw Failure("staging")}
    }
    r["payload"]=CKAsset(fileURL:url)
    guard try await con.userRecordID().recordName==owner,session(false,epoch),!Task.isCancelled else{throw Failure("cancelled")}
    let committed:CKRecord
    do {
      let saved=try await db.modifyRecords(saving:[r],deleting:[],savePolicy:.ifServerRecordUnchanged,atomically:false)
      guard let result=saved.saveResults[id] else{throw Failure("uncertain")};committed=try result.get()
    }catch{let reason=code(error);throw Failure(reason=="network" ? "uncertain" : reason)}
    guard session(false,epoch) else{throw Failure("uncertain")}
    return ["revision":try tag(committed)]
  }
}

private typealias CPCloudReader = @convention(c)(UnsafePointer<UInt8>?,Int,UnsafeMutablePointer<UInt8>?,Int,UInt32)->Int
@_silgen_name("credpivot_install_private_ck_reader")
private func installCPCloudReader(_ cb:CPCloudReader)
private final class CPReadOnlyBox: @unchecked Sendable {
  let lock=NSLock();private var value:Data?
  func set(_ d:Data){lock.lock();defer{lock.unlock()};value=d}
  func take()->Data?{lock.lock();defer{lock.unlock()};return value}
}
func installPrivateCloudVerifier() {
  installCPCloudReader { input,n,out,capacity,timeout in
    guard let input,let out,n>0,n<=4096,capacity>0,timeout>0,timeout<=20000,
      let m=(try? JSONSerialization.jsonObject(with:Data(bytes:input,count:n))) as? [String:Any],
      let key=m["key"] as? String else{return -1}
    let box=CPReadOnlyBox(), done=DispatchSemaphore(value:0)
    // No pointers cross the async boundary; after timeout a late completion cannot touch Rust memory.
    let task=Task.detached {defer{done.signal()};do{
      var request=m
      if key.hasSuffix(".ovb"){request["digest_only"]=true}
      guard let reply=try await CPPrivateCloud.run("cloudKitRead",request) as? [String:Any],let rev=reply["revision"] as? String else{return}
      var proof:[String:Any]=["revision":rev]
      if key.hasSuffix(".json") {
        guard let bytes=(reply["bytes"] as? FlutterStandardTypedData)?.data,!bytes.isEmpty,bytes.count<=65536 else{return}
        proof["size"]=bytes.count;proof["sha256"]=SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined();proof["body"]=bytes.base64EncodedString()
      } else {
        guard let count=reply["byte_count"] as? Int,let digest=reply["digest"] as? String else{return}
        proof["size"]=count;proof["sha256"]=digest
      }
      box.set(try JSONSerialization.data(withJSONObject:proof))
    }catch{}}
    guard done.wait(timeout:.now() + .milliseconds(Int(timeout))) == .success else{task.cancel();return -1}
    guard let d=box.take(),d.count<=capacity else{return -1};d.copyBytes(to:out,count:d.count);return d.count
  }
}
// MARK: - WebDAV 密文传输。认证信息不写入 settings.json、保险库或诊断日志。

private struct WebDAVFailure: Error {
  let key: String
  let retryAfter: Int?
  let stage: String?
  let status: Int?
  let statuses: [Int]?
  init(_ key: String, retryAfter: Int? = nil, stage: String? = nil, status: Int? = nil, statuses: [Int]? = nil) {
    self.key = key; self.retryAfter = retryAfter; self.stage = stage; self.status = status; self.statuses = statuses
  }
}

private struct RemoteStorageDeleteLog {
  private static let logger = Logger(subsystem: "com.credpivot.macos.debug", category: "remote-storage-delete")
  private static let safeCodes: Set<String> = [
    "-", "locked", "auth_required", "sync_error",
    "sync.cleanup.changed", "sync.cleanup.incomplete", "sync.cleanup.deferred", "sync.cleanup.deleteUnsupported",
    "sync.cleanup.retireUnsupported", "sync.cleanup.probeCreateFailed", "sync.cleanup.probeReadbackFailed", "sync.cleanup.probeRemovalFailed",
    "sync.errors.locked", "sync.errors.busy", "sync.errors.configuration", "sync.errors.network", "sync.errors.timeout", "sync.errors.tls",
    "sync.errors.authentication", "sync.errors.unauthorized", "sync.errors.forbidden", "sync.errors.rateLimited",
    "sync.errors.server", "sync.errors.integrity", "sync.errors.format", "sync.errors.responseTooLarge",
    "sync.errors.etagMissing", "sync.errors.etagWeak", "sync.errors.etagFormat", "sync.errors.probeMatchConcurrent",
    "sync.googleDrive.access", "sync.googleDrive.authorization", "sync.storage.providerFull",
  ]
  let provider: String
  let attempt: String

  func record(_ stage: String, file: String? = nil, status: Int = 0, code: String = "-", count: Int = 0) {
    guard AppDelegate.isDebugBuild else { return }
    let reference = file.map {
      SHA256.hash(data: Data($0.utf8)).prefix(6).map { String(format: "%02x", $0) }.joined()
    } ?? "-"
    let safeCode = Self.safeCodes.contains(code) ? code : "other"
    Self.logger.notice("provider=\(provider, privacy: .public) attempt=\(attempt, privacy: .public) stage=\(stage, privacy: .public) file=\(reference, privacy: .public) http_status=\(status, privacy: .public) code=\(safeCode, privacy: .public) count=\(count, privacy: .public)")
  }

  func failure(_ stage: String, error: Error, file: String? = nil) {
    let failure = error as? WebDAVFailure
    let code = failure?.key ?? SyncHTTPTransfer.errorKey(error)
    record(stage, file: file, status: failure?.status ?? 0, code: code)
  }
}

private struct WebDAVHeadNotSent: Error {
  let key: String
}

private enum WebDAVProviderPolicy: Equatable {
  case standard, nutstore

  init(_ config: [String: Any]) {
    // 未确认有差异的提供方继续按标准探测，不仅凭渠道名称假定服务端能力。
    self = config["provider"] as? String == "nutstore" ? .nutstore : .standard
  }

  func rejectsMoveOverwrite(_ status: Int) -> Bool {
    // 兼容坚果云以 409 拒绝覆盖的实现；还必须实测源、目标未变及并发只有一个赢家。
    status == 412 || (self == .nutstore && status == 409)
  }

  static func forCleanupDelete(_ config: [String: Any]) -> Self {
    // 兼容用通用 WebDAV 手工填写坚果云官方地址的已有连接。
    let host = (config["root"] as? String).flatMap { URL(string:$0)?.host?.lowercased() }
    return host == "dav.jianguoyun.com" ? .nutstore : Self(config)
  }

  func cleanupDeleteHeaders(etag: String) -> [String: String] {
    guard self == .nutstore else { return ["If-Match":etag] }
    // 坚果云的 DELETE 已实测忽略 If-Match；DAV If 的 ETag 按协议使用引号。
    let quoted = etag.hasPrefix("\"") ? etag : "\"\(etag)\""
    return ["If":"([\(quoted)])"]
  }
}

private final class SyncCiphertextFile: @unchecked Sendable {
  let ticket: [String:Any]
  let path: String
  let bytes: Int?
  let digest: String?
  let device: UInt64?
  let inode: UInt64?
  private init(_ value:[String:Any]) throws {
    guard let ticket=value["file"] as? [String:Any], ticket["id"] is String,
          ticket["generation"] is NSNumber, let path=value["path"] as? String, path.hasPrefix("/") else {
      throw WebDAVFailure("sync.cloud.staging")
    }
    self.ticket=ticket; self.path=path; self.bytes=value["bytes"] as? Int; self.digest=value["sha256"] as? String
    self.device=(value["device"] as? NSNumber)?.uint64Value; self.inode=(value["inode"] as? NSNumber)?.uint64Value
  }
  static func begin(empty:Bool=false) throws -> SyncCiphertextFile {
    guard let value=LocalVaultUnlock.request(["type":"sync_ciphertext_begin","empty":empty]) else {
      throw WebDAVFailure("sync.cloud.staging")
    }
    return try SyncCiphertextFile(value)
  }
  static func inspect(_ ticket:[String:Any], metadataOnly:Bool=false) async throws -> SyncCiphertextFile {
    try await Task.detached(priority:.userInitiated) {
      guard let value=LocalVaultUnlock.request(["type":"sync_ciphertext_inspect","file":ticket,"metadata_only":metadataOnly]) else {
        throw WebDAVFailure("sync.cloud.staging")
      }
      return try SyncCiphertextFile(value)
    }.value
  }
  func close() { _=LocalVaultUnlock.request(["type":"sync_ciphertext_end","file":ticket]) }
  func input() throws -> FileHandle {
    guard let bytes, bytes > 0, bytes <= 64*1024*1024, let device, let inode else {
      throw SyncHTTPTransfer.Failure.staging
    }
    let fd=Darwin.open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
    guard fd>=0 else { throw SyncHTTPTransfer.Failure.staging }
    let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    var info=stat()
    guard fstat(fd,&info)==0, info.st_mode & mode_t(S_IFMT)==mode_t(S_IFREG),
          info.st_mode & 0o777 == 0o600, info.st_nlink==1, info.st_uid==geteuid(),
          info.st_size==Int64(bytes), UInt64(bitPattern:Int64(info.st_dev))==device, UInt64(info.st_ino)==inode else {
      try? file.close(); throw SyncHTTPTransfer.Failure.staging
    }
    return file
  }
  static func output(_ path:String) throws -> FileHandle {
    let fd=Darwin.open(path,O_RDWR|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)
    guard fd>=0 else { throw SyncHTTPTransfer.Failure.staging }
    let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    var info=stat()
    guard fstat(fd,&info)==0, info.st_mode & mode_t(S_IFMT)==mode_t(S_IFREG),
          info.st_mode & 0o777 == 0o600, info.st_nlink==1, info.st_uid==geteuid(), info.st_size==0 else {
      try? file.close(); throw SyncHTTPTransfer.Failure.staging
    }
    return file
  }
}

private final class SyncHTTPTransfer: NSObject, URLSessionDataDelegate {
  struct Reply { let data: Data; let response: HTTPURLResponse; var digest: String? = nil; var bytes: Int = 0 }
  enum Failure: String, Error {
    case responseTooLarge = "sync.errors.responseTooLarge"
    case network = "sync.errors.network"
    case integrity = "sync.errors.integrity"
    case staging = "sync.cloud.staging"
  }
  static func errorKey(_ error: Error) -> String {
    guard let urlError = error as? URLError else { return "sync.errors.operation" }
    switch urlError.code {
    case .timedOut: return "sync.errors.timeout"
    case .secureConnectionFailed, .serverCertificateHasBadDate, .serverCertificateUntrusted,
         .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid, .clientCertificateRejected,
         .clientCertificateRequired:
      return "sync.errors.tls"
    default: return "sync.errors.network"
    }
  }
  private static let googleDriveLog = Logger(subsystem: "com.credpivot.macos.debug", category: "google-drive-transport")
  private var buffer = Data()
  private var received = 0
  private var digest = SHA256()
  private var output: FileHandle?
  private let outputPath: String?
  private let hashBody: Bool
  private var responseLimit: Int
  private var response: HTTPURLResponse?
  private var continuation: CheckedContinuation<Reply, Error>?
  private var failure: Error?
  private let limit: Int
  private let recordsProxyRoute: Bool
  private let cleanupContext: (Int, CleanupHTTPRole)?
  private var cleanupAttempt: CleanupHTTPAttempt?
  private var networkAttempt: CleanupHTTPAttempt?
  private var session: URLSession?
  private let sessionLock = NSLock()
  private var cancelled = false
  init(limit: Int, recordsProxyRoute: Bool = false, cleanupContext: (Int, CleanupHTTPRole)? = nil,
       outputPath: String? = nil, hashBody: Bool = false) {
    self.cleanupContext = cleanupContext
    self.limit = limit
    self.responseLimit = limit
    self.outputPath = outputPath
    self.hashBody = hashBody
    self.recordsProxyRoute = recordsProxyRoute
  }

  func run(_ request: URLRequest, timeout: TimeInterval = 45, resourceTimeout: TimeInterval? = 120,
           lockCommit: Bool = false, uploadFile: SyncCiphertextFile? = nil) async throws -> Reply {
    // Keep the validated descriptor alive until URLSession finishes; never reopen the staged pathname.
    let input=try uploadFile?.input()
    defer { try? input?.close() }
    // connectionProxyDictionary 保持 nil，才能让系统按 PAC 和绕过名单分别决定每个域名。
    let configuration = URLSessionConfiguration.ephemeral
    configuration.urlCache = nil
    configuration.urlCredentialStorage = nil
    configuration.httpCookieStorage = nil
    configuration.httpShouldSetCookies = false
    configuration.timeoutIntervalForRequest = timeout
    if let resourceTimeout { configuration.timeoutIntervalForResource = resourceTimeout }
    return try await withTaskCancellationHandler(operation: {
      try await withCheckedThrowingContinuation { continuation in
        let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
        self.sessionLock.lock()
        if self.cancelled {
          self.sessionLock.unlock()
          session.invalidateAndCancel()
          if lockCommit {
            continuation.resume(throwing: WebDAVHeadNotSent(key:"sync.errors.locked"))
          } else {
            continuation.resume(throwing: CancellationError())
          }
          return
        }
        self.continuation = continuation
        self.session = session
        let task: URLSessionTask
        if let input { task = session.uploadTask(with:request,fromFile:URL(fileURLWithPath:"/dev/fd/\(input.fileDescriptor)")) }
        else { task = session.dataTask(with: request) }
        if let (id, role) = self.cleanupContext { self.cleanupAttempt = CleanupHTTPAttempt(id: id, role: role) }
        if let run = SyncMemorySamples.shared.activeRun() {
          self.networkAttempt = CleanupHTTPAttempt(id: run, role: self.cleanupContext?.1 ?? .metadata)
        }
        task.resume()
        self.sessionLock.unlock()
      }
    }, onCancel: { self.cancel() })
  }
  func cancel() {
    sessionLock.lock(); cancelled = true; let session = self.session; sessionLock.unlock()
    session?.invalidateAndCancel()
  }
  func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                  newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
    // 不向重定向目标转发同步凭据。
    completionHandler(nil)
  }
  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                  completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
    if response is HTTPURLResponse { cleanupAttempt?.headers(); networkAttempt?.headers() }
    guard let response = response as? HTTPURLResponse else {
      failure = Failure.responseTooLarge
      completionHandler(.cancel)
      return
    }
    responseLimit = (outputPath != nil || hashBody) && response.statusCode != 200 ? min(limit,65536) : limit
    guard response.expectedContentLength <= Int64(responseLimit) else {
      failure = Failure.responseTooLarge; completionHandler(.cancel); return
    }
    self.response = response
    if let outputPath, response.statusCode == 200 {
      do { output = try SyncCiphertextFile.output(outputPath) }
      catch { failure = error; completionHandler(.cancel); return }
    }
    completionHandler(.allow)
  }
  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    cleanupAttempt?.data(data.count); networkAttempt?.data(data.count)
    guard data.count <= responseLimit - received else {
      failure = Failure.responseTooLarge
      dataTask.cancel()
      return
    }
    if (outputPath != nil || hashBody) && response?.statusCode == 200 {
      if received < 4 {
        let magic:[UInt8] = [79,86,66,49]
        for (offset,byte) in data.prefix(4-received).enumerated() where byte != magic[received+offset] {
          failure = Failure.integrity; dataTask.cancel(); return
        }
      }
      do { try output?.write(contentsOf:data) }
      catch { failure = Failure.staging; dataTask.cancel(); return }
      digest.update(data:data)
    } else { buffer.append(data) }
    received += data.count
  }
  func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
    guard recordsProxyRoute, let host = task.originalRequest?.url?.host else { return }
    let transaction = metrics.transactionMetrics.last { $0.resourceFetchType == .networkLoad }
    let route = transaction.map { $0.isProxyConnection ? "proxy" : "direct" } ?? "unknown"
    let status = (task.response as? HTTPURLResponse)?.statusCode ?? 0
    Self.googleDriveLog.notice("host=\(host, privacy: .public) route=\(route, privacy: .public) http_status=\(status, privacy: .public)")
  }
  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    do { try output?.close() } catch { failure = Failure.staging }
    output = nil
    let streamed = (outputPath != nil || hashBody) && response?.statusCode == 200
    if streamed && received < 4 && failure == nil { failure = Failure.integrity }
    let interrupted = failure != nil || error != nil || response == nil
    if let sample = cleanupAttempt?.finish(sent: task.countOfBytesSent, interrupted: interrupted) {
      SyncMemorySamples.shared.recordCleanup(sample)
      cleanupAttempt = nil
    }
    if let sample = networkAttempt?.finish(sent: task.countOfBytesSent, interrupted: interrupted) {
      SyncMemorySamples.shared.recordNetwork(sample)
      networkAttempt = nil
    }
    let continuation = self.continuation
    self.continuation = nil
    if let error = failure ?? error { continuation?.resume(throwing: error) }
    else if let response = response {
      let hash = streamed ? digest.finalize().map { String(format:"%02x",$0) }.joined() : nil
      continuation?.resume(returning: Reply(data:buffer,response:response,digest:hash,bytes:received))
    }
    else { continuation?.resume(throwing: Failure.network) }
    session.finishTasksAndInvalidate()
    sessionLock.lock(); self.session = nil; sessionLock.unlock()
  }
}

private typealias WebDAVTransfer = SyncHTTPTransfer

private enum GoogleDriveRequestError: Error { case rejected }

@MainActor private final class GoogleDriveHTTP {
  static let shared = GoogleDriveHTTP()
  private var transfers: [UUID: SyncHTTPTransfer] = [:]
  private(set) var generation = 0
  private let hosts: Set<String> = ["oauth2.googleapis.com", "www.googleapis.com"]
  private let methods: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE"]
  private let blockedHeaders: Set<String> = ["host", "content-length", "transfer-encoding", "connection", "cookie",
    "proxy-authorization", "proxy-connection"]
  private let maxBytes = 64 * 1024 * 1024
  private let requestTimeout: TimeInterval = 60
  private let resourceTimeout: TimeInterval = 30 * 60

  func cancel() {
    generation += 1
    let stopped = Array(transfers.values)
    transfers.removeAll()
    for transfer in stopped { transfer.cancel() }
  }

  func perform(_ args: [String: Any], generation requestGeneration: Int) async throws -> [String: Any] {
    guard requestGeneration == generation else { throw CancellationError() }
    var request = try makeRequest(args)
    var bodyFile: SyncCiphertextFile?, outputFile: SyncCiphertextFile?
    let hashesBody = args["digest"] as? Bool == true
    if let value = args["body_file"] {
      guard let ticket = value as? [String:Any], args["body"] == nil, request.httpMethod == "PUT",
            request.url?.host == "www.googleapis.com", request.url?.path == "/upload/drive/v3/files" else {
        throw GoogleDriveRequestError.rejected
      }
      let file = try await SyncCiphertextFile.inspect(ticket,metadataOnly:true)
      guard let bytes = file.bytes, bytes > 0, bytes <= maxBytes else { throw GoogleDriveRequestError.rejected }
      bodyFile = file
      request.setValue(String(bytes),forHTTPHeaderField:"Content-Length")
    }
    if args["output_file"] != nil || hashesBody {
      guard request.httpMethod == "GET", request.url?.host == "www.googleapis.com",
            request.url?.path.hasPrefix("/drive/v3/files/") == true,
            let url = request.url, URLComponents(url:url,resolvingAgainstBaseURL:false)?.queryItems?
              .contains(where:{$0.name == "alt" && $0.value == "media"}) == true else {
        throw GoogleDriveRequestError.rejected
      }
      if let value = args["output_file"] {
        guard let ticket = value as? [String:Any] else { throw GoogleDriveRequestError.rejected }
        outputFile = try await SyncCiphertextFile.inspect(ticket,metadataOnly:true)
        guard outputFile?.bytes == 0 else { throw GoogleDriveRequestError.rejected }
      }
    }
    guard requestGeneration == generation else { throw CancellationError() }
    var context: (Int, CleanupHTTPRole)?
    if let run = args["cleanup_meter"] as? Int, run > 0,
       let role = (args["cleanup_role"] as? String).flatMap(CleanupHTTPRole.init(rawValue:)) {
      // Suppress sensitive auth body sizes even if an incorrect role is supplied.
      context = (run, request.url?.host == "oauth2.googleapis.com" ? .auth : role)
    }
    let transfer = SyncHTTPTransfer(limit: try responseLimit(args), recordsProxyRoute: true, cleanupContext: context,
                                    outputPath: outputFile?.path, hashBody: hashesBody)
    let id = UUID()
    transfers[id] = transfer
    defer { transfers.removeValue(forKey: id) }
    let reply: SyncHTTPTransfer.Reply
    do { reply = try await transfer.run(request, timeout: requestTimeout, resourceTimeout: resourceTimeout,
                                       uploadFile: bodyFile) }
    catch {
      guard requestGeneration == generation else { throw CancellationError() }
      throw error
    }
    guard requestGeneration == generation else { throw CancellationError() }
    var payload: [String: Any] = ["status": reply.response.statusCode, "body": FlutterStandardTypedData(bytes: reply.data)]
    if let digest = reply.digest { payload["sha256"] = digest; payload["bytes"] = reply.bytes }
    if let location = reply.response.value(forHTTPHeaderField: "Location") { payload["location"] = location }
    if let date = reply.response.value(forHTTPHeaderField: "Date") { payload["date"] = date }
    return payload
  }

  private func responseLimit(_ args: [String: Any]) throws -> Int {
    guard let value = args["limit"] as? Int, value > 0, value <= maxBytes else {
      throw GoogleDriveRequestError.rejected
    }
    return value
  }

  private func headerPairs(_ args: [String: Any]) throws -> [(String, String)] {
    let raw = args["headers"]
    if let headers = raw as? [String: String] { return Array(headers) }
    guard let headers = raw as? [String: Any] else { throw GoogleDriveRequestError.rejected }
    return try headers.map { key, value in
      guard let text = value as? String else { throw GoogleDriveRequestError.rejected }
      return (key, text)
    }
  }

  private func makeRequest(_ args: [String: Any]) throws -> URLRequest {
    guard let method = args["method"] as? String, methods.contains(method),
          let address = args["url"] as? String, address.utf8.count <= 16384,
          let url = URL(string: address), url.scheme == "https",
          let host = url.host?.lowercased(), hosts.contains(host),
          url.user == nil, url.password == nil, url.port == nil, url.fragment == nil,
          url.path.hasPrefix("/"), !url.path.split(separator: "/").contains(where: { $0 == ".." }) else {
      throw GoogleDriveRequestError.rejected
    }
    let pairs = try headerPairs(args)
    guard pairs.count <= 32 else { throw GoogleDriveRequestError.rejected }
    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: requestTimeout)
    request.httpMethod = method
    for (name, value) in pairs {
      let key = name.lowercased()
      guard key.utf8.count <= 128, value.utf8.count <= 16384, allowedHeaderName(key),
            value.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7f }) else {
        throw GoogleDriveRequestError.rejected
      }
      request.setValue(value, forHTTPHeaderField: name)
    }
    if let body = args["body"] as? FlutterStandardTypedData {
      guard method != "GET", method != "DELETE", body.data.count <= maxBytes else { throw GoogleDriveRequestError.rejected }
      request.httpBody = body.data
    } else if args["body"] != nil {
      throw GoogleDriveRequestError.rejected
    }
    return request
  }

  private func allowedHeaderName(_ key: String) -> Bool {
    guard !key.isEmpty, !blockedHeaders.contains(key) else { return false }
    return key.unicodeScalars.allSatisfy { scalar in
      switch scalar.value {
      case 0x21, 0x23, 0x2a, 0x2b, 0x2d, 0x2e, 0x7c, 0x7e: return true
      case 0x24...0x27, 0x30...0x39, 0x5e...0x60, 0x61...0x7a: return true
      default: return false
      }
    }
  }
}

private final class WebDAVCollection: NSObject, XMLParserDelegate {
  var collection = false
  private let expected: URL
  private var href = ""
  private var inHref = false
  private var responseCollection = false
  private var inProperties = false
  private var inResourceType = false
  private var inStatus = false
  private var isCollection = false
  private var status = ""
  init(expected: URL) { self.expected = expected }
  func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
              qualifiedName qName: String?, attributes attributeDict: [String: String] = [:]) {
    guard namespaceURI == "DAV:" else { return }
    if elementName == "response" { href = ""; responseCollection = false }
    if elementName == "href" { inHref = true }
    if elementName == "propstat" { inProperties = true; isCollection = false; status = "" }
    if elementName == "resourcetype", inProperties { inResourceType = true }
    if elementName == "collection", inResourceType { isCollection = true }
    if elementName == "status", inProperties { inStatus = true }
  }
  func parser(_ parser: XMLParser, foundCharacters string: String) {
    if inStatus { status += string }
    if inHref { href += string }
  }
  func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
    guard namespaceURI == "DAV:" else { return }
    if elementName == "href" { inHref = false }
    if elementName == "status" { inStatus = false }
    if elementName == "resourcetype" { inResourceType = false }
    if elementName == "propstat" {
      // 失败的 propstat 中出现 collection 不能证明目录存在。
      if isCollection, status.split(whereSeparator: { $0.isWhitespace }).dropFirst().first == "200" { responseCollection = true }
      inProperties = false
    }
    if elementName == "response", responseCollection,
       let observed = URL(string:href.trimmingCharacters(in:.whitespacesAndNewlines),relativeTo:expected)?.absoluteURL,
       observed.scheme?.lowercased() == expected.scheme?.lowercased(), observed.host?.lowercased() == expected.host?.lowercased(),
       (observed.port ?? 443) == (expected.port ?? 443), observed.query == nil, observed.fragment == nil,
       (observed.path == expected.path || observed.path + "/" == expected.path || observed.path == expected.path + "/") {
      collection = true
    }
  }
}

// 只接收 DAV 成功属性；缺少属性或无法辨认的目录项不能作为删除依据。
private final class WebDAVListing: NSObject, XMLParserDelegate {
  struct Entry {
    let href: String
    let properties: [String: String]
    let collection: Bool
  }
  var entries: [Entry] = []
  var valid = true
  private var href = "", field = "", text = "", status = ""
  private var properties: [String: String] = [:], pending: [String: String] = [:]
  private var inResponse = false, inProperties = false, isCollection = false, pendingCollection = false
  private var multistatus = false
  func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?,
              qualifiedName qName: String?, attributes: [String: String] = [:]) {
    guard namespaceURI == "DAV:" else { return }
    if name == "multistatus" { multistatus = true }
    if name == "response" {
      if inResponse { valid = false }
      inResponse = true; href = ""; properties = [:]; isCollection = false
    }
    if name == "propstat" { inProperties = true; pending = [:]; pendingCollection = false; status = "" }
    if name == "collection", inProperties { pendingCollection = true }
    if ["href", "status", "getetag", "getlastmodified", "getcontentlength", "quota-available-bytes", "resourcetype"].contains(name) {
      field = name; text = ""
    }
    if name == "error" || name == "number-of-matches-within-limits" { valid = false }
  }
  func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }
  func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName qName: String?) {
    guard namespaceURI == "DAV:" else { return }
    if name == field {
      let value = text.trimmingCharacters(in:.whitespacesAndNewlines)
      if name == "href" { href = value }
      else if name == "status" {
        if inProperties { status = value }
        else if value.split(whereSeparator: { $0.isWhitespace }).dropFirst().first != "200" { valid = false }
      } else if inProperties { pending[name] = value }
      field = ""; text = ""
    }
    if name == "propstat" {
      if status.split(whereSeparator: { $0.isWhitespace }).dropFirst().first == "200" {
        properties.merge(pending) { _, new in new }; isCollection = isCollection || pendingCollection
      }
      inProperties = false
    }
    if name == "response" {
      if href.isEmpty || properties["resourcetype"] == nil { valid = false }
      entries.append(Entry(href:href,properties:properties,collection:isCollection)); inResponse = false
    }
  }
  func parserDidEndDocument(_ parser: XMLParser) { valid = valid && multistatus && !inResponse }
}

@MainActor private final class CredPivotWebDAV {
  static let shared = CredPivotWebDAV()
  private let service = AppDelegate.keychainService("io.credpivot.webdav")
  private var busy = false
  private var transfers: [UUID: WebDAVTransfer] = [:]
  private var generation = 0
  private var cancellationKey = "sync.errors.locked"
  private var rateLimits: [String: Date] = [:]
  private let maxSnapshot = 64 * 1024 * 1024
  private typealias WriteCapabilities = (location: String, policy: WebDAVProviderPolicy, createOnly: Bool, initialCreation: String)
  // 能力只缓存于当前解锁会话，切换服务器或重新启动后必须重新探测。
  private var writeCapabilities: WriteCapabilities?
  private var testedDraft: (identity: String, capabilities: WriteCapabilities?)?
  // 记录已经观察到的并发异常，重启或自动重试都不能清除它。
  private let blockedWritesKey = "credpivot.webdav.blockedWrites"
  private lazy var blockedWrites = Set(UserDefaults.standard.stringArray(forKey:blockedWritesKey) ?? [])
  private var cleanupLocation = ""
  private var cleanupDue = Date.distantPast
  private var cleanupReferences: [String: HistoryReference] = [:]
  private var cleanupDeleteVerified: WebDAVProviderPolicy?
  private var cleanupRequests = 0
  // 仅记录本机生成的随机临时路径；不是用户配置，也不保存认证信息或文件内容。
  private let probeJournalKey = "credpivot.webdav.pendingProbes"
  private let testDirectoryRoot = ".credpivot-tests"
  private let pendingDeleteDirectory = "pending-delete"
  private let pendingMovesKey = "credpivot.webdav.pendingMoves"

  private func pendingMoves(_ location: String) -> [String: String] {
    let stored = UserDefaults.standard.dictionary(forKey:pendingMovesKey) as? [String: [String: String]] ?? [:]
    return stored[location] ?? [:]
  }

  private func savePendingMoves(_ moves: [String: String], location: String) {
    var stored = UserDefaults.standard.dictionary(forKey:pendingMovesKey) as? [String: [String: String]] ?? [:]
    stored[location] = moves.isEmpty ? nil : moves
    UserDefaults.standard.set(stored,forKey:pendingMovesKey)
  }
  /// 坚果云保险库由协作锁保护。写入暂停标记只约束其它 WebDAV，不拦截坚果云的设置和模板上传。
  private func ignoresWritePause(_ config: [String: Any]) -> Bool {
    WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore
  }

  private func setWritesBlocked(_ blocked: Bool, location: String) {
    if blocked {
      blockedWrites.insert(location)
      if writeCapabilities?.location == location { writeCapabilities = nil }
      if testedDraft?.capabilities?.location == location { testedDraft = nil }
    } else { blockedWrites.remove(location) }
    UserDefaults.standard.set(blockedWrites.sorted(),forKey:blockedWritesKey)
  }

  private func draftIdentity(_ draft: [String: Any], password: String) throws -> String {
    let identity: [String: Any] = ["location":draft["location"] ?? "", "provider":draft["provider"] ?? "",
      "server_url":draft["server_url"] ?? "", "policy":try scopePolicy(draft), "credential":hash(Data(password.utf8))]
    return hash(try JSONSerialization.data(withJSONObject:identity,options:[.sortedKeys]))
  }

  private func testDirectoryPath(_ path: String) -> Bool {
    let container = testDirectoryRoot + "/"
    guard path.hasPrefix(container) else { return false }
    let name = String(path.dropFirst(container.count))
    let prefix = ".credpivot-test-"
    return name.hasPrefix(prefix) && UUID(uuidString:String(name.dropFirst(prefix.count))) != nil
  }
  private func probePath(_ path: String) -> Bool {
    let prefix = ".credpivot-probe-"
    return testDirectoryPath(path) || (path.hasPrefix(prefix) && UUID(uuidString:String(path.dropFirst(prefix.count))) != nil)
  }
  private func recordProbe(_ config: [String: Any], path: String, pending: Bool) {
    guard probePath(path), let location = config["location"] as? String else { return }
    var journal = UserDefaults.standard.dictionary(forKey:probeJournalKey) as? [String:[String:Double]] ?? [:]
    var paths = journal[location] ?? [:]
    if pending {
      if paths[path] == nil { paths[path] = Date().timeIntervalSince1970 }
      // 限制本机重试账本大小；测试目录中的未知内容始终保留，不递归清理。
      while paths.count > 256, let oldest = paths.min(by: { $0.value < $1.value })?.key { paths.removeValue(forKey:oldest) }
    } else { paths.removeValue(forKey:path) }
    if paths.isEmpty { journal.removeValue(forKey:location) } else { journal[location] = paths }
    UserDefaults.standard.set(journal,forKey:probeJournalKey)
  }
  private func retryProbeCleanup(_ config: [String: Any], testDirectoriesOnly: Bool = false) async {
    guard let location = config["location"] as? String,
          let journal = UserDefaults.standard.dictionary(forKey:probeJournalKey) as? [String:[String:Double]] else { return }
    // 只清理本机精确记账的路径，并留出网络迟到窗口；其他设备的临时文件仍遵循 7 天规则。
    let paths = (journal[location] ?? [:]).filter {
      probePath($0.key) && (!testDirectoriesOnly || testDirectoryPath($0.key)) && $0.value < Date().timeIntervalSince1970 - 600
    }
      .sorted { $0.value < $1.value }.prefix(8)
    for (path, _) in paths {
      do {
        if testDirectoryPath(path) {
          if try await cleanupTestDirectory(config,path) { recordProbe(config,path:path,pending:false) }
          continue
        }
        let removed = try await request(config,path,method:"DELETE",limit:1024)
        guard [200,204,404].contains(removed.response.statusCode) else { break }
        let missing = try await request(config,path,limit:1024)
        guard missing.response.statusCode == 404 else { break }
      } catch { break } // 锁定、取消及限流不能为了清理而绕过。
    }
  }

  func cancel(reason: String = "sync.errors.locked") {
    // 所有入口均在主线程；代理回调只操作单个传输对象的数据缓冲区。
    generation += 1
    cancellationKey = reason
    for transfer in transfers.values { transfer.cancel() }
    cleanupReferences.removeAll(); cleanupLocation = ""; cleanupDeleteVerified = nil
    writeCapabilities = nil
    testedDraft = nil
  }
  private func unlocked() -> Bool {
    LocalVaultUnlock.request(["type":"status"])?["unlocked"] as? Bool == true
  }
  private func compatibilityAccess() throws -> [String: Any] {
    let response = LocalVaultUnlock.response(["type":"sync_compatibility_access"])
    if let payload = response?["payload"] as? [String: Any], response?["type"] as? String == "ok" { return payload }
    throw WebDAVFailure(response?["message"] as? String ?? "sync.errors.operation")
  }
  private func remoteVersionConfig(location: String) -> [String: Any]? {
    guard let app = LocalVaultUnlock.request(["type":"app_settings_get"]), app["vault_exists"] as? Bool == true,
          app["warning"] as? String == "", let stored = app["settings"] as? [String: Any],
          var config = stored["webdav"] as? [String: Any], config["location"] as? String == location,
          config["automatic"] as? Bool == true,
          let policy = LocalVaultUnlock.request(["type":"sync_policy_get","location":location])?["policy"] as? [String: [String: Bool]],
          policy["vault"]?["download"] == true else { return nil }
    config["_sync_policy"] = policy
    config["_remote_version_only"] = true
    config["_transfer_generation"] = generation
    return config
  }
  private func transferAllowed(_ config: [String: Any]) -> Bool {
    if config["_remote_version_only"] as? Bool == true {
      guard let location = config["location"] as? String,
            let current = remoteVersionConfig(location:location) else { return false }
      return current["root"] as? String == config["root"] as? String &&
        current["username"] as? String == config["username"] as? String
    }
    if config["_compatibility_only"] as? Bool == true {
      guard let location = config["location"] as? String,
            let access = try? compatibilityAccess(), let webdav = access["webdav"] as? [String: Any] else { return false }
      return webdav["location"] as? String == location
    }
    if config["_bootstrap_read_only"] as? Bool == true {
      guard let status = LocalVaultUnlock.request(["type":"status"]) else { return false }
      return status["vault_exists"] as? Bool == false && status["unlocked"] as? Bool != true
    }
    return unlocked()
  }
  private func authorize() throws {
    guard LocalVaultUnlock.request(["type":"sync_control_authorize"]) != nil else { throw WebDAVFailure("sync.errors.authentication") }
  }
  private func settings() -> [String: Any]? { AppPreferences.settings()["webdav"] as? [String: Any] }
  private func keyQuery(_ account: String) -> [String: Any] {
    [kSecClass as String:kSecClassGenericPassword, kSecAttrService as String:service,
     kSecAttrAccount as String:account, kSecUseDataProtectionKeychain as String:false]
  }
  func forgetPasswords() throws {
    let query: [String:Any] = [kSecClass as String:kSecClassGenericPassword,
      kSecAttrService as String:service,kSecUseDataProtectionKeychain as String:false]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { throw WebDAVFailure("sync.errors.keychain") }
  }
  private func password(_ location: String) throws -> String {
    var query = keyQuery(location)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    let context = LAContext(); context.interactionNotAllowed = true
    query[kSecUseAuthenticationContext as String] = context
    var item: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
          let data = item as? Data, let value = String(data: data, encoding: .utf8), !value.isEmpty else {
      throw WebDAVFailure("sync.errors.passwordMissing")
    }
    return value
  }
  private func savePassword(_ value: String, location: String) throws {
    let query = keyQuery(location)
    let update = [kSecValueData as String:Data(value.utf8)]
    let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
    if status == errSecSuccess { return }
    guard status == errSecItemNotFound else { throw WebDAVFailure("sync.errors.keychain") }
    var add = query
    add[kSecValueData as String] = Data(value.utf8)
    add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { throw WebDAVFailure("sync.errors.keychain") }
  }
  private func hash(_ data: Data) -> String { SHA256.hash(data: data).map { String(format:"%02x", $0) }.joined() }
  private func normalized(_ args: [String: Any]) throws -> [String: Any] {
    let input = args["server_url"] as? String ?? ""
    guard input.rangeOfCharacter(from:.controlCharacters) == nil,
          var parts = URLComponents(string: input.trimmingCharacters(in:.whitespacesAndNewlines)),
          parts.scheme?.lowercased() == "https", let host = parts.host, !host.isEmpty,
          parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
          !parts.path.contains("\\"), !parts.path.split(separator:"/").contains(where: { $0 == "." || $0 == ".." }) else {
      throw WebDAVFailure("sync.errors.address")
    }
    if let rawPort = args["port"] as? String, !rawPort.isEmpty {
      guard let port = Int(rawPort), (1...65535).contains(port) else { throw WebDAVFailure("sync.errors.port") }
      if let existing = parts.port, existing != port { throw WebDAVFailure("sync.errors.portConflict") }
      parts.port = port
    }
    if let port = parts.port, !(1...65535).contains(port) { throw WebDAVFailure("sync.errors.port") }
    let username = (args["username"] as? String ?? "").trimmingCharacters(in:.whitespacesAndNewlines)
    guard !username.isEmpty, username.utf8.count <= 1024, !username.contains(":"),
          username.rangeOfCharacter(from:.controlCharacters) == nil else { throw WebDAVFailure("sync.errors.username") }
    guard let interval = args["interval_seconds"] as? Int, (60...3600).contains(interval) else {
      throw WebDAVFailure("sync.errors.interval")
    }
    let dailyHistoryCount: Int
    if let value = args["daily_history_count"] {
      guard let count = value as? Int, (3...99).contains(count) else { throw WebDAVFailure("sync.errors.dailyHistoryCount") }
      dailyHistoryCount = count
    } else { dailyHistoryCount = 5 }
    parts.scheme = "https"; parts.host = host.lowercased()
    if !parts.percentEncodedPath.hasSuffix("/") { parts.percentEncodedPath += "/" }
    guard let server = parts.url?.absoluteString, server.utf8.count <= 4096 else { throw WebDAVFailure("sync.errors.address") }
    let directory = args["directory"] as? String ?? ""
    let segments = directory.split(separator:"/", omittingEmptySubsequences:true)
    guard directory.utf8.count <= 2048, !directory.contains("\\"),
          directory.rangeOfCharacter(from:.controlCharacters) == nil,
          !segments.contains(where: { $0 == "." || $0 == ".." }) else { throw WebDAVFailure("sync.errors.directoryPath") }
    let relative = segments.joined(separator:"/")
    if !relative.isEmpty {
      // 只编码新目录，保留服务器入口中已经存在的百分号编码（例如账号路径）。
      var suffix = URLComponents(); suffix.path = relative + "/"
      parts.percentEncodedPath += suffix.percentEncodedPath
    }
    guard let root = parts.url?.absoluteString, root.utf8.count <= 4096 else { throw WebDAVFailure("sync.errors.address") }
    let rawProvider = args["provider"] as? String ?? ""
    let provider = rawProvider.isEmpty ? "custom" : rawProvider
    guard ["custom","nutstore","nextcloud","owncloud"].contains(provider) else { throw WebDAVFailure("sync.errors.configuration") }
    let identity = try JSONSerialization.data(withJSONObject:[root,username], options:[.sortedKeys])
    return ["root":root,"username":username,"location":hash(identity),
            "provider":provider,"server_url":server,"directory":relative,
            "automatic":args["automatic"] as? Bool ?? true,"interval_seconds":interval,
            "daily_history_count":dailyHistoryCount]
  }
  private func saveSettings(_ value: Any) throws {
    guard let payload = LocalVaultUnlock.request(["type":"app_settings_get"]),
          (payload["warning"] as? String ?? "").isEmpty,
          var current = payload["settings"] as? [String:Any] else { throw WebDAVFailure("sync.errors.settingsRead") }
    current["webdav"] = value
    let body = try JSONSerialization.data(withJSONObject:["type":"app_settings_set","settings":current])
    guard let json = String(data:body,encoding:.utf8),
          let response = credpivotAgentRequestJsonString(json).data(using:.utf8),
          let result = try JSONSerialization.jsonObject(with:response) as? [String:Any] else { throw WebDAVFailure("sync.errors.settingsWrite") }
    guard result["type"] as? String == "ok" else {
      switch result["code"] as? String {
      case "auth_required": throw WebDAVFailure("sync.errors.authentication")
      case "locked": throw WebDAVFailure("sync.errors.locked")
      case "bad_settings": throw WebDAVFailure("sync.errors.settingsInvalid")
      default: throw WebDAVFailure("sync.errors.settingsWrite")
      }
    }
  }
  @discardableResult private func authorizePublish(_ config: [String: Any]) throws -> Bool {
    guard let head = config["_publish_head"] as? [String: Any] else { return false }
    let body = try JSONSerialization.data(withJSONObject:["type":"sync_publish_authorize","location":config["location"] ?? "","head":head])
    guard let text = String(data:body,encoding:.utf8),
          let data = credpivotAgentRequestJsonString(text).data(using:.utf8),
          let response = try JSONSerialization.jsonObject(with:data) as? [String:Any] else { throw WebDAVFailure("sync.errors.operation") }
    if response["type"] as? String == "ok" {
      return (response["payload"] as? [String: Any])?["preserve_previous"] as? Bool ?? false
    }
    if response["code"] as? String == "locked" { throw WebDAVFailure("sync.errors.locked") }
    let key = response["message"] as? String ?? ""
    guard ["sync.errors.localControlChanged","sync.errors.localChanged"].contains(key) else { throw WebDAVFailure("sync.errors.operation") }
    throw WebDAVFailure(key)
  }
  private func scopePolicy(_ config: [String: Any]) throws -> [String: [String: Bool]] {
    let raw: Any?
    if let draft = config["_sync_policy"] { raw = draft }
    else { raw = LocalVaultUnlock.request(["type":"sync_policy_get", "location":config["location"] ?? ""])?["policy"] }
    guard let policy = raw as? [String: [String: Bool]], policy.count == 4,
          ["vault", "browser", "macos", "android"].allSatisfy({ key in
            guard let value = policy[key], value.count == 2, let down = value["download"], let up = value["upload"] else { return false }
            return !up || down
          }) else { throw WebDAVFailure("sync.policy.invalid") }
    return policy
  }
  private func scopeAllowed(_ config: [String: Any], writing: Bool) throws -> Bool {
    let scope = config["_sync_scope"] as? String ?? "vault"
    if scope == "template" { return true }
    let policy = try scopePolicy(config), direction = writing ? "upload" : "download"
    if scope == "connection" { return !writing || policy.values.contains { $0[direction] == true } }
    return policy[scope]?[direction] == true
  }
  private func requireScope(_ config: [String: Any], method: String) throws {
    let writing = !["GET", "HEAD", "PROPFIND"].contains(method) && (config["_lock_release"] as? Bool) != true
    guard try scopeAllowed(config,writing:writing) else { throw WebDAVFailure("sync.policy.disabled") }
  }

  private func request(_ config: [String: Any], _ path: String, method: String = "GET", data: Data? = nil,
                       headers: [String: String] = [:], limit: Int = 64 * 1024 * 1024,
                       bodyFile: SyncCiphertextFile? = nil, outputFile: SyncCiphertextFile? = nil, digest: Bool = false,
                       listingPage: URL? = nil, lockCommit: Bool = false,
                       allowDirectoryCreation: Bool = false) async throws -> WebDAVTransfer.Reply {
    let compatibilityOnly = config["_compatibility_only"] as? Bool == true
    let remoteVersionOnly = config["_remote_version_only"] as? Bool == true
    let prepared: (request: URLRequest, location: String)
    do {
      if remoteVersionOnly, method != "GET" || path != "head.json" || listingPage != nil {
        throw WebDAVFailure("sync.errors.operation")
      }
      guard transferAllowed(config) else { throw WebDAVFailure("sync.errors.locked") }
      try requireScope(config,method:method)
      if (compatibilityOnly || config["_bootstrap_read_only"] as? Bool == true), method != "GET" { throw WebDAVFailure("sync.errors.operation") }
      guard config["_transfer_generation"] as? Int == generation else { throw WebDAVFailure(cancellationKey) }
      try authorizePublish(config)
      guard let root = config["root"] as? String, let base = URL(string:root),
            let location = config["location"] as? String, let username = config["username"] as? String else {
        throw WebDAVFailure("sync.errors.configuration")
      }
      let lockProtocol = config["_lock_protocol"] as? Bool == true && path.hasPrefix("locks/")
      let lockedPublish = config["_nutstore_locked_publish"] as? Bool == true
      // 显式重新接入可补建目录；MKCOL 不覆盖已有内容，也不授予保险库发布权限。
      let creatingNutstoreDirectory = allowDirectoryCreation && method == "MKCOL" &&
        config["_sync_scope"] as? String == "connection" && WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore
      if !["GET", "HEAD", "PROPFIND"].contains(method), !lockProtocol, !lockedPublish,
         !creatingNutstoreDirectory, !ignoresWritePause(config), blockedWrites.contains(location), config["_manual_probe"] as? Bool != true {
        throw WebDAVFailure("sync.errors.probeMatchConcurrent", stage:"matchConcurrent")
      }
      rateLimits = rateLimits.filter { $0.value > Date() }
      if let until = rateLimits[location] {
        throw WebDAVFailure("sync.errors.rateLimited", retryAfter:max(1,Int(ceil(until.timeIntervalSinceNow))), status:429)
      }
      guard !path.split(separator:"/").contains(where: { $0 == "." || $0 == ".." }),
            !path.contains(":"), !path.hasPrefix("/"), !path.contains("\\"),
            let url = path.isEmpty ? base : URL(string:path, relativeTo:base)?.absoluteURL,
            url.scheme == base.scheme, url.host == base.host, url.port == base.port,
            (url.path == base.path || url.path.hasPrefix(base.path.hasSuffix("/") ? base.path : base.path + "/")),
            url.query == nil, url.fragment == nil else {
        throw WebDAVFailure("sync.errors.requestPath")
      }
      var target = url
      if let page = listingPage {
        // 分页链接只能改变当前集合的查询参数，绝不向其他目录或主机转发认证信息。
        guard method == "PROPFIND", headers["Depth"] == "1", page.scheme?.lowercased() == url.scheme?.lowercased(),
              page.host?.lowercased() == url.host?.lowercased(), (page.port ?? 443) == (url.port ?? 443), page.path == url.path,
              page.user == nil, page.password == nil, page.fragment == nil,
              page.absoluteString.utf8.count <= 8192 else { throw WebDAVFailure("sync.cleanup.incomplete") }
        target = page
      }
      var request = URLRequest(url:target, cachePolicy:.reloadIgnoringLocalCacheData, timeoutInterval:45)
      if method == "PUT" { recordProbe(config,path:path,pending:true) }
      request.httpMethod = method; request.httpBody = data
      let secret: String
      if let draft = config["_password"] as? String { secret = draft }
      else { secret = try password(location) }
      request.setValue("Basic " + Data("\(username):\(secret)".utf8).base64EncodedString(), forHTTPHeaderField:"Authorization")
      request.setValue("CredPivot/1", forHTTPHeaderField:"User-Agent")
      request.setValue("application/octet-stream", forHTTPHeaderField:"Content-Type")
      for (key,value) in headers { request.setValue(value, forHTTPHeaderField:key) }
      prepared = (request, location)
    } catch {
      if lockCommit { throw WebDAVHeadNotSent(key: (error as? WebDAVFailure)?.key ?? "sync.errors.operation") }
      throw error
    }
    let request = prepared.request, location = prepared.location
    let id = UUID(), currentGeneration = generation
    let context = (config["_cleanup_meter"] as? Int).map { ($0,CleanupHTTPRole.webDAV(method:method,path:path)) }
    let transfer = WebDAVTransfer(limit:limit,cleanupContext:context,outputPath:outputFile?.path,hashBody:digest); transfers[id] = transfer
    defer { transfers.removeValue(forKey:id) }
    let reply: WebDAVTransfer.Reply
    do { reply = try await transfer.run(request,lockCommit:lockCommit,uploadFile:bodyFile) }
    catch let error as WebDAVHeadNotSent { throw error }
    catch {
      // 主动取消产生的 URLSession 错误也要保留取消原因，不能误判为可重试的断网。
      guard transferAllowed(config) else { throw WebDAVFailure("sync.errors.locked") }
      guard currentGeneration == generation else { throw WebDAVFailure(cancellationKey) }
      if let failure = error as? SyncHTTPTransfer.Failure { throw WebDAVFailure(failure.rawValue) }
      throw error
    }
    guard transferAllowed(config) else { throw WebDAVFailure("sync.errors.locked") }
    guard currentGeneration == generation else { throw WebDAVFailure(cancellationKey) }
    try authorizePublish(config)
    if !compatibilityOnly, !remoteVersionOnly, (method == "GET" || method == "DELETE") && reply.response.statusCode == 404 { recordProbe(config,path:path,pending:false) }
    switch reply.response.statusCode {
    case 401: throw WebDAVFailure("sync.errors.unauthorized", status:401)
    case 403: throw WebDAVFailure("sync.errors.forbidden", status:403)
    case 429:
      let raw = reply.response.value(forHTTPHeaderField:"Retry-After") ?? ""
      var seconds = Int(raw) ?? 120
      if Int(raw) == nil {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier:"en_US_POSIX"); formatter.timeZone = TimeZone(secondsFromGMT:0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        if let date = formatter.date(from:raw) { seconds = Int(max(0,date.timeIntervalSinceNow)) }
      }
      let delay = max(60,min(86400,seconds))
      // 清理、手动操作和自动同步共享同一连接的退避，锁定/取消不能绕过服务端限流。
      let until = max(rateLimits[location] ?? .distantPast, Date().addingTimeInterval(TimeInterval(delay)))
      rateLimits[location] = until
      throw WebDAVFailure("sync.errors.rateLimited", retryAfter:max(1,Int(ceil(until.timeIntervalSinceNow))), status:429)
    case 507 where !["GET", "HEAD", "PROPFIND"].contains(method):
      throw WebDAVFailure("sync.storage.providerFull", status:507)
    case 501 where method == "PROPFIND" && headers["Depth"] == "0": return reply
    case 500...599: throw WebDAVFailure("sync.errors.server", status:reply.response.statusCode)
    case 300...303, 305...399: throw WebDAVFailure("sync.errors.redirect", status:reply.response.statusCode)
    default: return reply
    }
  }
  private func validatedETag(_ value: String?) throws -> String {
    guard let value = value, !value.isEmpty else { throw WebDAVFailure("sync.errors.etagMissing") }
    guard !value.uppercased().hasPrefix("W/") else { throw WebDAVFailure("sync.errors.etagWeak") }
    let quoted = value.hasPrefix("\"") && value.hasSuffix("\"") && value.count >= 2
    let opaque = quoted ? String(value.dropFirst().dropLast()) : value
    guard value.utf8.count <= 1024, opaque.utf8.allSatisfy({ $0 == 0x21 || (0x23...0x7E).contains($0) }) else {
      throw WebDAVFailure("sync.errors.etagFormat")
    }
    // 部分 DAV 服务返回不带引号的版本号。原样回传；能否保护更新由写入探测确认。
    return value
  }
  private func etag(_ reply: WebDAVTransfer.Reply) throws -> String {
    try validatedETag(reply.response.value(forHTTPHeaderField:"ETag"))
  }
  private func directory(_ config: [String: Any], _ path: String, create: Bool = true, allowMissing: Bool = false,
                         allowDirectoryCreation: Bool = false) async throws {
    let reply = try await request(config,path,method:"PROPFIND",
      data:Data("<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/></d:prop></d:propfind>".utf8),
      headers:["Depth":"0","Content-Type":"application/xml"],limit:256 * 1024)
    if reply.response.statusCode == 404, allowMissing { return }
    if reply.response.statusCode == 404, create {
      let created = try await request(config,path,method:"MKCOL",limit:256 * 1024,
                                      allowDirectoryCreation:allowDirectoryCreation)
      if created.response.statusCode == 201 { return }
      // 另一台设备可能刚创建了同一目录，重新读取确认。
      if created.response.statusCode == 405 ||
          (created.response.statusCode == 409 && path == pendingDeleteDirectory + "/") {
        try await directory(config,path,create:false); return
      }
      throw WebDAVFailure("sync.errors.directory")
    }
    guard let target = reply.response.url else { throw WebDAVFailure("sync.errors.directory") }
    let parser = XMLParser(data:reply.data), delegate = WebDAVCollection(expected:target)
    parser.shouldProcessNamespaces = true; parser.shouldResolveExternalEntities = false; parser.delegate = delegate
    guard reply.response.statusCode == 207, parser.parse(), delegate.collection else { throw WebDAVFailure("sync.errors.directory") }
  }
  private func moveWithoutOverwrite(_ config: [String: Any], source: String, destination: String,
                                    lockCommit: Bool = false) async throws -> WebDAVTransfer.Reply {
    let components = destination.split(separator:"/",omittingEmptySubsequences:false)
    guard let root = config["root"] as? String, let base = URL(string:root),
          let target = URL(string:destination,relativeTo:base)?.absoluteURL,
          target.scheme == base.scheme, target.host == base.host, target.port == base.port,
          target.path.hasPrefix(base.path), target.query == nil, target.fragment == nil,
          !destination.contains(":"), !destination.contains("\\"),
          components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }),
          components.count == 1 || (components.count == 2 && components[0] == pendingDeleteDirectory) else {
      if lockCommit { throw WebDAVHeadNotSent(key:"sync.errors.requestPath") }
      throw WebDAVFailure("sync.errors.requestPath")
    }
    return try await request(config,source,method:"MOVE",headers:["Destination":target.absoluteString,"Overwrite":"F"],
                             limit:256 * 1024,lockCommit:lockCommit)
  }
  private func testCleanupRequest(_ config: [String: Any], _ path: String, phase: UInt32, method: String = "PROPFIND",
                                  data: Data? = nil, headers: [String: String] = [:], limit: Int = 256 * 1024) async throws -> WebDAVTransfer.Reply {
    let gate = path == "initial-gate/"
    do {
      let reply = try await request(config,path,method:method,data:data,headers:headers,limit:limit)
      CredPivotRustFFI.logWebDAVCleanup(phase,status:reply.response.statusCode,gate:gate)
      return reply
    } catch {
      CredPivotRustFFI.logWebDAVCleanup(phase,status:(error as? WebDAVFailure)?.status ?? 0,reason:4,gate:gate)
      throw error
    }
  }
  private func rejectTestCleanup(_ phase: UInt32, reason: UInt32, status: Int = 0, gate: Bool = false) -> Bool {
    CredPivotRustFFI.logWebDAVCleanup(phase,status:status,reason:reason,gate:gate)
    return false
  }
  /// 只用于本次随机测试目录；集合 DELETE 有递归语义，删除前必须验证确实为空。
  private func removeEmptyTestCollection(_ config: [String: Any], _ path: String) async throws -> Bool {
    let gate = path == "initial-gate/"
    guard let name = config["_test_directory"] as? String, testDirectoryPath(name),
          path.isEmpty || gate,
          let root = URL(string:config["root"] as? String ?? ""), root.lastPathComponent == (name as NSString).lastPathComponent,
          let target = path.isEmpty ? root : URL(string:path,relativeTo:root)?.absoluteURL else { return rejectTestCleanup(9,reason:6,gate:gate) }
    let reply = try await testCleanupRequest(config,path,phase:9,
      data:Data("<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/></d:prop></d:propfind>".utf8),
      headers:["Depth":"1","Content-Type":"application/xml"])
    if reply.response.statusCode == 404 { return true }
    guard reply.response.statusCode == 207 else { return rejectTestCleanup(9,reason:1,status:reply.response.statusCode,gate:gate) }
    guard !(reply.response.value(forHTTPHeaderField:"Link") ?? "").lowercased().contains("next") else { return rejectTestCleanup(9,reason:7,gate:gate) }
    let parser = XMLParser(data:reply.data), listing = WebDAVListing()
    parser.shouldProcessNamespaces = true; parser.shouldResolveExternalEntities = false; parser.delegate = listing
    guard parser.parse() else { return rejectTestCleanup(9,reason:2,gate:gate) }
    guard listing.valid else { return rejectTestCleanup(9,reason:12,gate:gate) }
    guard listing.entries.count == 1 else { return rejectTestCleanup(9,reason:listing.entries.isEmpty ? 11 : 9,gate:gate) }
    guard let entry = listing.entries.first, entry.collection,
          let observed = URL(string:entry.href,relativeTo:target)?.absoluteURL,
          observed.scheme == target.scheme, observed.host == target.host, (observed.port ?? 443) == (target.port ?? 443),
          observed.query == nil, observed.fragment == nil, observed.user == nil, observed.password == nil,
          observed.path == target.path || observed.path + "/" == target.path || observed.path == target.path + "/" else { return rejectTestCleanup(9,reason:3,gate:gate) }
    let deleted = try await testCleanupRequest(config,path,phase:10,method:"DELETE",limit:1024)
    guard [200,204,404].contains(deleted.response.statusCode) else { return rejectTestCleanup(10,reason:1,status:deleted.response.statusCode,gate:gate) }
    let missing = try await testCleanupRequest(config,path,phase:11,headers:["Depth":"0"])
    guard missing.response.statusCode == 404 else { return rejectTestCleanup(11,reason:1,status:missing.response.statusCode,gate:gate) }
    return true
  }

  private func cleanupTestDirectory(_ config: [String: Any], _ name: String) async throws -> Bool {
    guard testDirectoryPath(name), let root = URL(string:config["root"] as? String ?? ""),
          let target = URL(string:name + "/",relativeTo:root)?.absoluteURL else { return rejectTestCleanup(6,reason:6) }
    var scratch = config
    scratch["root"] = target.absoluteString; scratch["_test_directory"] = name
    let reply = try await testCleanupRequest(scratch,"",phase:6,
      data:Data("<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/></d:prop></d:propfind>".utf8),
      headers:["Depth":"1","Content-Type":"application/xml"])
    if reply.response.statusCode == 404 { return true }
    guard reply.response.statusCode == 207 else { return rejectTestCleanup(6,reason:1,status:reply.response.statusCode) }
    guard !(reply.response.value(forHTTPHeaderField:"Link") ?? "").lowercased().contains("next") else { return rejectTestCleanup(6,reason:7) }
    let parser = XMLParser(data:reply.data), listing = WebDAVListing()
    parser.shouldProcessNamespaces = true; parser.shouldResolveExternalEntities = false; parser.delegate = listing
    guard parser.parse() else { return rejectTestCleanup(6,reason:2) }
    guard listing.valid else { return rejectTestCleanup(6,reason:12) }
    let allowed = ["probe","create-slot","move-a","move-b","move-target-a","move-target-b"]
    var files = Set<String>(), foundRoot = false, foundGate = false
    for entry in listing.entries {
      guard let url = URL(string:entry.href,relativeTo:target)?.absoluteURL,
            url.scheme == target.scheme, url.host == target.host, (url.port ?? 443) == (target.port ?? 443),
            url.query == nil, url.fragment == nil, url.user == nil, url.password == nil else { return rejectTestCleanup(7,reason:3) }
      if url.path == target.path || url.path + "/" == target.path || url.path == target.path + "/" {
        guard entry.collection, !foundRoot else { return rejectTestCleanup(7,reason:10) }; foundRoot = true
      } else if let file = allowed.first(where: { target.appendingPathComponent($0).path == url.path }) {
        guard !entry.collection, files.insert(file).inserted else { return rejectTestCleanup(7,reason:10) }
      } else if url.path == target.appendingPathComponent("initial-gate").path || url.path == target.appendingPathComponent("initial-gate").path + "/" {
        guard entry.collection, !foundGate else { return rejectTestCleanup(7,reason:10,gate:true) }; foundGate = true
      } else { return rejectTestCleanup(7,reason:8) } // 有未知内容就保留，不递归删除整个目录。
    }
    guard foundRoot else { return rejectTestCleanup(7,reason:11) }
    for file in files {
      let deleted = try await testCleanupRequest(scratch,file,phase:8,method:"DELETE",limit:1024)
      guard [200,204,404].contains(deleted.response.statusCode) else { return rejectTestCleanup(8,reason:1,status:deleted.response.statusCode) }
    }
    if foundGate {
      guard try await removeEmptyTestCollection(scratch,"initial-gate/") else { return false }
    }
    return try await removeEmptyTestCollection(scratch,"")
  }

  private func ensureTargetDirectory(_ config: [String: Any], allowDirectoryCreation: Bool = false) async throws {
    guard let server = config["server_url"] as? String, !server.isEmpty,
          let root = config["root"] as? String else { throw WebDAVFailure("sync.errors.configuration") }
    var parent = config
    parent["root"] = server
    // 服务器入口必须存在；仅逐级创建用户指定的相对目录，不猜测 /dav 等服务路径。
    try await directory(parent,"",create:false)
    guard let target = URL(string:root), let base = URL(string:server),
          target.path.hasPrefix(base.path) else { throw WebDAVFailure("sync.errors.directoryPath") }
    var prefix = ""
    for segment in target.path.dropFirst(base.path.count).split(separator:"/") {
      var component = CharacterSet.urlPathAllowed
      component.remove(charactersIn:"/%?#:")
      guard let encoded = String(segment).addingPercentEncoding(withAllowedCharacters:component) else { throw WebDAVFailure("sync.errors.directoryPath") }
      prefix += encoded + "/"
      try await directory(parent,prefix,allowDirectoryCreation:allowDirectoryCreation)
    }
  }

  private func probe(_ config: [String: Any], onCheck: (([String: Any]) -> Void)? = nil) async throws -> WriteCapabilities {
    let policy = WebDAVProviderPolicy(config)
    func checked(_ key: String, _ statuses: [Int] = [], passed: Bool = true, skipped: Bool = false) {
      onCheck?(["key":key,"passed":passed,"statuses":statuses,"skipped":skipped])
    }
    guard let location = config["location"] as? String, config["root"] is String else {
      throw WebDAVFailure("sync.errors.configuration")
    }
    let nutstore = ignoresWritePause(config)
    if !nutstore, blockedWrites.contains(location), config["_manual_probe"] as? Bool != true {
      throw WebDAVFailure("sync.errors.probeMatchConcurrent", stage:"matchConcurrent")
    }
    var unsafeWrites = false
    // 先清理本次探测目录，再暂停这条连接的后续写入。坚果云不记录这条标记。
    defer { if unsafeWrites, !nutstore { setWritesBlocked(true,location:location) } }
    try await ensureTargetDirectory(config)
    checked("directory")
    try await directory(config,testDirectoryRoot + "/")
    let testDirectory = testDirectoryRoot + "/.credpivot-test-" + UUID().uuidString.lowercased()
    let prior = try await request(config,testDirectory + "/",method:"PROPFIND",headers:["Depth":"0"],limit:256 * 1024)
    guard prior.response.statusCode == 404 else { throw WebDAVFailure("sync.errors.probeDirectory", stage:"testDirectory", status:prior.response.statusCode) }
    let made = try await request(config,testDirectory + "/",method:"MKCOL",limit:1024)
    guard made.response.statusCode == 201 else { throw WebDAVFailure("sync.errors.probeDirectory", stage:"testDirectory", status:made.response.statusCode) }
    recordProbe(config,path:testDirectory,pending:true)
    let original = config
    var scratch = config
    guard let root = URL(string:config["root"] as? String ?? ""),
          let target = URL(string:testDirectory + "/",relativeTo:root)?.absoluteURL else { throw WebDAVFailure("sync.errors.configuration") }
    scratch["root"] = target.absoluteString; scratch["_test_directory"] = testDirectory
    var outerStage = "testDirectory"
    do {
      let config = scratch
      try await directory(config,"",create:false)
      checked("testDirectory")
      let path = "probe"
      let first = Data(("credpivot-probe-one-" + UUID().uuidString).utf8)
      let second = Data(("credpivot-probe-two-" + UUID().uuidString).utf8)
      var stage = "create"
      var createOnly = false
      do {
        let create = try await request(config,path,method:"PUT",data:first,limit:1024)
        guard [200,201,204].contains(create.response.statusCode) else {
          throw WebDAVFailure("sync.errors.probeCreate", status:create.response.statusCode)
        }
        let created = try await request(config,path,limit:1024)
        guard created.response.statusCode == 200, created.data == first else { throw WebDAVFailure("sync.errors.probeReadback", status:created.response.statusCode) }
        checked("readWrite",[create.response.statusCode,created.response.statusCode])
        stage = "createCondition"
        if policy == .nutstore {
          // 坚果云使用禁止覆盖的 MOVE 发布共享提交。
          checked("nutstoreCreateSkipped",passed:false,skipped:true)
        } else {
          do {
            let duplicate = try await request(config,path,method:"PUT",data:second,headers:["If-None-Match":"*"],limit:1024)
            let observed = try await request(config,path,limit:1024)
            createOnly = duplicate.response.statusCode == 412
            let ignored = [200,201,204].contains(duplicate.response.statusCode)
            let unsupported = [400,405,501].contains(duplicate.response.statusCode)
            guard observed.response.statusCode == 200,
                  (createOnly && observed.data == first) || (ignored && observed.data == second) || (unsupported && observed.data == first) else {
              throw WebDAVFailure("sync.errors.probeCreateCondition", status:duplicate.response.statusCode)
            }
            if createOnly {
              let slot = "create-slot"
              async let firstWrite = request(config,slot,method:"PUT",data:first,headers:["If-None-Match":"*"],limit:1024)
              async let secondWrite = request(config,slot,method:"PUT",data:second,headers:["If-None-Match":"*"],limit:1024)
              let (a,b) = try await (firstWrite,secondWrite)
              let aWon = [200,201,204].contains(a.response.statusCode) && b.response.statusCode == 412
              let bWon = [200,201,204].contains(b.response.statusCode) && a.response.statusCode == 412
              let winner = try await request(config,slot,limit:1024)
              createOnly = (aWon || bWon) && winner.response.statusCode == 200 && winner.data == (aWon ? first : second)
            }
            checked("createCondition",[duplicate.response.statusCode],passed:createOnly)
          } catch let error as WebDAVFailure where error.status == 501 {
            // 拒绝此条件头的服务改用禁止覆盖的 MOVE。
            createOnly = false
            checked("createCondition",[501],passed:false)
          }
        }
        // If-None-Match 可能被忽略并写入第二份内容；重置随机探针后再独立检查 If-Match。
        stage = "readback"
        let reset = try await request(config,path,method:"PUT",data:first,limit:1024)
        let old = try await request(config,path,limit:1024)
        guard [200,201,204].contains(reset.response.statusCode), old.response.statusCode == 200, old.data == first else {
          throw WebDAVFailure("sync.errors.probeReadback", status:old.response.statusCode)
        }
        let tag = try etag(old)
        checked("readback",[old.response.statusCode])
        stage = "matchWrong"
        let invalid = "credpivot-invalid-" + UUID().uuidString
        let wrongTag = tag.hasPrefix("\"") ? "\"\(invalid)\"" : invalid
        let wrong = try await request(config,path,method:"PUT",data:second,headers:["If-Match":wrongTag],limit:1024)
        let unchanged = try await request(config,path,limit:1024)
        guard wrong.response.statusCode == 412, unchanged.response.statusCode == 200,
              unchanged.data == first, try etag(unchanged) == tag else {
          throw WebDAVFailure("sync.errors.probeMatchWrong", status:wrong.response.statusCode)
        }
        checked("matchWrong",[wrong.response.statusCode])
        stage = "matchUpdate"
        let update = try await request(config,path,method:"PUT",data:second,headers:["If-Match":tag],limit:1024)
        guard [200,201,204].contains(update.response.statusCode) else {
          throw WebDAVFailure("sync.errors.probeMatchUpdate", status:update.response.statusCode)
        }
        let updated = try await request(config,path,limit:1024)
        guard updated.response.statusCode == 200, updated.data == second, try etag(updated) != tag else {
          throw WebDAVFailure("sync.errors.probeReadback", status:updated.response.statusCode)
        }
        checked("matchUpdate",[update.response.statusCode])
        stage = "matchStale"
        let stale = try await request(config,path,method:"PUT",data:first,headers:["If-Match":tag],limit:1024)
        let final = try await request(config,path,limit:1024)
        guard stale.response.statusCode == 412, final.response.statusCode == 200,
              final.data == second, try etag(final) == etag(updated) else {
          throw WebDAVFailure("sync.errors.probeMatchStale", status:stale.response.statusCode)
        }
        checked("matchStale",[stale.response.statusCode])
        stage = "matchConcurrent"
        let concurrentTag = try etag(final), third = Data(("credpivot-probe-three-" + UUID().uuidString).utf8)
        async let one = timedProbeWrite(config,path,body:first,tag:concurrentTag)
        async let two = timedProbeWrite(config,path,body:third,tag:concurrentTag)
        let (a,b) = await (one,two)
        let success = [200,201,204]
        let aWon = success.contains(a.status), bWon = success.contains(b.status)
        var readbackStatus = 0, matched = false, passed = false
        defer {
          CredPivotRustFFI.logWebDAVConcurrentProbe(a.status,b.status,a.elapsed,b.elapsed,
            readbackStatus:readbackStatus,matched:matched,passed:passed)
        }
        if let failure = [a.failure,b.failure].compactMap({ $0 }).first(where: { $0.status == 429 }) ?? a.failure ?? b.failure {
          throw failure
        }
        unsafeWrites = aWon == bWon || (aWon ? b.status : a.status) != 412
        let concurrent: WebDAVTransfer.Reply
        do { concurrent = try await request(config,path,limit:1024) }
        catch let failure as WebDAVFailure { readbackStatus = failure.status ?? 0; throw failure }
        readbackStatus = concurrent.response.statusCode
        matched = aWon != bWon && readbackStatus == 200 && concurrent.data == (aWon ? first : third)
        unsafeWrites = unsafeWrites || !matched
        passed = !unsafeWrites
        guard passed else {
          throw WebDAVFailure("sync.errors.probeMatchConcurrent", statuses:[a.status,b.status])
        }
        checked("matchConcurrent",[a.status,b.status])
        stage = "cleanup"
        let deleted = try await testCleanupRequest(config,path,phase:8,method:"DELETE",limit:1024)
        guard [200,204,404].contains(deleted.response.statusCode) else { throw WebDAVFailure("sync.errors.probeCleanup") }
        let removed = try await testCleanupRequest(config,path,phase:12,method:"GET",limit:1024)
        guard removed.response.statusCode == 404 else { throw WebDAVFailure("sync.errors.probeCleanup", status:removed.response.statusCode) }
      } catch {
        _ = try? await request(config,path,method:"DELETE",limit:1024)
        if let failure = error as? WebDAVFailure {
          throw WebDAVFailure(failure.key, retryAfter:failure.retryAfter, stage:stage, status:failure.status, statuses:failure.statuses)
        }
        throw WebDAVFailure("sync.errors.network", stage:stage)
      }
      let initialCreation = createOnly ? "conditional" : "move"
      if !createOnly { try await probeInitialMove(config,onCheck:onCheck) }
      outerStage = "cleanup"
      guard try await cleanupTestDirectory(original,testDirectory) else { throw WebDAVFailure("sync.errors.probeCleanup", stage:"cleanup") }
      recordProbe(original,path:testDirectory,pending:false)
      checked("cleanup")
      guard config["_transfer_generation"] as? Int == generation else { throw WebDAVFailure(cancellationKey) }
      return (location:location, policy:policy, createOnly:createOnly, initialCreation:initialCreation)
    } catch {
      if (try? await cleanupTestDirectory(original,testDirectory)) == true { recordProbe(original,path:testDirectory,pending:false) }
      if let failure = error as? WebDAVFailure {
        throw WebDAVFailure(failure.key, retryAfter:failure.retryAfter, stage:failure.stage ?? outerStage, status:failure.status, statuses:failure.statuses)
      }
      throw WebDAVFailure("sync.errors.network", stage:outerStage)
    }
  }
  private func timedProbeWrite(_ config: [String: Any], _ path: String, body: Data, tag: String) async -> (status: Int, elapsed: UInt64, failure: WebDAVFailure?) {
    let started = ProcessInfo.processInfo.systemUptime
    func elapsed() -> UInt64 { UInt64((ProcessInfo.processInfo.systemUptime - started) * 1000) }
    do {
      let reply = try await request(config,path,method:"PUT",data:body,headers:["If-Match":tag],limit:1024)
      return (reply.response.statusCode, elapsed(), nil)
    } catch let failure as WebDAVFailure {
      return (failure.status ?? 0, elapsed(), failure)
    } catch { return (0, elapsed(), WebDAVFailure("sync.errors.network")) }
  }
  private func probeInitialMove(_ config: [String: Any], onCheck: (([String: Any]) -> Void)?) async throws {
    // 固定文件名只用于本次随机测试目录。
    guard let name = config["_test_directory"] as? String, testDirectoryPath(name) else { throw WebDAVFailure("sync.errors.probeDirectory") }
    let paths = ["move-a","move-b","move-target-a","move-target-b"]
    let first = Data(("credpivot-move-one-" + UUID().uuidString).utf8)
    let second = Data(("credpivot-move-two-" + UUID().uuidString).utf8)
    let policy = WebDAVProviderPolicy(config)
    var stage = "initialMoveCreate"
    do {
      try await uploadUnique(config,path:paths[0],data:first,limit:1024,createOnly:false)
      try await uploadUnique(config,path:paths[1],data:second,limit:1024,createOnly:false)
      let created = try await moveWithoutOverwrite(config,source:paths[0],destination:paths[2])
      let original = try await request(config,paths[2],limit:1024)
      let missing = try await request(config,paths[0],limit:1024)
      guard created.response.statusCode == 201, original.response.statusCode == 200,
            original.data == first, missing.response.statusCode == 404 else {
        throw WebDAVFailure("sync.errors.probeInitialMoveCreate", status:created.response.statusCode)
      }
      onCheck?(["key":"initialMoveCreate","passed":true,"statuses":[created.response.statusCode]])
      stage = "initialMove"
      let rejected = try await moveWithoutOverwrite(config,source:paths[1],destination:paths[2])
      let unchanged = try await request(config,paths[2],limit:1024)
      let retained = try await request(config,paths[1],limit:1024)
      guard policy.rejectsMoveOverwrite(rejected.response.statusCode), unchanged.response.statusCode == 200, unchanged.data == first,
            retained.response.statusCode == 200, retained.data == second else {
        throw WebDAVFailure("sync.errors.probeInitialMove", status:rejected.response.statusCode)
      }
      onCheck?(["key":"initialMove","passed":true,"statuses":[rejected.response.statusCode]])
      stage = "initialMoveConcurrent"
      try await uploadUnique(config,path:paths[0],data:first,limit:1024,createOnly:false)
      async let one = moveWithoutOverwrite(config,source:paths[0],destination:paths[3])
      async let two = moveWithoutOverwrite(config,source:paths[1],destination:paths[3])
      let (a,b) = try await (one,two)
      let aWon = a.response.statusCode == 201, bWon = b.response.statusCode == 201
      let visible = try await request(config,paths[3],limit:1024)
      let loser = try await request(config,aWon ? paths[1] : paths[0],limit:1024)
      let winner = try await request(config,aWon ? paths[0] : paths[1],limit:1024)
      guard aWon != bWon, policy.rejectsMoveOverwrite(aWon ? b.response.statusCode : a.response.statusCode),
            visible.response.statusCode == 200, visible.data == (aWon ? first : second),
            loser.response.statusCode == 200, loser.data == (aWon ? second : first), winner.response.statusCode == 404 else {
        throw WebDAVFailure("sync.errors.probeInitialMove", stage:"initialMoveConcurrent", statuses:[a.response.statusCode,b.response.statusCode])
      }
      onCheck?(["key":"initialMoveConcurrent","passed":true,"statuses":[a.response.statusCode,b.response.statusCode]])
      stage = "cleanup"
      for path in paths {
        let deleted = try await testCleanupRequest(config,path,phase:8,method:"DELETE",limit:1024)
        guard [200,204,404].contains(deleted.response.statusCode) else { throw WebDAVFailure("sync.errors.probeCleanup", stage:"cleanup", status:deleted.response.statusCode) }
        let removed = try await testCleanupRequest(config,path,phase:12,method:"GET",limit:1024)
        guard removed.response.statusCode == 404 else { throw WebDAVFailure("sync.errors.probeCleanup", stage:"cleanup", status:removed.response.statusCode) }
      }
    } catch {
      for path in paths { _ = try? await request(config,path,method:"DELETE",limit:1024) }
      if let failure = error as? WebDAVFailure {
        throw WebDAVFailure(failure.key, retryAfter:failure.retryAfter, stage:failure.stage ?? stage, status:failure.status, statuses:failure.statuses)
      }
      throw WebDAVFailure("sync.errors.network", stage:stage)
    }
  }
  private func validSnapshot(_ head: [String: Any]) throws -> String {
    guard head["format"] as? String == "credpivot-sync", let version = head["version"] as? Int else {
      throw WebDAVFailure("sync.errors.format")
    }
    if version > 4 { throw WebDAVFailure("sync.errors.clientUpgrade") }
    guard [1, 2, 3, 4].contains(version),
          let path = head["snapshot"] as? String,
          path.range(of:"^snapshots/credpivot_[A-Za-z0-9_-]+\\.ovb$", options:.regularExpression) != nil,
          path.count <= 180 else { throw WebDAVFailure("sync.errors.format") }
    return path
  }
  private typealias VaultCommit = (sequence: Int?, head: [String: Any], reply: WebDAVTransfer.Reply)
  private func commitToken(_ commit: VaultCommit) throws -> String {
    "\(commit.sequence.map { String($0) } ?? "legacy"):\(try etag(commit.reply))"
  }

  private func currentCommit(_ config: [String: Any]) async throws -> VaultCommit? {
    let reply = try await request(config,"head.json",limit:64 * 1024)
    if reply.response.statusCode == 404 { return nil }
    guard reply.response.statusCode == 200 else {
      throw WebDAVFailure("sync.errors.readRemoteHead", status:reply.response.statusCode)
    }
    guard let head = (try? JSONSerialization.jsonObject(with:reply.data)) as? [String: Any] else {
      throw WebDAVFailure("sync.errors.format")
    }
    _ = try validSnapshot(head)
    let sequence = (head["lineage"] as? [String: Any])?["sequence"] as? Int
    guard (head["lineage"] == nil || sequence.map({ (1...9_007_199_254_740_991).contains($0) }) == true),
          let revision = head["revision"] as? String, UUID(uuidString:revision) != nil else {
      throw WebDAVFailure("sync.errors.format")
    }
    return (sequence,head,reply)
  }

  private func read(_ config: [String: Any], knownETag: String?, headOnly: Bool = false) async throws -> [String: Any] {
    for attempt in 0..<3 {
      let bootstrap = config["_bootstrap_read_only"] as? Bool == true
      guard let current = try await currentCommit(config) else {
        if !bootstrap && config["_compatibility_only"] as? Bool != true {
          try await verifyEmptyVaultDirectory(config)
        }
        return ["empty":true,"location":config["location"] ?? ""]
      }
      let head = current.head, reply = current.reply
      let tag: String?
      let canUpload = try scopeAllowed(config,writing:true)
      if config["_compatibility_only"] as? Bool == true || bootstrap || !canUpload ||
         WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore || blockedWrites.contains(config["location"] as? String ?? "") {
        tag = try? commitToken(current)
      }
      else { tag = try commitToken(current) }
      if headOnly {
        var answer: [String:Any] = ["head_only":true,"head":head,"location":config["location"] ?? ""]
        if let tag { answer["etag"] = tag }
        return answer
      }
      if let tag, attempt == 0, knownETag == tag {
        return ["not_modified":true,"location":config["location"] ?? ""]
      }
      let file = try SyncCiphertextFile.begin(empty:bootstrap)
      var handedOff = false
      defer { if !handedOff { file.close() } }
      let snapshot = try await request(config,validSnapshot(head),limit:maxSnapshot,outputFile:file)
      if snapshot.response.statusCode == 404, attempt < 2 { continue }
      guard snapshot.response.statusCode == 200, let expected = head["sha256"] as? String,
            snapshot.digest == expected else { throw WebDAVFailure("sync.errors.integrity") }
      var value: [String: Any] = ["head":head,"remote_file":file.ticket,"remote_bytes":snapshot.bytes,"location":config["location"] ?? ""]
      if let tag { value["etag"] = tag }
      if bootstrap, let modified = reply.response.value(forHTTPHeaderField:"Last-Modified") { value["modified"] = modified }
      handedOff = true
      return value
    }
    throw WebDAVFailure("sync.errors.remoteChanged")
  }
  private func uploadUnique(_ config: [String: Any], path: String, data: Data?, limit: Int, createOnly: Bool,
                            file: SyncCiphertextFile? = nil) async throws {
    func matches(_ reply:WebDAVTransfer.Reply)->Bool {
      if let file { return reply.digest == file.digest && reply.bytes == file.bytes }
      return data.map { $0 == reply.data } ?? false
    }
    // UUID snapshots are immutable; file uploads keep the same create/retry/readback checks.
    if !createOnly {
      let existing = try await request(config,path,limit:limit,digest:file != nil)
      if existing.response.statusCode == 200 {
        guard matches(existing) else { throw WebDAVFailure("sync.errors.integrity") }
        return
      }
      guard existing.response.statusCode == 404 else { throw WebDAVFailure("sync.errors.upload", status:existing.response.statusCode) }
    }
    let uploaded = try await request(config,path,method:"PUT",data:data,
      headers:createOnly ? ["If-None-Match":"*"] : [:],limit:256 * 1024,bodyFile:file)
    guard [200,201,204].contains(uploaded.response.statusCode) || (createOnly && uploaded.response.statusCode == 412) else {
      throw WebDAVFailure("sync.errors.upload", status:uploaded.response.statusCode)
    }
    let verified = try await request(config,path,limit:limit,digest:file != nil)
    guard verified.response.statusCode == 200, matches(verified) else { throw WebDAVFailure("sync.errors.integrity") }
  }
  private func publishCommit(_ config: [String: Any], body: Data, staged: String,
                             capabilities: WriteCapabilities, expectedTag: String?) async throws -> String {
    let path = "head.json"
    let committed: WebDAVTransfer.Reply
    let usesPut = expectedTag != nil || capabilities.createOnly
    if usesPut {
      var headers = ["Content-Type":"application/json"]
      if let expectedTag { headers["If-Match"] = expectedTag }
      else { headers["If-None-Match"] = "*" }
      committed = try await request(config,path,method:"PUT",data:body,headers:headers,limit:64 * 1024)
    } else {
      try await uploadUnique(config,path:staged,data:body,limit:64 * 1024,createOnly:false)
      committed = try await moveWithoutOverwrite(config,source:staged,destination:path)
    }
    let status = committed.response.statusCode
    let accepted = usesPut ? [200,201,204,412].contains(status)
      : status == 201 || capabilities.policy.rejectsMoveOverwrite(status)
    guard accepted else { throw WebDAVFailure("sync.errors.upload", status:status) }
    guard let visible = try await currentCommit(config), visible.reply.data == body else {
      throw WebDAVFailure("sync.errors.remoteChanged")
    }
    return try commitToken(visible)
  }
  private func verifyEmptyVaultDirectory(_ config: [String: Any]) async throws {
    cleanupRequests = 64
    let entries = try await cleanupListing(config,"",allowMissing:true)
    if entries.contains(where:{ $0.href == "head.json" }) { throw WebDAVFailure("sync.errors.remoteChanged") }
    // 入口仍由条件创建仲裁，另一台设备中断后留下的暂存文件不妨碍续传。
    if entries.contains(where: { $0.collection && $0.href == "snapshots" }) {
      let files = try await cleanupListing(config,"snapshots/",allowMissing:true)
      guard files.allSatisfy({ !$0.collection && $0.href.range(
        of:"^credpivot_(\\d+|\\d{8}T\\d{6}Z)_[0-9a-fA-F-]{36}\\.ovb$",options:.regularExpression) != nil }) else {
        throw WebDAVFailure("sync.errors.vaultDirectoryNotEmpty")
      }
    }
    let nutstore = WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore
    guard entries.allSatisfy({ entry in
      if entry.collection { return ["settings",testDirectoryRoot,"snapshots","locks"].contains(entry.href) }
      return entry.href.range(of:"^\\.credpivot-probe-[0-9a-fA-F-]{36}$",options:.regularExpression) != nil ||
        (nutstore && isPublishStage(entry.href))
    }) else {
      throw WebDAVFailure("sync.errors.vaultDirectoryNotEmpty")
    }
  }
  private func lockFile(_ path: String) -> Bool {
    if path == "locks/publish.lock" { return true }
    return path.range(of:#"^locks/(candidate|released)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.json$"#,
                       options:.regularExpression) != nil
  }
  private func verifyPublishLock(_ config: [String: Any], lockId: String) async throws {
    let lock = try await request(config,"locks/publish.lock",limit:4096)
    guard lock.response.statusCode == 200,
          let object = try? JSONSerialization.jsonObject(with:lock.data) as? [String: Any],
          object["version"] as? Int == 1, object["resource"] as? String == "vault-publish",
          object["lock_id"] as? String == lockId else { throw WebDAVFailure("sync.errors.operation") }
    let released = try await request(config,"locks/released-\(lockId).json",limit:4096)
    guard released.response.statusCode == 404 else { throw WebDAVFailure("sync.errors.operation") }
  }
  private func lockRequest(_ config: [String: Any], args: [String: Any]) async throws -> [String: Any] {
    guard WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore,
          let location = config["location"] as? String, args["location"] as? String == location else {
      throw WebDAVFailure("sync.errors.configuration")
    }
    guard let method = args["method"] as? String, let path = args["path"] as? String else {
      throw WebDAVFailure("sync.errors.requestPath")
    }
    let destination = args["destination"] as? String ?? ""
    let candidate = path.hasPrefix("locks/candidate-") && lockFile(path)
    let release = method == "MOVE" && path == "locks/publish.lock" &&
      destination.hasPrefix("locks/released-") && lockFile(destination)
    guard method == "MKCOL" && path == "locks/" || method == "GET" && lockFile(path) ||
          method == "PUT" && candidate || method == "MOVE" && candidate && destination == "locks/publish.lock" || release else {
      throw WebDAVFailure("sync.errors.requestPath")
    }
    var data: Data?
    var headers: [String: String] = [:]
    if method == "PUT" {
      guard let encoded = args["body_base64"] as? String, let body = Data(base64Encoded:encoded), body.count <= 4096 else {
        throw WebDAVFailure("sync.errors.operation")
      }
      data = body
      headers["Content-Type"] = "application/json"
    }
    if method == "MOVE" {
      guard let root = config["root"] as? String, let base = URL(string:root),
            let target = URL(string:destination,relativeTo:base)?.absoluteURL else {
        throw WebDAVFailure("sync.errors.requestPath")
      }
      headers["Overwrite"] = "F"
      headers["Destination"] = target.absoluteString
    }
    var publishing = config
    publishing["_lock_protocol"] = true
    if method == "GET" || release { publishing["_sync_scope"] = "connection" }
    if release { publishing["_lock_release"] = true }
    let reply = try await request(publishing,path,method:method,data:data,headers:headers,limit:4096)
    return ["status":reply.response.statusCode,"body_base64":reply.data.base64EncodedString()]
  }
  private func publishStage(_ revision: String) -> String { ".credpivot-publish-\(revision).json" }

  private func isPublishStage(_ path: String) -> Bool {
    path.range(of:#"^\.credpivot-publish-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.json$"#,
               options:.regularExpression) != nil
  }

  private func headNotAttempted(_ key: String) -> [String: Any] {
    ["published":false,"head_not_attempted":true,"error":key]
  }

  private func commitLockedHead(_ config: [String: Any], args: [String: Any]) async throws -> [String: Any] {
    guard WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore else { return headNotAttempted("sync.errors.operation") }
    guard let head = args["head"] as? [String: Any],
          let revision = head["revision"] as? String, UUID(uuidString:revision) != nil,
          args["location"] as? String == config["location"] as? String,
          let headExists = args["head_exists"] as? Bool,
          let lockId = args["lock_id"] as? String, UUID(uuidString:lockId) != nil else {
      return headNotAttempted("sync.errors.integrity")
    }
    var publishing = config
    publishing["_publish_head"] = head
    publishing["_nutstore_locked_publish"] = true
    let body: Data
    let staged = args["staged_head"] as? String ?? ""
    do {
      body = try JSONSerialization.data(withJSONObject:head,options:[.sortedKeys])
      _ = try authorizePublish(publishing)
      try await verifyPublishLock(publishing, lockId:lockId)
      if !headExists {
        guard staged == publishStage(revision) || (args["resume"] as? Bool == true && staged == ".credpivot-probe-" + revision) else {
          return headNotAttempted("sync.errors.integrity")
        }
        let source = try await request(publishing,staged,limit:64 * 1024)
        if source.response.statusCode == 404 { return headNotAttempted("sync.errors.remoteChanged") }
        guard source.response.statusCode == 200, source.data == body else { return headNotAttempted("sync.errors.integrity") }
      }
    } catch let error as WebDAVFailure {
      return headNotAttempted(error.key)
    } catch {
      return headNotAttempted(SyncHTTPTransfer.errorKey(error))
    }
    let response: WebDAVTransfer.Reply
    do {
      if headExists {
        response = try await request(publishing,"head.json",method:"PUT",data:body,
                                     headers:["Content-Type":"application/json"],limit:64 * 1024,lockCommit:true)
      } else {
        response = try await moveWithoutOverwrite(publishing,source:staged,destination:"head.json",lockCommit:true)
      }
    } catch let error as WebDAVHeadNotSent {
      return headNotAttempted(error.key)
    }
    let status = response.response.statusCode
    let accepted = headExists ? [200,201,204].contains(status) : status == 201 || WebDAVProviderPolicy.nutstore.rejectsMoveOverwrite(status)
    guard accepted else {
      throw WebDAVFailure("sync.errors.upload", status:status)
    }
    guard let visible = try await currentCommit(publishing), visible.reply.data == body else {
      throw WebDAVFailure("sync.errors.remoteChanged")
    }
    var result: [String: Any] = ["published":true]
    if let token = try? commitToken(visible) { result["etag"] = token }
    return result
  }

  private func publish(_ config: [String: Any], args: [String: Any]) async throws -> [String: Any] {
    guard let head = args["head"] as? [String: Any], let expected = head["sha256"] as? String,
          let revision = head["revision"] as? String, UUID(uuidString:revision) != nil,
          args["location"] as? String == config["location"] as? String else { throw WebDAVFailure("sync.errors.integrity") }
    let path = try validSnapshot(head)
    let resume = args["resume"] as? Bool == true
    var publishing = config
    publishing["_publish_head"] = head
    let nutstore = WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore
    let commitCheck = args["commit_check"] as? Bool == true
    let deferHead = args["defer_head"] as? Bool == true
    let commitOnly = commitCheck || args["commit_head"] as? Bool == true
    if nutstore {
      guard let lockId = args["lock_id"] as? String, UUID(uuidString:lockId) != nil else {
        throw WebDAVFailure("sync.lock.disabled")
      }
      guard deferHead || commitCheck else { throw WebDAVFailure("sync.errors.operation") }
      try await verifyPublishLock(publishing, lockId:lockId)
      publishing["_nutstore_locked_publish"] = true
    }
    if !nutstore, let location = config["location"] as? String, blockedWrites.contains(location) {
      throw WebDAVFailure("sync.errors.probeMatchConcurrent", stage:"matchConcurrent")
    }
    let preservePrevious = try authorizePublish(publishing)
    let prior = try await currentCommit(publishing)
    let old = prior?.head
    if resume, let prior, NSDictionary(dictionary:prior.head).isEqual(to:head) {
      let snapshot = try await request(publishing,path,limit:maxSnapshot,digest:true)
      guard snapshot.response.statusCode == 200, snapshot.digest == expected else { throw WebDAVFailure("sync.errors.integrity") }
      if publishing["_nutstore_locked_publish"] as? Bool == true {
        var resumed: [String: Any] = ["published":true]
        if let token = try? commitToken(prior) { resumed["etag"] = token }
        return resumed
      }
      return ["published":true,"etag":try commitToken(prior)]
    }
    let tag: String?
    if publishing["_nutstore_locked_publish"] as? Bool == true {
      tag = prior.flatMap { try? commitToken($0) }
    } else {
      tag = try prior.map { try commitToken($0) }
    }
    let expectedHead = args["expected_head"] as? [String: Any]
    let matchesBase: Bool
    if let old = old, let expectedHead = expectedHead {
      matchesBase = NSDictionary(dictionary:old).isEqual(to:expectedHead) && old["revision"] as? String == head["parent"] as? String
    } else {
      matchesBase = old == nil && expectedHead == nil && head["parent"] as? String == nil
    }
    guard matchesBase, resume || nutstore || tag == args["etag"] as? String else {
      if commitOnly { return ["published":false,"head_not_attempted":true] }
      if resume { return ["published":false] }
      throw WebDAVFailure("sync.errors.remoteChanged")
    }
    let archive: Data?
    var archiveFile: SyncCiphertextFile?
    if commitOnly {
      let stagedSnapshot = try await request(publishing,path,limit:maxSnapshot,digest:true)
      if stagedSnapshot.response.statusCode != 200 || stagedSnapshot.digest != expected {
        return ["published":false,"head_not_attempted":true]
      }
      archive = nil
    } else if resume {
      let staged = try await request(publishing,path,limit:maxSnapshot,digest:true)
      if staged.response.statusCode == 404 { return ["published":false] }
      guard staged.response.statusCode == 200, staged.digest == expected else { throw WebDAVFailure("sync.errors.integrity") }
      // 对无入口引用的快照，接续必须留在现有孤立文件的回收窗口以内。
      guard let modified = httpDate(staged.response.value(forHTTPHeaderField:"Last-Modified")),
            let serverTime = httpDate(staged.response.value(forHTTPHeaderField:"Date")),
            modified >= min(serverTime,Date()).addingTimeInterval(-6 * 86400) else { return ["published":false] }
      archive = nil
    } else if let ticket = args["ovb_file"] as? [String:Any] {
      let file = try await SyncCiphertextFile.inspect(ticket)
      guard file.digest == expected else { throw WebDAVFailure("sync.errors.integrity") }
      archiveFile = file; archive = nil
    } else {
      guard let text = args["ovb"] as? String, text.utf8.count <= (maxSnapshot * 4 / 3 + 8),
            let data = Data(base64Encoded:text), hash(data) == expected else { throw WebDAVFailure("sync.errors.integrity") }
      archive = data
    }

    let body = try JSONSerialization.data(withJSONObject:head,options:[.sortedKeys])
    let legacyStage = ".credpivot-probe-" + revision
    var staged = nutstore ? publishStage(revision) : legacyStage
    if nutstore, resume, prior == nil {
      let legacy = try await request(publishing,legacyStage,limit:64 * 1024)
      if legacy.response.statusCode == 200, legacy.data == body { staged = legacyStage }
      else if legacy.response.statusCode != 404 { throw WebDAVFailure("sync.errors.integrity") }
    }
    let policy = nutstore ? WebDAVProviderPolicy.nutstore : WebDAVProviderPolicy(config)
    var capabilities: WriteCapabilities?
    if !commitOnly {
      let expectedSequence: Int?
      if let prior { expectedSequence = prior.sequence.map { $0 + 1 } }
      else { expectedSequence = resume && head["lineage"] == nil ? nil : 1 }
      let sequence = (head["lineage"] as? [String: Any])?["sequence"] as? Int
      guard sequence == expectedSequence, expectedSequence != nil || head["lineage"] == nil else {
        throw WebDAVFailure("sync.errors.integrity")
      }
      if nutstore, let location = config["location"] as? String {
        writeCapabilities = (location:location, policy:policy, createOnly:false, initialCreation:"move")
      } else if writeCapabilities?.location != config["location"] as? String || writeCapabilities?.policy != policy {
        writeCapabilities = try await probe(config)
      }
      guard let preparedCapabilities = writeCapabilities, preparedCapabilities.location == config["location"] as? String,
            preparedCapabilities.policy == policy else { throw WebDAVFailure("sync.errors.conditionalWrite") }
      capabilities = preparedCapabilities

      var required = (archiveFile?.bytes ?? archive?.count ?? 0) + body.count
      if prior == nil && !preparedCapabilities.createOnly {
        let existing = try await request(publishing,staged,limit:64 * 1024)
        if existing.response.statusCode == 200, existing.data == body { required -= body.count }
        else if existing.response.statusCode != 404 { throw WebDAVFailure("sync.errors.integrity") }
      }
      if prior == nil { try await verifyEmptyVaultDirectory(publishing) }

      var historyData: Data?, historyPath: String?
      if let prior {
        let stamp = path.split(separator:"_")[1]
        let filename = "backups/head_\(stamp)_\(revision).json"
        var history: [String: Any] = ["format":"credpivot-history","version":1,"head":prior.head,
                                      "important":preservePrevious,"retired":false]
        if let published = httpDate(prior.reply.response.value(forHTTPHeaderField:"Last-Modified")) {
          history["published_at_ms"] = published.timeIntervalSince1970 * 1000
        }
        let existing = try await request(publishing,filename,limit:64 * 1024)
        if existing.response.statusCode == 404 { historyPath = filename }
        else if existing.response.statusCode == 200 {
          let reference = try historyReference(existing.data,tag:etag(existing))
          guard reference.important == preservePrevious,
                NSDictionary(dictionary:reference.head).isEqual(to:prior.head) else {
            throw WebDAVFailure("sync.errors.integrity")
          }
          if reference.retired { historyPath = "backups/head_\(stamp)_\(UUID().uuidString).json" }
        } else { throw WebDAVFailure("sync.errors.upload", status:existing.response.statusCode) }
        if historyPath != nil {
          let data = try JSONSerialization.data(withJSONObject:history,options:[.sortedKeys])
          historyData = data
          required += data.count
        }
      }
      try await checkStorage(publishing,limit:args["storage_limit_bytes"] as? Int64,required:Int64(required))
      try await directory(publishing,"snapshots/")
      if historyPath != nil { try await directory(publishing,"backups/") }
      if archive != nil || archiveFile != nil {
        try await uploadUnique(publishing,path:path,data:archive,limit:maxSnapshot,createOnly:preparedCapabilities.createOnly,file:archiveFile)
      }
      if let historyPath, let historyData {
        try await uploadUnique(publishing,path:historyPath,data:historyData,limit:64 * 1024,createOnly:preparedCapabilities.createOnly)
      }
    }
    if deferHead { return ["prepared":true] }
    if capabilities == nil {
      if nutstore, let location = config["location"] as? String {
        capabilities = (location:location, policy:policy, createOnly:false, initialCreation:"move")
      } else if let existing = writeCapabilities, existing.location == config["location"] as? String, existing.policy == policy {
        capabilities = existing
      } else {
        return ["published":false,"head_not_attempted":true]
      }
    }
    guard let ready = capabilities else { return ["published":false,"head_not_attempted":true] }
    if commitCheck {
      if prior == nil {
        try await uploadUnique(publishing,path:staged,data:body,limit:64 * 1024,createOnly:false)
      }
      var checked: [String: Any] = ["checked":true,"head_exists":prior != nil]
      if prior == nil { checked["staged_head"] = staged }
      if let old { checked["remote_backup_path"] = try validSnapshot(old) }
      return checked
    }
    let expectedTag = try prior.map { try etag($0.reply) }
    let publishedTag = try await publishCommit(publishing,body:body,staged:staged,capabilities:ready,expectedTag:expectedTag)
    let backup = try old.map { try validSnapshot($0) } ?? ""
    var published: [String: Any] = ["published":true,"remote_backup_path":backup]
    if !publishedTag.isEmpty { published["etag"] = publishedTag }
    return published
  }

  private struct CleanupEntry {
    let path: String
    let etag: String
    let modified: Date
  }
  private struct HistoryReference {
    let etag: String
    let snapshot: String
    let head: [String: Any]
    let published: Date?
    let important: Bool
    let retired: Bool
  }
  private func historyReference(_ data: Data, tag: String) throws -> HistoryReference {
    guard let object = try JSONSerialization.jsonObject(with:data) as? [String: Any] else {
      throw WebDAVFailure("sync.cleanup.incomplete")
    }
    if object["format"] as? String == "credpivot-sync" {
      return HistoryReference(etag:tag,snapshot:try validSnapshot(object),head:object,
                              published:nil,important:false,retired:false)
    }
    guard object["format"] as? String == "credpivot-history", object["version"] as? Int == 1,
          let head = object["head"] as? [String: Any], let important = object["important"] as? Bool,
          let retired = object["retired"] as? Bool else {
      throw WebDAVFailure("sync.cleanup.incomplete")
    }
    var published: Date? = nil
    if let value = object["published_at_ms"] {
      guard let milliseconds = value as? Double, milliseconds.isFinite,
            milliseconds > 0, milliseconds <= 253402300799000 else { throw WebDAVFailure("sync.cleanup.incomplete") }
      published = Date(timeIntervalSince1970:milliseconds / 1000)
    }
    return HistoryReference(etag:tag,snapshot:try validSnapshot(head),head:head,
                            published:published,important:important,retired:retired)
  }
  private func httpDate(_ value: String?) -> Date? {
    guard let value = value else { return nil }
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier:"en_US_POSIX"); formatter.timeZone = TimeZone(secondsFromGMT:0)
    formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
    return formatter.date(from:value)
  }
  private func cleanupRequest(_ config: [String: Any], _ path: String, method: String = "GET", data: Data? = nil,
                              headers: [String: String] = [:], limit: Int = 64 * 1024,
                              page: URL? = nil, diagnostic: String? = nil,
                              outputFile: SyncCiphertextFile? = nil, digest: Bool = false) async throws -> WebDAVTransfer.Reply {
    let log = config["_remote_delete_log"] as? RemoteStorageDeleteLog
    do {
      guard cleanupRequests > 0 else { throw WebDAVFailure("sync.cleanup.deferred") }
      cleanupRequests -= 1
      let reply = try await request(config,path,method:method,data:data,headers:headers,limit:limit,
                                    outputFile:outputFile,digest:digest,listingPage:page)
      if let diagnostic { log?.record(diagnostic, file:path, status:reply.response.statusCode) }
      return reply
    } catch {
      if let diagnostic { log?.failure(diagnostic, error:error, file:path) }
      throw error
    }
  }
  private func cleanupListing(_ config: [String: Any], _ path: String, allowMissing: Bool = false) async throws -> [WebDAVListing.Entry] {
    let sizeProperty = allowMissing ? "<d:getcontentlength/>" : ""
    let body = Data("<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/><d:getetag/><d:getlastmodified/>\(sizeProperty)</d:prop></d:propfind>".utf8)
    var page: URL? = nil, visited = Set<String>(), entries: [String: WebDAVListing.Entry] = [:]
    var foundDirectory = false
    while true {
      let reply = try await cleanupRequest(config,path,method:"PROPFIND",data:body,
        headers:["Depth":"1","Content-Type":"application/xml"],limit:8 * 1024 * 1024,page:page)
      if reply.response.statusCode == 404, allowMissing, page == nil { return [] }
      guard reply.response.statusCode == 207, let url = reply.response.url,
            visited.insert(url.absoluteString).inserted, visited.count <= 64 else { throw WebDAVFailure("sync.cleanup.incomplete") }
      let parser = XMLParser(data:reply.data), listing = WebDAVListing()
      parser.shouldProcessNamespaces = true; parser.shouldResolveExternalEntities = false; parser.delegate = listing
      guard parser.parse(), listing.valid, !listing.entries.isEmpty else { throw WebDAVFailure("sync.cleanup.incomplete") }
      for entry in listing.entries {
        guard let target = URL(string:entry.href,relativeTo:url)?.absoluteURL,
              target.scheme?.lowercased() == url.scheme?.lowercased(), target.host?.lowercased() == url.host?.lowercased(),
              (target.port ?? 443) == (url.port ?? 443),
              target.user == nil, target.password == nil, target.query == nil, target.fragment == nil else {
          throw WebDAVFailure("sync.cleanup.incomplete")
        }
        if target.path.trimmingCharacters(in:CharacterSet(charactersIn:"/")) == url.path.trimmingCharacters(in:CharacterSet(charactersIn:"/")) {
          guard entry.collection else { throw WebDAVFailure("sync.cleanup.incomplete") }
          foundDirectory = true; continue
        }
        let directoryPath = url.path.hasSuffix("/") ? url.path : url.path + "/"
        guard target.path.hasPrefix(directoryPath) else { throw WebDAVFailure("sync.cleanup.incomplete") }
        var name = String(target.path.dropFirst(directoryPath.count))
        if entry.collection, name.hasSuffix("/") { name.removeLast() }
        guard !name.isEmpty, !name.contains("/"), entries[name] == nil else { throw WebDAVFailure("sync.cleanup.incomplete") }
        entries[name] = entry
      }
      guard entries.count <= 10000 else { throw WebDAVFailure("sync.cleanup.incomplete") }
      guard let link = reply.response.value(forHTTPHeaderField:"Link"), !link.isEmpty else {
        // 坚果云单页上限 750 项；达到上限却没有游标时，不能推断列表完整。
        if config["provider"] as? String == "nutstore", listing.entries.count >= 750 {
          throw WebDAVFailure("sync.cleanup.incomplete")
        }
        break
      }
      let pattern = "<([^>]+)>\\s*;\\s*rel=\"next\""
      let expression = try NSRegularExpression(pattern:pattern,options:.caseInsensitive)
      let matches = expression.matches(in:link,range:NSRange(link.startIndex...,in:link))
      if matches.isEmpty {
        if link.lowercased().contains("next") { throw WebDAVFailure("sync.cleanup.incomplete") }
        break
      }
      guard matches.count == 1, let range = Range(matches[0].range(at:1),in:link),
            let next = URL(string:String(link[range]),relativeTo:url)?.absoluteURL else { throw WebDAVFailure("sync.cleanup.incomplete") }
      page = next
    }
    guard foundDirectory else { throw WebDAVFailure("sync.cleanup.incomplete") }
    // 名字仅用于限定本应用拥有的文件；实际删除仍依赖服务器修改时间及已验证的条件删除能力。
    return entries.map { name, entry in WebDAVListing.Entry(href:name,properties:entry.properties,collection:entry.collection) }
  }
  private func cleanupEntry(_ entry: WebDAVListing.Entry, directory: String) -> CleanupEntry? {
    guard !entry.collection,
          let modified = httpDate(entry.properties["getlastmodified"]),
          let tag = try? validatedETag(entry.properties["getetag"]) else { return nil }
    if directory.isEmpty {
      let prefix = ".credpivot-probe-"
      guard entry.href.hasPrefix(prefix), UUID(uuidString:String(entry.href.dropFirst(prefix.count))) != nil else { return nil }
      return CleanupEntry(path:entry.href,etag:tag,modified:modified)
    }
    let suffix = directory == "backups/" ? ".json" : ".ovb"
    guard entry.href.hasSuffix(suffix) else { return nil }
    let parts = entry.href.dropLast(suffix.count).split(separator:"_",omittingEmptySubsequences:false)
    guard parts.count == 3, parts[0] == (directory == "backups/" ? "head" : "credpivot"),
          UUID(uuidString:String(parts[2])) != nil else { return nil }
    let created: Date?
    if let milliseconds = Int64(parts[1]), milliseconds > 0 {
      created = Date(timeIntervalSince1970:Double(milliseconds) / 1000)
    } else {
      let formatter = DateFormatter()
      formatter.locale = Locale(identifier:"en_US_POSIX"); formatter.timeZone = TimeZone(secondsFromGMT:0)
      formatter.dateFormat = "yyyyMMdd'T'HHmmss'Z'"; formatter.isLenient = false
      created = formatter.date(from:String(parts[1]))
    }
    guard let created = created else { return nil }
    // 设备时钟偏移或文件被重新写入时，宁可延迟清理，也不缩短保留期。
    return CleanupEntry(path:directory + entry.href,etag:tag,modified:max(created,modified))
  }
  private func cleanupCurrent(_ config: [String: Any], head: [String: Any], tag: String) async throws -> WebDAVTransfer.Reply {
    guard let observed = try await currentCommit(config), try commitToken(observed) == tag,
          NSDictionary(dictionary:observed.head).isEqual(to:head) else {
      throw WebDAVFailure("sync.cleanup.changed")
    }
    return observed.reply
  }
  private func verifyCleanupWrite(_ config: [String: Any]) async throws {
    let log = config["_remote_delete_log"] as? RemoteStorageDeleteLog
    let policy = WebDAVProviderPolicy.forCleanupDelete(config)
    guard policy != .nutstore else { throw WebDAVFailure("sync.cleanup.changed") }
    if cleanupDeleteVerified == policy { log?.record("probe_cached"); return }
    let path = "credpivot_\(Int64(Date().timeIntervalSince1970 * 1000))_\(UUID().uuidString).ovb"
    let body = Data("credpivot-cleanup-probe".utf8)
    let created = try await cleanupRequest(config,path,method:"PUT",data:body,diagnostic:"probe_create")
    guard [200,201,204].contains(created.response.statusCode) else { throw WebDAVFailure("sync.cleanup.probeCreateFailed") }
    do {
      let original = try await cleanupRequest(config,path,diagnostic:"probe_read")
      guard original.response.statusCode == 200, original.data == body else { throw WebDAVFailure("sync.cleanup.probeReadbackFailed") }
      let tag = try etag(original)
      let invalid = "credpivot-invalid-" + UUID().uuidString
      let wrongTag = tag.hasPrefix("\"") ? "\"\(invalid)\"" : invalid
      // 淘汰标记需要条件更新；不能只检查 DELETE，否则服务器忽略 If-Match 时会覆盖别端标记。
      let changedBody = Data("credpivot-cleanup-changed".utf8)
      let wrongUpdate = try await cleanupRequest(config,path,method:"PUT",data:changedBody,headers:["If-Match":wrongTag],diagnostic:"probe_update_wrong_tag")
      let afterUpdate = try await cleanupRequest(config,path,diagnostic:"probe_read_after_update")
      guard wrongUpdate.response.statusCode == 412, afterUpdate.response.statusCode == 200,
            afterUpdate.data == body, try etag(afterUpdate) == tag else { throw WebDAVFailure("sync.cleanup.retireUnsupported") }
      let wrong = try await cleanupRequest(config,path,method:"DELETE",headers:policy.cleanupDeleteHeaders(etag:wrongTag),diagnostic:"probe_delete_wrong_tag")
      let unchanged = try await cleanupRequest(config,path,diagnostic:"probe_read_after_wrong_delete")
      guard wrong.response.statusCode == 412, unchanged.response.statusCode == 200,
            unchanged.data == body, try etag(unchanged) == tag else { throw WebDAVFailure("sync.cleanup.deleteUnsupported") }
      let removed = try await cleanupRequest(config,path,method:"DELETE",headers:policy.cleanupDeleteHeaders(etag:tag),diagnostic:"probe_delete")
      let missing = try await cleanupRequest(config,path,diagnostic:"probe_confirm")
      guard [200,204].contains(removed.response.statusCode), missing.response.statusCode == 404 else { throw WebDAVFailure("sync.cleanup.probeRemovalFailed") }
      guard config["_transfer_generation"] as? Int == generation else { throw WebDAVFailure(cancellationKey) }
      cleanupDeleteVerified = policy
      log?.record("probe_verified")
    } catch let probeError {
      // 仅补偿本次创建的随机探测文件，不触碰任何历史文件。
      do {
        let removed = try await request(config,path,method:"DELETE",limit:1024)
        log?.record("probe_cleanup", file:path, status:removed.response.statusCode)
      } catch {
        log?.failure("probe_cleanup", error:error, file:path)
      }
      throw probeError
    }
  }
  private func removeCleanupEntry(_ config: [String: Any], entry: CleanupEntry,
                                  head: [String: Any], tag: String, confirm: Bool = false) async throws {
    let log = config["_remote_delete_log"] as? RemoteStorageDeleteLog
    let policy = WebDAVProviderPolicy.forCleanupDelete(config)
    guard cleanupDeleteVerified == policy else { throw WebDAVFailure("sync.cleanup.deleteUnsupported") }
    log?.record("file_start", file:entry.path)
    guard cleanupRequests >= 2 else { throw WebDAVFailure("sync.cleanup.deferred") }
    _ = try await cleanupCurrent(config,head:head,tag:tag)
    let removed = try await cleanupRequest(config,entry.path,method:"DELETE",
      headers:policy.cleanupDeleteHeaders(etag:entry.etag),diagnostic:"delete_response")
    guard [200,204,404].contains(removed.response.statusCode) else { throw WebDAVFailure("sync.cleanup.changed") }
    if confirm {
      let visible = try await cleanupRequest(config,entry.path,limit:1024,diagnostic:"delete_confirm")
      guard visible.response.statusCode == 404 else { throw WebDAVFailure("sync.cleanup.changed") }
    }
    log?.record("file_done", file:entry.path)
  }
  private func storageRole(_ path: String) -> String? {
    if path == "head.json" { return "head" }
    if path.hasPrefix(".credpivot-probe-") { return "probe" }
    if path == ".credpivot-initializing" { return "gate" }
    if path.hasPrefix("snapshots/credpivot_"), path.hasSuffix(".ovb") { return "pending" }
    if path.hasPrefix(pendingDeleteDirectory + "/credpivot_"), path.hasSuffix(".ovb") { return "pendingDelete" }
    if path.hasPrefix("backups/head_"), path.hasSuffix(".json") { return "historyRecord" }
    if path.hasPrefix("settings/") { return "settings" }
    return nil
  }
  private func storageFiles(_ config: [String: Any]) async throws -> [[String: Any]] {
    cleanupRequests = 512
    var files: [[String: Any]] = []
    var managed: Set<String> = ["snapshots/", "backups/", "settings/", "settings/templates/"]
    let nutstore = WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore
    if nutstore { managed.insert(pendingDeleteDirectory + "/") }
    var directories = [""], index = 0
    while index < directories.count {
      let directory = directories[index]
      index += 1
      for entry in try await cleanupListing(config,directory,allowMissing:true) {
        let path = directory + entry.href
        if entry.collection, managed.contains(path + "/") { directories.append(path + "/") }
        guard let role = nutstore && isPublishStage(path) ? "publishStage" : storageRole(path),
              !entry.collection || role == "gate" else { continue }
        var row: [String: Any] = ["id":path,"name":path,"role":role,"deletable":false,"suggested":false,
                                  "token":entry.properties["getetag"] ?? ""]
        if role == "gate" { row["bytes"] = Int64(0) }
        else if let bytes = Int64(entry.properties["getcontentlength"] ?? ""), bytes >= 0 { row["bytes"] = bytes }
        if let date = httpDate(entry.properties["getlastmodified"]) { row["time_ms"] = date.timeIntervalSince1970 * 1000 }
        files.append(row)
      }
    }
    return files
  }
  private func checkStorage(_ config: [String: Any], limit: Int64?, required: Int64) async throws {
    if let limit = limit {
      guard required <= limit else { throw WebDAVFailure("sync.storage.limitReached") }
      var remaining = limit - required
      for file in try await storageFiles(config) {
        guard let bytes = file["bytes"] as? Int64 else { throw WebDAVFailure("sync.storage.usageUnknown") }
        remaining -= bytes
        guard remaining >= 0 else { throw WebDAVFailure("sync.storage.limitReached") }
      }
    }
    let body = Data("<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/><d:quota-available-bytes/></d:prop></d:propfind>".utf8)
    let reply: WebDAVTransfer.Reply
    do {
      reply = try await request(config,"",method:"PROPFIND",data:body,headers:["Depth":"0","Content-Type":"application/xml"],limit:1024 * 1024)
    } catch let failure as WebDAVFailure where failure.status == 403 { return }
    guard reply.response.statusCode == 207, let url = reply.response.url else { return }
    let parser = XMLParser(data:reply.data), listing = WebDAVListing()
    parser.shouldProcessNamespaces = true; parser.shouldResolveExternalEntities = false; parser.delegate = listing
    guard parser.parse(), listing.valid, listing.entries.count == 1, let entry = listing.entries.first,
          let resource = URL(string:entry.href,relativeTo:url)?.absoluteURL,
          resource.host == url.host, resource.scheme == url.scheme, resource.port == url.port,
          resource.query == nil, resource.fragment == nil, resource.user == nil, resource.password == nil,
          resource.path.trimmingCharacters(in:CharacterSet(charactersIn:"/")) == url.path.trimmingCharacters(in:CharacterSet(charactersIn:"/")),
          let available = Int64(entry.properties["quota-available-bytes"] ?? ""), available >= 0 else { return }
    guard required <= available else { throw WebDAVFailure("sync.storage.providerFull") }
  }
  private func manageStorage(_ config: [String: Any], args: [String: Any], resume: Bool = false) async throws -> [String: Any] {
    let log = config["_remote_delete_log"] as? RemoteStorageDeleteLog
    guard let location = config["location"] as? String, args["location"] as? String == location else {
      throw WebDAVFailure("sync.cleanup.changed")
    }
    let nutstore = WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore
    let queued = resume && nutstore ? pendingMoves(location) : [:]
    if resume, queued.isEmpty { return ["has_pending_moves":false] }
    let selected = resume ? [:] : (args["selected"] as? [String: String] ?? [:])
    var readConfig = config
    readConfig["_sync_scope"] = "connection"
    var rows = try await storageFiles(readConfig)
    let status = LocalVaultUnlock.request(["type":"sync_status"])
    let scopeAllowsDelete = try scopeAllowed(config,writing:true)
    let allowed = !nutstore && args["allow_delete"] as? Bool == true && status?["connected"] as? Bool == true &&
      status?["location"] as? String == location && !blockedWrites.contains(location) && scopeAllowsDelete
    if resume || !selected.isEmpty {
      guard allowed else { throw WebDAVFailure("sync.cleanup.changed") }
    }
    do {
      log?.record("current_start")
      let current = try await read(readConfig,knownETag:nil)
      defer { if let file=current["remote_file"] { _=LocalVaultUnlock.request(["type":"sync_ciphertext_end","file":file]) } }
      guard let head = current["head"] as? [String: Any], let tag = current["etag"] as? String,
            let archive = current["remote_file"] as? [String:Any] else {
        if resume || !selected.isEmpty { throw WebDAVFailure("sync.cleanup.changed") }
        return ["files":rows,"unverified":!rows.isEmpty]
      }
      guard await LocalVaultUnlock.requestAsync(["type":"sync_check_compatibility","location":location,
                                       "head":head,"remote_file":archive,"current":true]) != nil,
            config["_transfer_generation"] as? Int == generation else {
        throw WebDAVFailure("sync.cleanup.incomplete")
      }
      log?.record("current_verified")
      if let currentSnapshot = try? validSnapshot(head),
         let index = rows.firstIndex(where:{ $0["id"] as? String == currentSnapshot }) {
        rows[index]["role"] = "current"
        if let lineage = head["lineage"] as? [String: Any] {
          rows[index]["sequence"] = lineage["sequence"]
          rows[index]["revision"] = head["revision"]
        }
      }
      if !selected.isEmpty, LocalVaultUnlock.request(["type":"sync_control_authorize"]) == nil {
        throw WebDAVFailure("sync.errors.authentication")
      }
      log?.record("authorized")
      var options = args
      options["head"] = head; options["etag"] = tag
      if let known = status?["known_head"] as? [String: Any] {
        options["known_snapshot"] = try? validSnapshot(known)
      }
      var result = try await cleanup(readConfig,args:options,files:rows,selected:selected,allowDelete:allowed,
                                     resumeMoves:resume ? queued : nil)
      if nutstore { result["has_pending_moves"] = !pendingMoves(location).isEmpty }
      return result
    } catch let failure as WebDAVFailure where !resume && selected.isEmpty &&
        ["sync.cleanup.incomplete","sync.cleanup.changed","sync.errors.etagMissing","sync.errors.etagWeak",
         "sync.errors.etagFormat","sync.errors.format","sync.errors.integrity","sync.errors.clientUpgrade"].contains(failure.key) {
      return ["files":rows,"unverified":true]
    }
  }
  private struct MoveApproval: Codable {
    let sha256: String
    let after: Double
    let refs: [String: String]
  }

  private func cleanup(_ config: [String: Any], args: [String: Any], files: [[String: Any]]? = nil,
                       selected requested: [String: String] = [:], allowDelete: Bool = false,
                       resumeMoves: [String: String]? = nil) async throws -> [String: Any] {
    let log = config["_remote_delete_log"] as? RemoteStorageDeleteLog
    let manual = files != nil
    let nutstore = WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore
    if !manual && nutstore { return ["completed":true] }
    let moveToPendingDelete = manual && nutstore
    var selected = requested, approvedMoves: [String: String] = [:]
    guard let location = config["location"] as? String, args["location"] as? String == location,
          let head = args["head"] as? [String: Any], let tag = args["etag"] as? String else {
      throw WebDAVFailure("sync.cleanup.changed")
    }
    if !manual {
      let status = LocalVaultUnlock.request(["type":"sync_status"])
      guard status?["connected"] as? Bool == true, status?["location"] as? String == location,
            status?["pending_upload"] as? Bool == false else { throw WebDAVFailure("sync.cleanup.changed") }
    }
    if cleanupLocation != location {
      cleanupLocation = location; cleanupDue = .distantPast; cleanupReferences.removeAll(); cleanupDeleteVerified = nil
    }
    if !manual, Date() < cleanupDue { return ["throttled":true] }
    let dailyHistoryCount = config["daily_history_count"] as? Int ?? 5
    guard (3...99).contains(dailyHistoryCount) else { throw WebDAVFailure("sync.errors.dailyHistoryCount") }
    // 限制额外请求量，引用缓存由每轮完整列表中的 ETag 校验，不缓存密文或凭据。
    cleanupRequests = manual ? 50000 : 64
    if !manual { cleanupDue = Date().addingTimeInterval(15 * 60) }
    do {
      let currentSnapshot = try validSnapshot(head)
      let current = try await cleanupCurrent(config,head:head,tag:tag)
      guard let serverTime = httpDate(current.response.value(forHTTPHeaderField:"Date")) else { throw WebDAVFailure("sync.cleanup.incomplete") }
      let now = min(serverTime,Date()), historyCutoff = now.addingTimeInterval(-30 * 86400)
      let orphanCutoff = now.addingTimeInterval(-7 * 86400), readCutoff = now.addingTimeInterval(-10 * 60)
      let rootListing = try await cleanupListing(config,"")
      let backupListing = try await cleanupListing(config,"backups/",allowMissing:true)
      let snapshotListing = try await cleanupListing(config,"snapshots/",allowMissing:true)
        .filter { !$0.collection && storageRole("snapshots/" + $0.href) == "pending" }
      let backups = backupListing.compactMap { cleanupEntry($0,directory:"backups/") }.sorted { $0.modified < $1.modified }
      let snapshots = snapshotListing.compactMap { cleanupEntry($0,directory:"snapshots/") }
      let snapshotsByPath = Dictionary(uniqueKeysWithValues:snapshots.map { ($0.path,$0) })
      // 无法辨认的入口也可能引用有效快照，此时不猜测、不删除。
      guard backups.count == backupListing.count else { throw WebDAVFailure("sync.cleanup.incomplete") }
      let listed = Set(backups.map { $0.path })
      cleanupReferences = cleanupReferences.filter { listed.contains($0.key) }
      for entry in backups {
        if cleanupReferences[entry.path]?.etag != entry.etag {
          let reply = try await cleanupRequest(config,entry.path,headers:["If-Match":entry.etag])
          guard reply.response.statusCode == 200, try etag(reply) == entry.etag else { throw WebDAVFailure("sync.cleanup.incomplete") }
          cleanupReferences[entry.path] = try historyReference(reply.data,tag:entry.etag)
        }
      }
      let references = cleanupReferences
      let listedSnapshots = Set(snapshotListing.map { "snapshots/" + $0.href })
      for reference in references.values {
        // 列表中存在但缺少可靠版本号/时间的快照，不能当成已删除，否则会丢失后续清理凭据。
        if listedSnapshots.contains(reference.snapshot), snapshotsByPath[reference.snapshot] == nil {
          throw WebDAVFailure("sync.cleanup.incomplete")
        }
      }
      func versionDate(_ entry: CleanupEntry) -> Date {
        guard let reference = references[entry.path] else { return entry.modified }
        return reference.published ?? snapshotsByPath[reference.snapshot]?.modified ?? entry.modified
      }
      let active = backups.filter { references[$0.path]?.retired == false }
      let ranked = active.sorted {
        let first = versionDate($0), second = versionDate($1)
        if first != second { return first > second }
        if $0.modified != $1.modified { return $0.modified > $1.modified }
        return $0.path < $1.path
      }
      // 一次版本可能因重试留下多个入口；先去重，并优先保留有重要操作标记的入口。
      var canonical: [String: CleanupEntry] = [:]
      for entry in ranked {
        guard let reference = references[entry.path] else { throw WebDAVFailure("sync.cleanup.incomplete") }
        if let previous = canonical[reference.snapshot] {
          if reference.important && references[previous.path]?.important != true { canonical[reference.snapshot] = entry }
        } else { canonical[reference.snapshot] = entry }
      }
      let eligible = ranked.filter { entry in
        guard let reference = references[entry.path] else { return false }
        return canonical[reference.snapshot]?.path == entry.path
          && reference.snapshot != currentSnapshot && versionDate(entry) >= historyCutoff
      }
      var retained = Set<String>(), recent = 0
      var days: [Date: Int] = [:]
      var calendar = Calendar(identifier:.gregorian)
      calendar.timeZone = TimeZone(secondsFromGMT:0)!
      for entry in eligible {
        guard let reference = references[entry.path] else { throw WebDAVFailure("sync.cleanup.incomplete") }
        // 时钟异常的未来版本先保留，也不占用正常的五个近期恢复位置。
        if versionDate(entry) > now { retained.insert(entry.path); continue }
        if recent < 5 { retained.insert(entry.path); recent += 1 }
        let day = calendar.startOfDay(for:versionDate(entry)), count = days[day] ?? 0
        if (days[day] != nil || days.count < 30), count < dailyHistoryCount {
          retained.insert(entry.path); days[day] = count + 1
        }
        if reference.important { retained.insert(entry.path) }
      }
      // 当前版本可因失败发布已存在历史副本，其中的重要操作标记仍应保留。
      for entry in active {
        if let reference = references[entry.path], reference.snapshot == currentSnapshot,
           reference.important, canonical[reference.snapshot]?.path == entry.path,
           versionDate(entry) >= historyCutoff { retained.insert(entry.path) }
      }
      var retiring = active.filter { !retained.contains($0.path) && $0.modified < readCutoff }
      var retired = backups.filter { references[$0.path]?.retired == true && $0.modified < readCutoff }
      // 原历史入口是持久清理凭据：淘汰后仍保留一个短暂读取窗口，重启或网络失败均可续做。
      var protected: Set<String> = [currentSnapshot]
      for entry in active {
        if let reference = references[entry.path] { protected.insert(reference.snapshot) }
      }
      let managed = Set(references.values.map { $0.snapshot })
      // 只有从未归档的失败上传才走 7 天规则；正常淘汰的历史由 retired 标记单独处理。
      var unused = snapshots.filter { $0.modified < orphanCutoff && $0.path != currentSnapshot && !managed.contains($0.path) }
        .sorted { $0.modified < $1.modified }
      let probes = rootListing.compactMap { cleanupEntry($0,directory:"") }
      var abandonedProbes = probes.filter { $0.modified < orphanCutoff }.sorted { $0.modified < $1.modified }
      if var rows = files {
        let listedHistory = Set(rows.compactMap { $0["role"] as? String == "historyRecord" ? $0["id"] as? String : nil })
        let safeListing = listedHistory.count == backups.count && backups.allSatisfy { listedHistory.contains($0.path) }
        let live = Dictionary(grouping:ranked) { references[$0.path]!.snapshot }
        let retiredBySnapshot = Dictionary(grouping:backups.filter { references[$0.path]?.retired == true }) {
          references[$0.path]!.snapshot
        }
        let automaticRetire = Set(retiring.map { $0.path })
        let orphans = Set(unused.map { $0.path }), probePaths = Set(abandonedProbes.map { $0.path })
        let historyVerified = orphans.isEmpty || LocalVaultUnlock.request([
          "type":"sync_verify_history","location":location,"heads":references.values.map { $0.head }
        ])?["verified"] as? Bool == true
        let probesByPath = Dictionary(uniqueKeysWithValues:probes.map { ($0.path,$0) })
        let backupsByPath = Dictionary(uniqueKeysWithValues:backups.map { ($0.path,$0) })
        let recovery = ranked.lazy.compactMap { references[$0.path]?.snapshot }.first {
          $0 != currentSnapshot && snapshotsByPath[$0] != nil
        }
        let displayedQueue = moveToPendingDelete && requested.isEmpty && resumeMoves == nil ? pendingMoves(location) : [:]
        var accepted: [String: String] = [:]
        for index in rows.indices {
          guard let path = rows[index]["id"] as? String, var role = rows[index]["role"] as? String else { continue }
          let snapshot = snapshotsByPath[path], activeRefs = live[path] ?? [], retiredRefs = retiredBySnapshot[path] ?? []
          func important(_ entry: CleanupEntry) -> Bool {
            references[entry.path]?.important == true && versionDate(entry) >= historyCutoff
          }
          var eligible = false, suggested = false
          if path == currentSnapshot {
            role = "current"
          } else if path == args["known_snapshot"] as? String {
            role = "recovery"
          } else if snapshot != nil, let newest = activeRefs.first {
            let protectedHistory = activeRefs.contains(where:important) || (moveToPendingDelete && retiredRefs.contains(where:important))
            role = protectedHistory ? "protected" : path == recovery ? "recovery" : "history"
            eligible = role == "history" && activeRefs.allSatisfy { $0.modified < readCutoff }
            suggested = eligible && activeRefs.allSatisfy { automaticRetire.contains($0.path) }
            rows[index]["time_ms"] = versionDate(newest).timeIntervalSince1970 * 1000
          } else if let snapshot = snapshot, !retiredRefs.isEmpty {
            let protectedRetired = retiredRefs.contains(where:important)
            role = protectedRetired ? "protected" : "retired"
            eligible = !protectedRetired && snapshot.modified < readCutoff && retiredRefs.allSatisfy { $0.modified < readCutoff }
            suggested = eligible
          } else if (historyVerified && orphans.contains(path)) || probePaths.contains(path) {
            role = historyVerified && orphans.contains(path) ? "orphan" : "probe"
            eligible = true; suggested = true
          } else if let ref = references[path], let entry = backupsByPath[path] {
            role = ref.retired ? "retiredRecord" : ref.important ? "protectedRecord" : "historyRecord"
            rows[index]["time_ms"] = versionDate(entry).timeIntervalSince1970 * 1000
          }
          let rawTag = rows[index]["token"] as? String ?? ""
          let observedTag = snapshot?.etag ?? probesByPath[path]?.etag
          let token = rawTag + ":" + role
          let deletable = allowDelete && safeListing && eligible && observedTag == rawTag &&
            (!moveToPendingDelete || role == "history" || role == "retired")
          let queued = displayedQueue[path].map { role == "retired" || $0.hasPrefix("{") } ?? false
          rows[index]["role"] = role; rows[index]["token"] = token
          rows[index]["deletable"] = deletable && !queued; rows[index]["suggested"] = deletable && !queued && suggested
          if queued { rows[index]["move_queued"] = true }
          if selected.isEmpty, path != currentSnapshot, snapshot?.etag == rawTag {
            let entries = activeRefs + retiredRefs
            if let first = entries.first, let version = references[first.path]?.head,
               let lineage = version["lineage"] as? [String: Any],
               let sequence = lineage["sequence"] as? Int, sequence > 0,
               let revision = version["revision"] as? String,
               entries.dropFirst().allSatisfy({ entry in
                 guard let candidate = references[entry.path]?.head else { return false }
                 return NSDictionary(dictionary:candidate).isEqual(to:version)
               }) {
              rows[index]["sequence"] = sequence
              rows[index]["revision"] = revision
            }
          }
          if deletable { accepted[path] = token }
        }
        if let resumeMoves {
          guard safeListing else { throw WebDAVFailure("sync.cleanup.changed") }
          var remaining = resumeMoves
          var movedCount = 0, unconfirmed = 0, missing = 0
          for (path, stored) in resumeMoves {
            let approval = try? JSONDecoder().decode(MoveApproval.self,from:Data(stored.utf8))
            let expectedHash = approval?.sha256 ?? stored
            let activeRefs = live[path] ?? [], retiredRefs = retiredBySnapshot[path] ?? []
            let history = activeRefs + retiredRefs
            if let approval, now.timeIntervalSince1970 * 1000 < approval.after { continue }
            if approval == nil, retiredRefs.contains(where:{ $0.modified >= readCutoff }) { continue }
            let referenceTags = Dictionary(uniqueKeysWithValues:history.map { ($0.path,$0.etag) })
            guard path != currentSnapshot, path != args["known_snapshot"] as? String, !history.isEmpty,
                  approval.map({ $0.refs == referenceTags }) ?? activeRefs.isEmpty,
                  history.allSatisfy({ references[$0.path]?.head["sha256"] as? String == expectedHash }),
                  let name = path.split(separator:"/").last else { unconfirmed += 1; continue }
            let destination = "\(pendingDeleteDirectory)/\(name)"
            if let snapshot = snapshotsByPath[path] {
              guard accepted[path] != nil else { unconfirmed += 1; continue }
              let source = try await cleanupRequest(config,path,limit:maxSnapshot,digest:true)
              guard source.response.statusCode == 200, try etag(source) == snapshot.etag,
                    source.digest == expectedHash else { unconfirmed += 1; continue }
              try await directory(config,pendingDeleteDirectory + "/")
              let observed = try await cleanupListing(config,"backups/")
              guard observed.count == backups.count, observed.allSatisfy({ ref in
                !ref.collection && references["backups/" + ref.href]?.etag == ref.properties["getetag"]
              }) else { throw WebDAVFailure("sync.cleanup.changed") }
              _ = try await cleanupCurrent(config,head:head,tag:tag)
              let moved = try await moveWithoutOverwrite(config,source:path,destination:destination)
              guard [200,201,204,404,409,412].contains(moved.response.statusCode) else { unconfirmed += 1; continue }
            }
            let source = try await cleanupRequest(config,path,limit:maxSnapshot,digest:true)
            let target = try await cleanupRequest(config,destination,limit:maxSnapshot,digest:true)
            if source.response.statusCode == 404, target.response.statusCode == 404 { missing += 1; continue }
            guard source.response.statusCode == 404, target.response.statusCode == 200,
                  target.digest == expectedHash else { unconfirmed += 1; continue }
            movedCount += 1
            remaining[path] = nil
            savePendingMoves(remaining,location:location)
          }
          return ["completed":unconfirmed == 0 && missing == 0,"moved":movedCount,
                  "move_unconfirmed":unconfirmed,"move_missing":missing]
        } else if selected.isEmpty {
          var result: [String: Any] = ["files":rows,"unverified":!safeListing || !historyVerified,
                                    "verify_delete":!moveToPendingDelete && cleanupDeleteVerified != WebDAVProviderPolicy.forCleanupDelete(config) && !accepted.isEmpty]
          if moveToPendingDelete { result["pending_delete_directory"] = pendingDeleteDirectory }
          let storageSnapshots = Set(rows.compactMap { row -> String? in
            guard let path = row["id"] as? String, storageRole(path) == "pending" else { return nil }
            return path
          })
          if safeListing, historyVerified, storageSnapshots == listedSnapshots,
             let lineage = head["lineage"] as? [String: Any] {
            result["recent_versions"] = lineage["recent"]
          }
          return result
        }
        guard selected.allSatisfy({ accepted[$0.key] == $0.value }) else { throw WebDAVFailure("sync.cleanup.changed") }
        log?.record("selection_verified", count:selected.count)
        for path in selected.keys {
          let entries = (live[path] ?? []) + (retiredBySnapshot[path] ?? [])
          guard let referenceEntry = entries.first else { continue }
          guard let entry = snapshotsByPath[path], let reference = references[referenceEntry.path] else {
            throw WebDAVFailure("sync.cleanup.changed")
          }
          if moveToPendingDelete, !entries.dropFirst().allSatisfy({ other in
            guard let candidate = references[other.path] else { return false }
            return NSDictionary(dictionary:candidate.head).isEqual(to:reference.head)
          }) { throw WebDAVFailure("sync.cleanup.changed") }
          let file = try SyncCiphertextFile.begin()
          defer { file.close() }
          let reply = try await cleanupRequest(config,path,headers:["If-Match":entry.etag],limit:maxSnapshot,diagnostic:"snapshot_response",outputFile:file)
          guard reply.response.statusCode == 200, try etag(reply) == entry.etag,
                await LocalVaultUnlock.requestAsync(["type":"sync_check_compatibility","location":location,
                                          "head":reference.head,"remote_file":file.ticket]) != nil,
                config["_transfer_generation"] as? Int == generation else {
            throw WebDAVFailure("sync.cleanup.changed")
          }
          log?.record("snapshot_verified", file:path)
          if moveToPendingDelete, let expectedHash = reference.head["sha256"] as? String {
            let after = live[path]?.isEmpty == false ? now.addingTimeInterval(10 * 60) : now
            let approval = MoveApproval(sha256:expectedHash,after:after.timeIntervalSince1970 * 1000,
                                        refs:Dictionary(uniqueKeysWithValues:entries.map { ($0.path,$0.etag) }))
            approvedMoves[path] = String(decoding:try JSONEncoder().encode(approval),as:UTF8.self)
          }
        }
        if moveToPendingDelete {
          savePendingMoves(pendingMoves(location).merging(approvedMoves) { _, approved in approved },location:location)
          return ["completed":true,"retiring":approvedMoves.count]
        }
        retiring = active.filter { entry in
          guard let path = references[entry.path]?.snapshot else { return false }
          return selected[path] != nil
        }
        retired = retired.filter { entry in
          guard let path = references[entry.path]?.snapshot else { return false }
          return selected[path] != nil && !protected.contains(path)
        }
        unused = unused.filter { selected[$0.path] != nil }
        abandonedProbes = abandonedProbes.filter { selected[$0.path] != nil }
      }
      guard !retiring.isEmpty || !retired.isEmpty || !unused.isEmpty || !abandonedProbes.isEmpty else { return ["completed":true] }
      try await verifyCleanupWrite(config)
      var removedHeads = 0, removedSnapshots = Set<String>(), removedProbes = 0, marked = 0
      for entry in retiring {
        guard cleanupRequests >= 3, let reference = references[entry.path] else { throw WebDAVFailure("sync.cleanup.deferred") }
        log?.record("retire_start", file:entry.path)
        _ = try await cleanupCurrent(config,head:head,tag:tag)
        let marker: [String: Any] = ["format":"credpivot-history","version":1,"head":reference.head,
          "important":reference.important,"retired":true,"published_at_ms":versionDate(entry).timeIntervalSince1970 * 1000]
        let body = try JSONSerialization.data(withJSONObject:marker,options:[.sortedKeys])
        let changed = try await cleanupRequest(config,entry.path,method:"PUT",data:body,
          headers:["If-Match":entry.etag,"Content-Type":"application/json"],diagnostic:"retire_response")
        guard [200,204].contains(changed.response.statusCode) else { throw WebDAVFailure("sync.cleanup.changed") }
        let verified = try await cleanupRequest(config,entry.path,diagnostic:"retire_confirm")
        guard verified.response.statusCode == 200, verified.data == body else { throw WebDAVFailure("sync.cleanup.changed") }
        cleanupReferences[entry.path] = try historyReference(verified.data,tag:etag(verified))
        log?.record("retired", file:reference.snapshot)
        marked += 1
      }
      for entry in retired {
        guard let reference = references[entry.path] else { throw WebDAVFailure("sync.cleanup.incomplete") }
        if !protected.contains(reference.snapshot), !removedSnapshots.contains(reference.snapshot),
           let snapshot = snapshotsByPath[reference.snapshot] {
          // 如果失败或中断，保留淘汰标记；下次继续，避免把正常历史误当成 7 天孤立文件。
          guard snapshot.modified < readCutoff else { continue }
          try await removeCleanupEntry(config,entry:snapshot,head:head,tag:tag,confirm:manual)
          removedSnapshots.insert(snapshot.path)
        }
        try await removeCleanupEntry(config,entry:entry,head:head,tag:tag,confirm:manual)
        cleanupReferences.removeValue(forKey:entry.path); removedHeads += 1
      }
      for entry in unused + abandonedProbes {
        try await removeCleanupEntry(config,entry:entry,head:head,tag:tag,confirm:manual)
        if entry.path.hasSuffix(".ovb") { removedSnapshots.insert(entry.path) } else { removedProbes += 1 }
      }
      var result: [String: Any] = ["completed":true,"retired_heads":marked,"deleted_heads":removedHeads,
                                   "deleted_snapshots":removedSnapshots.count,"deleted_probes":removedProbes]
      if manual {
        result["deleted"] = removedSnapshots.count + removedProbes
        result["retiring"] = Set(retiring.compactMap { references[$0.path]?.snapshot }).count
      }
      return result
    } catch let failure as WebDAVFailure {
      if !manual, failure.key == "sync.cleanup.deferred" { cleanupDue = Date().addingTimeInterval(5 * 60) }
      throw failure
    }
  }
  private func settingsAgent(_ request: [String: Any]) throws -> [String: Any] {
    guard let payload = LocalVaultUnlock.request(request) else { throw WebDAVFailure("sync.errors.settingsWrite") }
    return payload
  }

  private func putSettings(_ config: [String: Any], path: String, data: Data,
                           remote: WebDAVTransfer.Reply) async throws {
    try await directory(config,"settings/")
    if path.hasPrefix("settings/templates/") { try await directory(config,"settings/templates/") }
    if remote.response.statusCode == 404,
       WebDAVProviderPolicy(config) == .nutstore || writeCapabilities?.createOnly == false {
      // 沿用现有坚果云兼容方式；忽略 If-None-Match 的服务不能直接覆盖首次设置备份。
      let staged = ".credpivot-probe-" + UUID().uuidString.lowercased()
      do {
        try await uploadUnique(config,path:staged,data:data,limit:4 * 1024 * 1024,createOnly:false)
        guard let root = config["root"] as? String, let base = URL(string:root),
              let target = URL(string:path,relativeTo:base)?.absoluteURL else { throw WebDAVFailure("sync.errors.configuration") }
        let moved = try await request(config,staged,method:"MOVE",
          headers:["Destination":target.absoluteString,"Overwrite":"F"],limit:64 * 1024)
        guard moved.response.statusCode == 201 else { throw WebDAVFailure("sync.errors.remoteChanged") }
        let visible = try await request(config,path,limit:4 * 1024 * 1024)
        guard visible.response.statusCode == 200, visible.data == data else { throw WebDAVFailure("sync.errors.integrity") }
      } catch {
        _ = try? await request(config,staged,method:"DELETE",limit:1024)
        throw error
      }
      return
    }
    var condition = ["If-None-Match":"*"]
    if remote.response.statusCode == 200 { condition = ["If-Match":try etag(remote)] }
    condition["Content-Type"] = "application/json"
    let uploaded = try await request(config,path,method:"PUT",data:data,headers:condition,limit:64 * 1024)
    guard [200,201,204].contains(uploaded.response.statusCode) else { throw WebDAVFailure("sync.errors.settingsWrite") }
    let visible = try await request(config,path,limit:4 * 1024 * 1024)
    guard visible.response.statusCode == 200, visible.data == data else { throw WebDAVFailure("sync.errors.integrity") }
  }

  private func syncSettings(_ original: [String: Any]) async -> [String: Any] {
    var config = original
    config["_sync_scope"] = "browser"
    do {
      guard try scopeAllowed(config,writing:false) else { return ["failed":[]] }
      let path = "settings/browser.json"
      let remote = try await request(config,path,limit:4 * 1024 * 1024)
      guard [200,404].contains(remote.response.statusCode) else { throw WebDAVFailure("sync.errors.settingsRead") }
      var document = try settingsAgent(["type":"settings_sync_get","kind":"browser"])["document"] as? [String: Any]
      var remoteDocument: [String: Any]?
      if remote.response.statusCode == 200 {
        guard let value = try JSONSerialization.jsonObject(with:remote.data) as? [String: Any] else { throw WebDAVFailure("sync.errors.settingsInvalid") }
        remoteDocument = value
        let applied = try settingsAgent(["type":"settings_sync_apply","kind":"browser","document":value])
        document = applied["document"] as? [String: Any]
      }
      guard let document else { return ["failed":[]] }
      let data = try JSONSerialization.data(withJSONObject:document,options:[.sortedKeys])
      if let remoteDocument, data == (try JSONSerialization.data(withJSONObject:remoteDocument,options:[.sortedKeys])) { return ["failed":[]] }
      let settingsLocation = config["location"] as? String ?? ""
      if !ignoresWritePause(config), blockedWrites.contains(settingsLocation) { return ["failed":[],"local_newer":["browser"]] }
      guard try scopeAllowed(config,writing:true) else { return ["failed":[],"local_newer":remoteDocument == nil ? [] : ["browser"]] }
      try await putSettings(config,path:path,data:data,remote:remote)
      return ["failed":[]]
    } catch {
      return ["failed":["browser"]]
    }
  }

  private func publishTemplate(_ original: [String: Any]) async throws -> [String: Any] {
    try authorize()
    var config = original
    config["_sync_scope"] = "template"
    if !ignoresWritePause(config), writeCapabilities?.location != config["location"] as? String ||
        writeCapabilities?.policy != WebDAVProviderPolicy(config) {
      writeCapabilities = try await probe(config)
    }
    let path = "settings/templates/macos.json"
    guard let template = try settingsAgent(["type":"settings_template_get"])["template"] else {
      throw WebDAVFailure("sync.errors.settingsRead")
    }
    let data = try JSONSerialization.data(withJSONObject:template,options:[.sortedKeys])
    guard data.count <= 4 * 1024 * 1024 else { throw WebDAVFailure("sync.errors.responseTooLarge") }
    let remote = try await request(config,path,limit:4 * 1024 * 1024)
    guard [200,404].contains(remote.response.statusCode) else { throw WebDAVFailure("sync.errors.settingsRead") }
    try await putSettings(config,path:path,data:data,remote:remote)
    return ["published":true]
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    let finalCommit = call.method == "webdavPublish" && args["commit_put"] as? Bool == true
    let deleteCount = (args["selected"] as? [String: String])?.count ?? 0
    let deletion = AppDelegate.isDebugBuild && call.method == "webdavStorage" && deleteCount > 0
      ? RemoteStorageDeleteLog(provider:"webdav", attempt:UUID().uuidString) : nil
    deletion?.record("start", count:deleteCount)
    // Both checks must bypass the normal transfer lane's retryProbeCleanup.
    let headOnly = call.method == "webdavRead" && args["head_only"] as? Bool == true
    let compatibilityOnly = call.method == "webdavRead" && (headOnly || args["compatibility_only"] as? Bool == true)
    let remoteVersionOnly = call.method == "webdavReadRemoteVersion"
    let bootstrap = ["webdavBootstrapRead", "webdavBootstrapTemplate"].contains(call.method)
    if call.method == "webdavSettings" {
      let epoch = generation
      Task { @MainActor in
        // 页面刷新会与后台预览重叠；轻量查询也可能等待保险库事务锁。
        let snapshot = await CredPivotRustFFI.perform {
          (LocalVaultUnlock.request(["type":"status"])?["unlocked"] as? Bool == true,
           AppPreferences.settings()["webdav"] as? [String:Any] ?? [:])
        }
        guard epoch == generation, snapshot.0 else {
          result(FlutterError(code:"locked",message:NativePresentation.tr("sync.errors.locked"),details:nil)); return
        }
        var value = snapshot.1
        if let location = value["location"] as? String {
          value["password_saved"] = (try? password(location)) != nil
          value["writes_paused"] = !ignoresWritePause(value) && blockedWrites.contains(location)
          value["has_pending_moves"] = !pendingMoves(location).isEmpty
        }
        result(value)
      }
      return
    }
    if bootstrap {
      guard let state = LocalVaultUnlock.request(["type":"status"]), state["vault_exists"] as? Bool == false, state["unlocked"] as? Bool != true else {
        result(FlutterError(code:"sync.bootstrap.existing",message:NativePresentation.tr("sync.bootstrap.existing"),details:nil)); return
      }
    } else if !compatibilityOnly && !remoteVersionOnly && !unlocked() {
      if finalCommit { result(headNotAttempted("sync.errors.locked")); return }
      deletion?.record("failed", code:"sync.errors.locked")
      result(FlutterError(code:"locked",message:NativePresentation.tr("sync.errors.locked"),details:nil)); return
    }
    guard !busy else {
      if finalCommit { result(headNotAttempted("sync.errors.busy")); return }
      deletion?.record("failed", code:"sync.errors.busy")
      result(FlutterError(code:"sync_busy",message:NativePresentation.tr("sync.errors.busy"),details:nil)); return
    }
    busy = true
    Task { @MainActor in
      defer { busy = false }
      var testChecks: [[String: Any]] = []
      do {
        if finalCommit {
          guard var config = settings() else { result(headNotAttempted("sync.errors.configuration")); return }
          config["_transfer_generation"] = generation
          result(try await commitLockedHead(config,args:args)); return
        }
        if remoteVersionOnly {
          guard let location = args["location"] as? String, let config = remoteVersionConfig(location:location),
                let current = try await currentCommit(config), let revision = current.head["revision"] as? String else {
            result(nil); return
          }
          result(["location":location,"revision":revision]); return
        }
        if compatibilityOnly {
          let access = try compatibilityAccess()
          guard var config = access["webdav"] as? [String: Any], let policy = access["policy"] else {
            throw WebDAVFailure("sync.errors.configuration")
          }
          if headOnly, let expected=args["expected_location"] as? String, config["location"] as? String != expected {
            throw WebDAVFailure("sync.errors.configuration")
          }
          config["_compatibility_only"] = true
          config["_sync_policy"] = policy
          config["_transfer_generation"] = generation
          result(try await read(config, knownETag: nil, headOnly: headOnly)); return
        }
        if bootstrap {
          let next = try normalized(args)
          guard let password = args["password"] as? String, !password.isEmpty else { throw WebDAVFailure("sync.errors.passwordMissing") }
          var config = next
          config["_sync_policy"] = args["sync_policy"]
          config["_password"] = password; config["_bootstrap_read_only"] = true; config["_transfer_generation"] = generation
          if call.method == "webdavBootstrapTemplate" {
            config["_sync_scope"] = "template"
            let reply = try await request(config,"settings/templates/macos.json",limit:4 * 1024 * 1024)
            if reply.response.statusCode == 404 { result([String: Any]()); return }
            guard reply.response.statusCode == 200,
                  let template = try JSONSerialization.jsonObject(with:reply.data) as? [String: Any] else {
              throw WebDAVFailure("sync.errors.settingsInvalid")
            }
            result(["template":template]); return
          }
          var value = try await read(config,knownETag:args["etag"] as? String)
          value["configuration"] = next; result(value); return
        }
        if call.method == "webdavRemove" {
          let location = settings()?["location"] as? String
          guard LocalVaultUnlock.request(["type":"sync_disconnect"]) != nil else { throw WebDAVFailure("sync.errors.authentication") }
          try saveSettings(NSNull())
          if let location { savePendingMoves([:],location:location) }
          try forgetPasswords()
          result(["removed":true]); return
        }
        if call.method == "webdavSave" || call.method == "webdavTest" {
          try authorize()
          let next = try normalized(args)
          guard let location = next["location"] as? String else { throw WebDAVFailure("sync.errors.configuration") }
          let supplied = args["password"] as? String ?? ""
          let previousPassword = try? password(location)
          guard let credential = supplied.isEmpty ? previousPassword : supplied else { throw WebDAVFailure("sync.errors.passwordMissing") }
          var draft = next
          draft["_sync_policy"] = args["sync_policy"]
          draft["_sync_scope"] = "connection"
          draft["_transfer_generation"] = generation
          draft["_password"] = credential
          let nutstore = WebDAVProviderPolicy.forCleanupDelete(draft) == .nutstore
          let savedConfig = settings() ?? [:]
          let newNutstoreTarget = try nutstore && (savedConfig["location"] as? String) != location && scopeAllowed(draft,writing:true)
          if call.method == "webdavTest" {
            testedDraft = nil
            let identity = try draftIdentity(draft,password:credential)
            var capabilities: WriteCapabilities? = nil
            if !nutstore, try scopeAllowed(draft,writing:true) {
              draft["_manual_probe"] = true
              await retryProbeCleanup(draft,testDirectoriesOnly:true)
              capabilities = try await probe(draft,onCheck:{ testChecks.append($0) })
            } else {
              if newNutstoreTarget {
                var endpoint = draft
                endpoint["root"] = draft["server_url"]
                try await directory(endpoint,"",create:false)
              }
              try await directory(draft,"",create:false,allowMissing:newNutstoreTarget)
              testChecks.append(["key":"readOnly","passed":true])
            }
            guard draft["_transfer_generation"] as? Int == generation else { throw WebDAVFailure(cancellationKey) }
            testedDraft = (identity,capabilities)
            result(["ok":true,"checks":testChecks,"initial_creation":capabilities?.initialCreation ?? ""])
            return
          }
          var reusableTest = false
          if args["verify"] as? Bool == false, let testedDraft {
            reusableTest = testedDraft.identity == (try draftIdentity(draft,password:credential))
          }
          let shouldVerify = !reusableTest && (args["verify"] != nil || savedConfig["location"] as? String != location ||
            WebDAVProviderPolicy(savedConfig) != WebDAVProviderPolicy(next) || !supplied.isEmpty)
          var verifiedCapabilities = reusableTest ? testedDraft?.capabilities : nil
          if shouldVerify {
            if !nutstore, try scopeAllowed(draft,writing:true) {
              if blockedWrites.contains(location) { throw WebDAVFailure("sync.errors.probeMatchConcurrent", stage:"matchConcurrent") }
              await retryProbeCleanup(draft,testDirectoriesOnly:true)
              verifiedCapabilities = try await probe(draft)
            } else if !newNutstoreTarget { try await directory(draft,"",create:false) }
          }
          if newNutstoreTarget { try await ensureTargetDirectory(draft,allowDirectoryCreation:true) }
          guard draft["_transfer_generation"] as? Int == generation else { throw WebDAVFailure(cancellationKey) }
          guard unlocked() else { throw WebDAVFailure("sync.errors.locked") }
          guard let previousPolicy = try settingsAgent(["type":"sync_policy_get","location":location])["policy"] else {
            throw WebDAVFailure("sync.policy.invalid")
          }
          if !supplied.isEmpty { try savePassword(supplied,location:location) }
          do {
            if let policy = args["sync_policy"] { _ = try settingsAgent(["type":"sync_policy_set","location":location,"policy":policy]) }
            try saveSettings(next)
          }
          catch {
            _ = LocalVaultUnlock.request(["type":"sync_policy_set","location":location,"policy":previousPolicy])
            // 配置落盘失败时恢复同连接的旧应用密码，保留原来的可用配置。
            if !supplied.isEmpty {
              if let old = previousPassword { try savePassword(old,location:location) }
              else { _ = SecItemDelete(keyQuery(location) as CFDictionary) }
            }
            throw error
          }
          if reusableTest || shouldVerify {
            writeCapabilities = verifiedCapabilities
            // 已暂停的连接只在同一草稿完整测试成功且由用户保存后恢复写入。
            if reusableTest, verifiedCapabilities != nil, blockedWrites.contains(location) {
              setWritesBlocked(false,location:location)
            }
            testedDraft = nil
            cleanupLocation = ""; cleanupReferences.removeAll(); cleanupDeleteVerified = nil
          }
          var saved = next
          saved["password_saved"] = true
          saved["writes_paused"] = !ignoresWritePause(saved) && blockedWrites.contains(location)
          result(saved); return
        }
        guard var config = settings() else { throw WebDAVFailure("sync.errors.configuration") }
        config["_transfer_generation"] = generation
        if let deletion { config["_remote_delete_log"] = deletion }
        if call.method == "webdavCleanup", let id=args["cleanup_meter"] as? Int, id>0 { config["_cleanup_meter"]=id }
        if call.method != "webdavStorage", call.method != "webdavResumeMoves",
           try scopeAllowed(config,writing:true) {
          // 旧版未决发布仍可能引用 .credpivot-probe-<revision>。
          await retryProbeCleanup(config,testDirectoriesOnly:WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore)
        }
        switch call.method {
        case "webdavProbe":
          if WebDAVProviderPolicy.forCleanupDelete(config) == .nutstore { throw WebDAVFailure("sync.lock.disabled") }
          writeCapabilities = try await probe(config); result(["ok":true])
        case "webdavRead": result(try await read(config, knownETag: args["etag"] as? String, headOnly: args["head_only"] as? Bool == true))
        case "webdavLockHttp": result(try await lockRequest(config, args:args))
        case "webdavPublish": result(try await publish(config,args:args))
        case "webdavCleanup": result(try await cleanup(config,args:args))
        case "webdavResumeMoves": result(try await manageStorage(config,args:args,resume:true))
        case "webdavStorage":
          let storage = try await manageStorage(config,args:args)
          deletion?.record("retired_count", count:storage["retiring"] as? Int ?? 0)
          deletion?.record("done", count:storage["deleted"] as? Int ?? 0)
          result(storage)
        case "webdavSyncSettings": result(await syncSettings(config))
        case "webdavPublishTemplate": result(try await publishTemplate(config))
        default: result(FlutterMethodNotImplemented)
        }
      } catch let error as WebDAVFailure {
        deletion?.failure("failed", error:error)
        var message = NativePresentation.tr(error.key), details: [String: Any] = [:]
        if let stage = error.stage {
          message = NativePresentation.tr("sync.errors.stageDetail", arguments:["message":message,"stage":NativePresentation.tr("sync.probe." + stage)])
          details["stage"] = stage
        }
        if let status = error.status {
          message = NativePresentation.tr("sync.errors.httpDetail", arguments:["message":message,"status":String(status)])
          details["http_status"] = status
        }
        if let statuses = error.statuses {
          message = NativePresentation.tr("sync.errors.httpDetail", arguments:["message":message,"status":statuses.map(String.init).joined(separator:", ")])
          details["http_statuses"] = statuses
        }
        if call.method == "webdavTest" { details["checks"] = testChecks }
        if let retryAfter = error.retryAfter { details["retry_after"] = retryAfter }
        // 诊断仅返回固定阶段和 HTTP 状态，不返回 URL、ETag、账户或服务端正文。
        result(FlutterError(code:error.key,message:message,details:details.isEmpty ? nil : details))
      } catch {
        deletion?.failure("failed", error:error)
        // 不返回 URLSession/服务端正文，异常中可能带账户、URL 或认证信息。
        let key = SyncHTTPTransfer.errorKey(error)
        result(FlutterError(code:key,message:NativePresentation.tr(key),details:call.method == "webdavTest" ? ["checks":testChecks] : nil))
      }
    }
  }
}

extension Notification.Name {
  static let credPivotVaultLocked = Notification.Name("CredPivotVaultLocked")
}

final class CredPivotPlatform: NSObject {
  private let channel: FlutterMethodChannel
  private var sshAuthorizationTimer: Timer?
  private var pollingAuthorizations = false
  private var showingSshAuthorization = false
  private var showingPasskeyAuthorization = false
  private var updatePasskeyPartition: ((Int) -> Void)?
  private var shortcutController: CredPivotShortcuts?
  private var foregroundUnlockArmed = true
  private var vaultOperations: [String: UInt64] = [:]
  private var refreshingVaultOperations: Set<String> = []
  private var vaultOperationEpoch = 0
  private var vaultOperationTimer: Timer?
  // 开始、前后台更新和结束按提交顺序处理，避免迟到的刷新覆盖结束状态。
  private let vaultOperationQueue = DispatchQueue(label: "credpivot.vault.operations", qos: .userInitiated)

  init(messenger: FlutterBinaryMessenger) {
    channel = FlutterMethodChannel(name: "credpivot/agent", binaryMessenger: messenger)
    super.init()
    channel.setMethodCallHandler(handle)
    DispatchQueue.main.async { [weak self] in self?.startInteractionServices() }
    NotificationCenter.default.addObserver(
      self,
      selector: #selector(vaultLockedExternally),
      name: .credPivotVaultLocked,
      object: nil
    )
    NotificationCenter.default.addObserver(self, selector: #selector(appBecameActive),
      name: NSApplication.didBecomeActiveNotification, object: nil)
    NotificationCenter.default.addObserver(self, selector: #selector(appResignedActive),
      name: NSApplication.didResignActiveNotification, object: nil)
    NotificationCenter.default.addObserver(self, selector: #selector(mainWindowBecameKey(_:)),
      name: NSWindow.didBecomeKeyNotification, object: nil)
    NotificationCenter.default.addObserver(self, selector: #selector(mainWindowResignedKey(_:)),
      name: NSWindow.didResignKeyNotification, object: nil)
  }

  private var isMainWindowForeground: Bool {
    guard let window = (NSApp.delegate as? AppDelegate)?.mainFlutterWindow else { return false }
    return NSApp.isActive && window.isVisible && !window.isMiniaturized
  }

  private func sendVaultOperation(_ id: String, generation: UInt64, action: String,
                                  allowBackground: Bool = false,
                                  completion: ((Bool) -> Void)? = nil) {
    let foreground = isMainWindowForeground
    vaultOperationQueue.async {
      let reply = LocalVaultUnlock.request(["type":"app_operation","operation_id":id,
        "vault_lock_generation":generation,"action":action,"foreground":foreground,
        "allow_background":allowBackground])
      let active = reply?["active"] as? Bool == true
      DispatchQueue.main.async { completion?(active) }
    }
  }

  private func refreshVaultOperations(force: Bool = false) {
    for (id, generation) in vaultOperations {
      guard refreshingVaultOperations.insert(id).inserted || force else { continue }
      sendVaultOperation(id, generation:generation, action:"refresh") { [weak self] active in
        guard let self = self else { return }
        self.refreshingVaultOperations.remove(id)
        guard !active, self.vaultOperations[id] == generation else { return }
        self.vaultOperations.removeValue(forKey:id)
        self.stopVaultOperationTimerIfIdle()
      }
    }
  }

  private func stopVaultOperationTimerIfIdle() {
    if vaultOperations.isEmpty {
      vaultOperationTimer?.invalidate()
      vaultOperationTimer = nil
    }
  }

  private func startVaultOperationTimerIfNeeded() {
    guard vaultOperationTimer == nil else { return }
    let timer = Timer(timeInterval: 2, repeats: true) { [weak self] _ in
      self?.refreshVaultOperations()
    }
    vaultOperationTimer = timer
    RunLoop.main.add(timer, forMode: .common)
    RunLoop.main.add(timer, forMode: .modalPanel)
  }

  private func cancelVaultOperations() {
    vaultOperationEpoch += 1
    let operations = vaultOperations
    vaultOperations.removeAll()
    refreshingVaultOperations.removeAll()
    stopVaultOperationTimerIfIdle()
    for (id, generation) in operations {
      sendVaultOperation(id, generation:generation, action:"end")
    }
  }

  @objc private func appResignedActive() {
    refreshVaultOperations(force:true)
    // 验证弹窗和原生模态窗口也会暂时夺走焦点，返回时不能再次自动验证。
    foregroundUnlockArmed = !TouchIdGate.isAuthenticating && NSApp.modalWindow == nil
  }

  @objc private func appBecameActive() {
    refreshVaultOperations(force:true)
    guard foregroundUnlockArmed else { return }
    notifyAppForeground()
  }

  @objc private func mainWindowBecameKey(_ notification: Notification) {
    guard foregroundUnlockArmed,
      let window = notification.object as? NSWindow,
      window === (NSApp.delegate as? AppDelegate)?.mainFlutterWindow else { return }
    notifyAppForeground()
  }

  @objc private func mainWindowResignedKey(_ notification: Notification) {
    guard let window = notification.object as? NSWindow,
      window === (NSApp.delegate as? AppDelegate)?.mainFlutterWindow else { return }
    appResignedActive()
  }

  func notifyAppForeground() {
    guard isMainWindowForeground, TouchIdGate.automaticPromptsAllowed,
          !TouchIdGate.isAuthenticating, NSApp.modalWindow == nil else { return }
    foregroundUnlockArmed = false
    channel.invokeMethod("onAppForeground", arguments: nil)
  }

  private func applyInteractionSettings(_ settings: [String: Any] = AppPreferences.settings()) {
    shortcutController?.apply(settings)
    TouchIdGate.applyAutomaticPromptSettings(settings)
  }

  private func startInteractionServices() {
    NativePresentation.reload()
    DispatchQueue.global(qos: .utility).async { CredPivotGitSsh.refreshIfManaged() }
    shortcutController = CredPivotShortcuts { [weak self] action in
      if action == "lock" {
        (NSApp.delegate as? AppDelegate)?.lockFromMenu()
      } else {
        self?.channel.invokeMethod("onShortcut", arguments: action)
      }
    }
    applyInteractionSettings()
    sshAuthorizationTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
      guard let self = self, !self.pollingAuthorizations, !self.showingSshAuthorization,
            !self.showingPasskeyAuthorization, !TouchIdGate.isAuthenticating, NSApp.modalWindow == nil else { return }
      self.pollingAuthorizations = true
      let epoch = TouchIdGate.authenticationEpoch
      // Agent 忙碌时只延后本次查询，不能让周期轮询卡住主线程的指纹取消回调。
      DispatchQueue.global(qos: .userInitiated).async { [weak self] in
        let passkeys = LocalVaultUnlock.request(["type": "passkey_requests_pending"])?["requests"] as? [[String: Any]] ?? []
        var ssh: [[String: Any]] = []
        var terminal: [[String: Any]] = []
        if passkeys.isEmpty {
          ssh = LocalVaultUnlock.request(["type": "ssh_authorizations_pending"])?["requests"] as? [[String: Any]] ?? []
          if ssh.isEmpty {
            terminal = LocalVaultUnlock.request(["type": "terminal_connect_pending"])?["requests"] as? [[String: Any]] ?? []
          }
        }
        DispatchQueue.main.async { [weak self] in
          guard let self = self else { return }
          defer { self.pollingAuthorizations = false }
          guard epoch == TouchIdGate.authenticationEpoch else { return }
          self.consumePasskeyAuthorization(requests: passkeys)
          self.consumeSshAuthorization(requests: ssh)
          self.consumeTerminalConnection(requests: terminal)
        }
      }
    }
  }

  private func consumeTerminalConnection(requests: [[String: Any]]) {
    guard !showingSshAuthorization, !showingPasskeyAuthorization, !TouchIdGate.isAuthenticating,
          NSApp.modalWindow == nil, let request = requests.first, let id = request["id"] as? String else { return }
    showingSshAuthorization = true
    let previousApp = NSWorkspace.shared.frontmostApplication
    var finished = false
    var checking = false
    var authEpoch: UInt64?
    var alert: NSAlert?
    var timer: Timer?
    func finish(_ approved: Bool) {
      guard !finished else { return }
      finished = true
      timer?.invalidate(); timer = nil
      DispatchQueue.global(qos: .userInitiated).async {
        _ = LocalVaultUnlock.request(["type": "terminal_connect_resolve", "request_id": id, "approved": approved])
        DispatchQueue.main.async {
          self.showingSshAuthorization = false
          if NSApp.isActive, previousApp?.bundleIdentifier != Bundle.main.bundleIdentifier {
            if #available(macOS 14.0, *) {
              previousApp?.activate()
            } else {
              previousApp?.activate(options: [.activateIgnoringOtherApps])
            }
          }
        }
      }
    }
    func authenticate(_ reason: String, automatic: Bool = false, completion: @escaping (Bool) -> Void) {
      DispatchQueue.global(qos: .userInitiated).async {
        let status = LocalVaultUnlock.request(["type": "status"])
        DispatchQueue.main.async {
          guard !finished else { return }
          guard let status, !TouchIdGate.isAuthenticating, NSApp.modalWindow == nil else { finish(false); return }
          authEpoch = TouchIdGate.authenticationEpoch &+ 1
          TouchIdGate.shared.authenticateSensitiveOperation(reason: reason, preparedStatus: status, automatic: automatic) { ok in
            authEpoch = nil
            guard !finished else { return }
            completion(ok)
          }
        }
      }
    }
    func confirmPrompt(title: String, message: String = "") -> Bool {
      let prompt = NSAlert()
      alert = prompt
      prompt.messageText = title
      prompt.informativeText = message
      prompt.addButton(withTitle: NativePresentation.tr("common.continue"))
      prompt.addButton(withTitle: NativePresentation.tr("common.cancel"))
      NSApp.activate(ignoringOtherApps: true)
      let accepted = prompt.runModal() == .alertFirstButtonReturn
      alert = nil
      return accepted && !finished
    }
    func confirm(_ details: [String: Any]) {
      guard !finished, details["needs_unlock"] as? Bool == false else { finish(false); return }
      let message = NativePresentation.tr("server.terminal.confirmBody", arguments: [
        "label": details["label"] as? String ?? "", "host": details["host"] as? String ?? "",
        "port": String(describing: details["port"] ?? 22), "user": details["user"] as? String ?? "",
      ])
      guard confirmPrompt(title: NativePresentation.tr("server.terminal.confirmTitle"), message: message) else {
        finish(false); return
      }
      authenticate(NativePresentation.tr("server.terminal.verifyReason")) { finish($0) }
    }
    // 终端退出或请求超时后，关闭本次确认与验证，不留下迟到的授权。
    let monitor = Timer(timeInterval: 0.5, repeats: true) { _ in
      guard !finished, !checking else { return }
      checking = true
      DispatchQueue.global(qos: .userInitiated).async {
        let pending = LocalVaultUnlock.request(["type": "terminal_connect_pending"])?["requests"] as? [[String: Any]] ?? []
        DispatchQueue.main.async {
          checking = false
          guard !finished, !pending.contains(where: { $0["id"] as? String == id }) else { return }
          let ownsAuthentication = authEpoch != nil && (authEpoch == TouchIdGate.authenticationEpoch || !TouchIdGate.isAuthenticating)
          if let modal = NSApp.modalWindow, modal === alert?.window || ownsAuthentication {
            NSApp.abortModal(); modal.orderOut(nil)
          }
          if authEpoch == TouchIdGate.authenticationEpoch { TouchIdGate.invalidateInFlightAuthentication() }
          finish(false)
        }
      }
    }
    timer = monitor
    RunLoop.main.add(monitor, forMode: .common)
    RunLoop.main.add(monitor, forMode: .modalPanel)
    if request["needs_unlock"] as? Bool == true {
      let reason = NativePresentation.tr("server.terminal.unlockReason")
      let automatic = TouchIdGate.automaticPromptsAllowed
      guard automatic || confirmPrompt(title: reason) else { finish(false); return }
      authenticate(reason, automatic: automatic) { ok in
        guard ok else { finish(false); return }
        DispatchQueue.global(qos: .userInitiated).async {
          let pending = LocalVaultUnlock.request(["type": "terminal_connect_pending"])?["requests"] as? [[String: Any]] ?? []
          DispatchQueue.main.async {
            guard let details = pending.first(where: { $0["id"] as? String == id }) else { finish(false); return }
            confirm(details)
          }
        }
      }
    } else { confirm(request) }
  }

  private func consumeSshAuthorization(requests: [[String: Any]]) {
    guard !showingSshAuthorization, !showingPasskeyAuthorization, !TouchIdGate.isAuthenticating, NSApp.modalWindow == nil,
          let request = requests.first, let id = request["id"] as? String else { return }
    showingSshAuthorization = true
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    let policy = request["policy"] as? String ?? "confirm"
    if policy == "unlock", request["trusted_repository"] as? Bool == true, TouchIdGate.automaticPromptsAllowed {
      let repository = request["repository"] as? String ?? ""
      TouchIdGate.shared.authenticateSensitiveOperation(
        reason: NativePresentation.tr("ssh.git.trust.unlockReason", arguments: ["repository": repository]), automatic: true
      ) { [weak self] ok in
        _ = LocalVaultUnlock.request(["type": "ssh_authorization_resolve", "request_id": id, "approved": ok])
        self?.showingSshAuthorization = false
      }
      return
    }
    let candidates = request["candidates"] as? [[String: Any]] ?? []
    let picker = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 520, height: 28), pullsDown: false)
    let remember = NSButton(checkboxWithTitle: NativePresentation.tr("ssh.git.remember"), target: nil, action: nil)
    remember.state = .on
    remember.isEnabled = request["selection_source"] as? String != "reselect"
    if policy == "git_select" {
      for candidate in candidates {
        var title = "\(candidate["label"] as? String ?? "SSH") · \(candidate["partition"] as? String ?? "") · \(candidate["fingerprint"] as? String ?? "")"
        if let identity = candidate["commit_identity"] as? [String: Any],
           let name = identity["name"] as? String, !name.isEmpty,
           let email = identity["email"] as? String, !email.isEmpty {
          title += " · \(name) <\(email)>"
        }
        picker.addItem(withTitle: title)
      }
      let accessory = NSStackView(views: [picker, remember])
      accessory.orientation = .vertical; accessory.alignment = .leading; accessory.spacing = 8
      accessory.frame = NSRect(x: 0, y: 0, width: 520, height: 66)
      alert.accessoryView = accessory
    }
    alert.messageText = policy == "unlock" ? NativePresentation.tr("ssh.authorization.unlockTitle") : NativePresentation.tr("ssh.authorization.confirmTitle")
    var scope = policy == "session" ? NativePresentation.tr("ssh.authorization.sessionScope") : NativePresentation.tr("ssh.authorization.onceScope")
    let caller = request["caller"] as? String ?? NativePresentation.tr("common.unknownProcess")
    alert.informativeText = policy == "unlock"
      ? NativePresentation.tr("ssh.authorization.unlockBody", arguments: ["caller": caller])
      : NativePresentation.tr("ssh.authorization.signBody", arguments: ["label": request["key_label"] as? String ?? NativePresentation.tr("common.unknown"), "fingerprint": request["fingerprint"] as? String ?? "", "caller": caller, "scope": scope])
    if let repository = request["repository"] as? String, !repository.isEmpty {
      let reuseSeconds = (request["reuse_seconds"] as? NSNumber)?.uint64Value ?? 0
      if policy == "session", reuseSeconds > 0 {
        scope = NativePresentation.tr("ssh.git.authorization.reuseScope", arguments: ["minutes": String(reuseSeconds / 60)])
      }
      // 此信息来自受信任的 Git 适配器；普通 SSH 没有仓库上下文，继续使用原提示。
      let sources = ["local_memory": "ssh.git.source.localMemory", "remote_memory": "ssh.git.source.remoteMemory",
        "rule": "ssh.git.source.rule", "manual": "ssh.git.source.manual", "reselect": "ssh.git.source.reselect",
        "multiple_rules": "ssh.git.source.multipleRules", "no_rule": "ssh.git.source.noRule", "pending": "ssh.git.source.pending"]
      let source = NativePresentation.tr(sources[request["selection_source"] as? String ?? ""] ?? "ssh.git.source.pending")
      if policy == "unlock" {
        alert.informativeText = NativePresentation.tr("ssh.git.authorization.unlockBody", arguments: ["repository": repository, "caller": caller])
      } else if policy == "git_select" {
        alert.messageText = NativePresentation.tr("ssh.git.chooseTitle")
        alert.informativeText = NativePresentation.tr("ssh.git.chooseBody", arguments: ["repository": repository, "source": source])
        if candidates.contains(where: { $0["commit_identity"] is [String: Any] }) {
          alert.informativeText += "\n\n" + NativePresentation.tr("ssh.git.identity.remember")
        }
        if reuseSeconds > 0 {
          alert.informativeText += "\n\n" + NativePresentation.tr("ssh.git.authorization.chooseReuse", arguments: ["minutes": String(reuseSeconds / 60)])
        }
      } else {
        alert.messageText = NativePresentation.tr("ssh.git.authorization.signTitle")
        alert.informativeText = NativePresentation.tr("ssh.git.authorization.signBody", arguments: ["repository": repository,
          "source": source, "label": request["key_label"] as? String ?? NativePresentation.tr("common.unknown"),
          "fingerprint": request["fingerprint"] as? String ?? "", "caller": caller, "scope": scope])
      }
      if let rule = request["matched_rule"] as? String, !rule.isEmpty {
        alert.informativeText += "\n" + NativePresentation.tr("ssh.git.authorization.matchedRule", arguments: ["rule": rule])
      }
    }
    alert.informativeText += "\n\n" + NativePresentation.tr("ssh.authorization.verificationNotice")
    alert.addButton(withTitle: NativePresentation.tr("common.continue"))
    alert.addButton(withTitle: NativePresentation.tr("common.deny"))
    // runModal 使用独立运行循环；请求已断开或过期时主动关闭，避免留下失效弹窗。
    let expiry = Timer(timeInterval: 0.5, repeats: true) { _ in
      guard let pending = LocalVaultUnlock.request(["type": "ssh_authorizations_pending"])?["requests"] as? [[String: Any]],
            pending.contains(where: { $0["id"] as? String == id }) else {
        NSApp.abortModal()
        alert.window.orderOut(nil)
        return
      }
    }
    RunLoop.main.add(expiry, forMode: .modalPanel)
    let response = alert.runModal()
    expiry.invalidate()
    guard response == .alertFirstButtonReturn else {
      _ = LocalVaultUnlock.request(["type": "ssh_authorization_resolve", "request_id": id, "approved": false])
      showingSshAuthorization = false
      return
    }
    let selected = candidates.indices.contains(picker.indexOfSelectedItem) ? candidates[picker.indexOfSelectedItem] : [:]
    let complete: (Bool) -> Void = { [weak self] ok in
      _ = LocalVaultUnlock.request(["type": "ssh_authorization_resolve", "request_id": id, "approved": ok,
        "key_id": selected["id"] as? String ?? "", "remember": ok && policy == "git_select" && remember.state == .on])
      self?.showingSshAuthorization = false
    }
    if policy == "biometric" || (policy == "git_select" && selected["policy"] as? String == "biometric") {
      TouchIdGate.shared.authenticateForExtensionGate(
        reason: NativePresentation.tr("ssh.authorization.biometricReason"), automatic: false, completion: complete)
    } else {
      TouchIdGate.shared.authenticateSensitiveOperation(
        reason: NativePresentation.tr(policy == "unlock" ? "ssh.authorization.unlockReason" : "ssh.authorization.reason"),
        completion: complete)
    }
  }

  @objc private func selectPasskeyAccount(_ sender: NSButton) {
    for case let button as NSButton in sender.superview?.subviews ?? [] {
      button.state = button === sender ? .on : .off
    }
    updatePasskeyPartition?(sender.tag)
  }

  private func consumePasskeyAuthorization(requests: [[String: Any]]) {
    guard !showingPasskeyAuthorization, !showingSshAuthorization, !TouchIdGate.isAuthenticating, NSApp.modalWindow == nil,
          let request = requests.first, let id = request["id"] as? String else { return }
    showingPasskeyAuthorization = true
    defer { updatePasskeyPartition = nil }
    let create = request["create"] as? Bool == true
    let originUnverified = create && (request["origin_unverified"] as? Bool == true)
    let originWarning = request["origin_warning"] as? String ?? ""
    let canRetryOrigin = originUnverified && originWarning == "lookup_failed"
    let origin = request["origin"] as? String ?? ""
    let rpId = request["rp_id"] as? String ?? ""
    let candidates = request["candidates"] as? [[String: Any]] ?? []
    let alert = NSAlert()
    alert.messageText = NativePresentation.tr(originUnverified ? "passkey.authorization.originUnverifiedTitle"
      : (create ? "passkey.authorization.createTitle" : "passkey.authorization.loginTitle"))
    var website = NativePresentation.tr("passkey.authorization.website", arguments: ["origin": origin])
    if !rpId.isEmpty, URL(string: origin)?.host != rpId {
      website += "\n" + NativePresentation.tr("passkey.authorization.relyingParty", arguments: ["rpId": rpId])
    }
    let picker = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 380, height: 28), pullsDown: false)
    let partitionPicker = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 380, height: 28), pullsDown: false)
    var accountButtons: [NSButton] = []
    var accountIds = [""]
    if originUnverified {
      alert.alertStyle = .warning
      let message: String
      switch originWarning {
      case "lookup_failed":
        message = "passkey.authorization.originLookupFailed"
      case "not_authorized":
        message = "passkey.authorization.originNotAuthorized"
      default:
        message = "passkey.authorization.originUnverifiedBody"
      }
      alert.informativeText = website + "\n\n" + NativePresentation.tr(message)
    } else if create {
      let account = passkeyAccountLabel(request["username"] as? String ?? "", request["display_name"] as? String ?? "")
      alert.informativeText = website + "\n" + NativePresentation.tr("passkey.authorization.createBody", arguments: ["account": account])
      if request["login_candidates_unavailable"] as? Bool == true {
        alert.informativeText += "\n\n" + NativePresentation.tr("passkey.links.unavailable")
      }
      var labels = [NativePresentation.tr("passkey.links.none")]
      var accountPartitionIds: [String?] = [nil]
      let logins = request["login_candidates"] as? [[String: Any]] ?? []
      for (index, login) in logins.enumerated() {
        guard let loginId = login["id"] as? String, !loginId.isEmpty else { continue }
        let label = passkeyAccountLabel(login["username"] as? String ?? "", login["title"] as? String ?? "")
        let site = passkeyAccountLabel(login["origin"] as? String ?? "", "")
        let partition = login["partition_name"] as? String ?? ""
        let prefix = partition.isEmpty ? "" : "[\(partition)] "
        labels.append("\(index + 1). \(prefix)\(label) · \(site)")
        accountIds.append(loginId)
        accountPartitionIds.append(login["partition_id"] as? String)
      }
      // 直接显示可取消的单选列表，避免下拉菜单的跟踪循环挡住确认窗操作。
      let contentHeight = CGFloat(labels.count) * 32
      let listHeight = min(contentHeight, 192)
      let preferredLoginId = request["preferred_linked_login_id"] as? String ?? ""
      var defaultTag = 0
      if !preferredLoginId.isEmpty, let idx = accountIds.firstIndex(of: preferredLoginId), idx > 0 {
        defaultTag = idx
      }
      let choices = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: contentHeight))
      for (index, title) in labels.enumerated() {
        let button = NSButton(radioButtonWithTitle: title, target: self, action: #selector(selectPasskeyAccount(_:)))
        button.frame = NSRect(x: 0, y: contentHeight - CGFloat(index + 1) * 32, width: 360, height: 28)
        button.cell?.lineBreakMode = .byTruncatingTail
        button.toolTip = title
        button.tag = index
        button.state = index == defaultTag ? .on : .off
        choices.addSubview(button)
        accountButtons.append(button)
      }
      let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 380, height: listHeight))
      scroll.documentView = choices
      scroll.hasVerticalScroller = true
      scroll.autohidesScrollers = true
      scroll.drawsBackground = false
      let scrollY = min(contentHeight - listHeight, accountButtons[defaultTag].frame.minY)
      scroll.contentView.scroll(to: NSPoint(x: 0, y: scrollY))
      scroll.reflectScrolledClipView(scroll.contentView)
      let partitions = LocalVaultUnlock.request(["type": "vault_manage", "action": ["action": "partition_list"]])?["partitions"] as? [[String: Any]] ?? []
      for partition in partitions {
        partitionPicker.addItem(withTitle: partition["name"] as? String ?? "")
        partitionPicker.lastItem?.representedObject = partition["id"] as? String
      }
      if let personal = partitions.firstIndex(where: { $0["id"] as? String == "00000000-0000-4000-8000-000000000001" }) {
        partitionPicker.selectItem(at: personal)
      }
      var unlinkedPartition = partitionPicker.selectedItem
      let updatePartition: (Int) -> Void = { [accountPartitionIds] index in
        if partitionPicker.isEnabled {
          unlinkedPartition = partitionPicker.selectedItem
        }
        let linkedPartition = accountPartitionIds[index].flatMap { partitionId in
          partitionPicker.itemArray.first { $0.representedObject as? String == partitionId }
        }
        partitionPicker.select(index == 0 ? unlinkedPartition : linkedPartition)
        partitionPicker.isEnabled = index == 0
      }
      updatePasskeyPartition = updatePartition
      updatePartition(defaultTag)
      let accessory = NSView(frame: NSRect(x: 0, y: 0, width: 380, height: listHeight + 96))
      let label = NSTextField(labelWithString: NativePresentation.tr("passkey.links.label"))
      label.frame = NSRect(x: 0, y: listHeight + 74, width: 380, height: 20)
      let partitionLabel = NSTextField(labelWithString: NativePresentation.tr("sync.itemType.partition"))
      partitionLabel.frame = NSRect(x: 0, y: 32, width: 380, height: 20)
      scroll.frame.origin.y = 66
      accessory.addSubview(label)
      accessory.addSubview(scroll)
      accessory.addSubview(partitionLabel)
      accessory.addSubview(partitionPicker)
      alert.accessoryView = accessory
    } else {
      alert.informativeText = website + "\n\n" + NativePresentation.tr("native.consumePasskeyAuthorization.text.item3")
      for (index, candidate) in candidates.enumerated() {
        let label = passkeyAccountLabel(candidate["username"] as? String ?? "", candidate["display_name"] as? String ?? "")
        let partition = candidate["partition_name"] as? String ?? ""
        let prefix = partition.isEmpty ? "" : "[\(partition)] "
        picker.addItem(withTitle: "\(index + 1). \(prefix)\(label)")
        picker.lastItem?.representedObject = candidate["credential_id"] as? String
      }
      alert.accessoryView = picker
    }
    if !originUnverified {
      alert.addButton(withTitle: NativePresentation.tr(create ? "passkey.authorization.save" : "passkey.authorization.login"))
    } else if canRetryOrigin {
      alert.addButton(withTitle: NativePresentation.tr("passkey.authorization.retryOrigin"))
    }
    let skip = alert.addButton(withTitle: NativePresentation.tr(create ? "passkey.authorization.skip" : "passkey.authorization.useBrowser"))
    skip.keyEquivalent = ""
    let reject = alert.addButton(withTitle: NativePresentation.tr(create ? "common.deny" : "common.cancel"))
    reject.keyEquivalent = "\u{1b}"
    // 取消、跳转、锁库后关闭失效确认窗；实际签名前 Agent 还会再次校验请求。
    let expiry = Timer(timeInterval: 0.5, repeats: true) { _ in
      guard let pending = LocalVaultUnlock.request(["type": "passkey_requests_pending", "status_only": true])?["request_ids"] as? [String],
            pending.contains(id) else {
        NSApp.abortModal()
        alert.window.orderOut(nil)
        return
      }
    }
    RunLoop.main.add(expiry, forMode: .modalPanel)
    let previousApp = NSWorkspace.shared.frontmostApplication
    NSApp.activate(ignoringOtherApps: true)
    let decision = alert.runModal()
    expiry.invalidate()
    let useBrowser = decision == (originUnverified && !canRetryOrigin ? .alertFirstButtonReturn : .alertSecondButtonReturn)
    let retryOrigin = canRetryOrigin && decision == .alertFirstButtonReturn
    if create, useBrowser || retryOrigin, NSApp.isActive, previousApp?.bundleIdentifier != Bundle.main.bundleIdentifier {
      if #available(macOS 14.0, *) {
        previousApp?.activate()
      } else {
        previousApp?.activate(options: [.activateIgnoringOtherApps])
      }
    }
    let selected = create ? accountIds[accountButtons.first(where: { $0.state == .on })?.tag ?? 0]
      : (picker.selectedItem?.representedObject as? String ?? "")
    let destination = partitionPicker.selectedItem?.representedObject as? String ?? "00000000-0000-4000-8000-000000000001"
    let complete: (Bool) -> Void = { [weak self] approved in
      let result = LocalVaultUnlock.request(["type": "passkey_resolve", "request_id": id, "partition_id": destination,
        "approved": approved, "credential_id": create ? "" : selected,
        "linked_login_id": create ? selected : "", "use_browser": useBrowser, "retry_origin": retryOrigin])
      if approved && result?["resolved"] as? Bool == true { self?.channel.invokeMethod("onVaultChanged", arguments: nil) }
      self?.showingPasskeyAuthorization = false
    }
    guard !originUnverified, decision == .alertFirstButtonReturn else { complete(false); return }
    // WebAuthn 的 UV 标志对应本次真实验证，不借用浏览器会话或敏感操作宽限期。
    TouchIdGate.shared.authenticateForExtensionGate(
      reason: NativePresentation.tr(create ? NativePresentation.tr("passkey.authorization.createReason") : NativePresentation.tr("passkey.authorization.loginReason")),
      automatic: false, completion: complete)
  }

  private func passkeyAccountLabel(_ username: String, _ displayName: String) -> String {
    // 网站提供的名称只作标签，移除控制/方向字符，避免伪造弹窗中的网站说明。
    let raw = displayName.isEmpty || displayName == username ? username : "\(username) · \(displayName)"
    let safe = raw.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) &&
      ![0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069].contains(Int($0.value)) }
    return String(String.UnicodeScalarView(safe)).prefix(160).description
  }

  deinit {
    vaultOperationTimer?.invalidate()
    sshAuthorizationTimer?.invalidate()
    NotificationCenter.default.removeObserver(self)
  }

  @objc private func vaultLockedExternally() {
    DispatchQueue.main.async {
      self.cancelVaultOperations()
      CredPivotWebDAV.shared.cancel()
      GoogleDriveHTTP.shared.cancel()
      self.channel.invokeMethod("onVaultLocked", arguments: nil)
    }
  }

  static func publishVaultLocked() {
    NotificationCenter.default.post(name: .credPivotVaultLocked, object: nil)
  }

  private static let cloudKeyQueue=DispatchQueue(label:"io.credpivot.cloud-keychain")
  private func agentIsUnlocked() -> Bool {
    let resp = credpivotAgentRequestJsonString(#"{"type":"status"}"#)
    return resp.contains("\"unlocked\":true")
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "componentVersions":
      DispatchQueue.global(qos: .userInitiated).async {
        var info = ChromeHostInstaller.status()
        info["app_version"] = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        info["app_build"] = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
        let snapshot = info
        DispatchQueue.main.async { result(snapshot) }
      }
    case "beginVaultOperation":
      guard let args = call.arguments as? [String: Any],
            let generation = args["generation"] as? NSNumber else {
        result(nil); return
      }
      let id = UUID().uuidString.lowercased()
      let session = generation.uint64Value
      let epoch = vaultOperationEpoch
      sendVaultOperation(id, generation:session, action:"begin",
                         allowBackground:args["allow_background"] as? Bool == true) { active in
        guard active, epoch == self.vaultOperationEpoch else {
          if active { self.sendVaultOperation(id, generation:session, action:"end") }
          result(nil); return
        }
        self.vaultOperations[id] = session
        self.refreshVaultOperations()
        self.startVaultOperationTimerIfNeeded()
        result(id)
      }
    case "endVaultOperation":
      guard let id = call.arguments as? String,
            let generation = vaultOperations.removeValue(forKey:id) else { result(nil); return }
      stopVaultOperationTimerIfIdle()
      sendVaultOperation(id, generation:generation, action:"end") { _ in result(nil) }
    case "cancelVaultOperations":
      cancelVaultOperations()
      result(nil)
    case "isMainWindowForeground":
      let forAutomaticUnlock = call.arguments as? Bool == true
      result(isMainWindowForeground && !TouchIdGate.isAuthenticating && NSApp.modalWindow == nil &&
             (!forAutomaticUnlock || TouchIdGate.automaticPromptsAllowed))
    case "syncHostInfo":
      DispatchQueue.global(qos: .userInitiated).async {
        let status = LocalVaultUnlock.request(["type": "status"]) ?? [:]
        let info = AppPreferences.syncHostInfo(vaultId: status["vault_id"] as? String ?? "")
        DispatchQueue.main.async { result(info) }
      }
    case "setSyncHostName":
      guard let value = call.arguments as? String,
            let status = LocalVaultUnlock.request(["type": "status"]),
            status["unlocked"] as? Bool == true,
            let vaultId = status["vault_id"] as? String else {
        result(FlutterError(code: "locked", message: NativePresentation.tr("common.unlockFirst"), details: nil))
        return
      }
      let name = value.trimmingCharacters(in: .whitespacesAndNewlines)
      guard name.unicodeScalars.count <= 128,
            name.rangeOfCharacter(from: .controlCharacters) == nil else {
        result(FlutterError(code: "bad_args", message: NativePresentation.tr("vault.syncHost.invalid"), details: nil))
        return
      }
      var names = AppPreferences.settings()["sync_host_names"] as? [String: String] ?? [:]
      if name.isEmpty { names.removeValue(forKey: vaultId) } else { names[vaultId] = name }
      guard AppPreferences.update(["sync_host_names": names]) else {
        result(FlutterError(code: "settings", message: NativePresentation.tr("vault.syncHost.saveFailed"), details: nil))
        return
      }
      result(nil)
    case "webdavBootstrapRead", "webdavBootstrapTemplate", "webdavPublishTemplate", "webdavSettings", "webdavSave", "webdavTest", "webdavRead", "webdavReadRemoteVersion", "webdavLockHttp", "webdavPublish", "webdavProbe", "webdavRemove", "webdavCleanup", "webdavStorage", "webdavResumeMoves", "webdavSyncSettings":
      Task { @MainActor in CredPivotWebDAV.shared.handle(call, result:result) }
    case "cloudCredentialSigningReady":
      // Inspect only this running binary's signature, before asking for secrets or creating a local vault.
      result(CPSystemCloudSlots.signedGroup() != nil)
    case "cloudKitContainers","cloudKitIdentity","cloudKitRead","cloudKitPut":
      let method=call.method, args=call.arguments as? [String:Any] ?? [:]
      Task.detached {do{let value=try await CPPrivateCloud.run(method,args);DispatchQueue.main.async {result(value)}}
        catch{let c=CPPrivateCloud.code(error);DispatchQueue.main.async {result(FlutterError(code:c,message:nil,details:nil))}}}
    case "openHttpsUrl":
      guard let address = call.arguments as? String, let url = URL(string: address),
            url.scheme == "https", let host = url.host, !host.isEmpty,
            url.user == nil, url.password == nil else {
        result(false); return
      }
      result(NSWorkspace.shared.open(url))
    case "googleDriveCancelTransfers":
      DispatchQueue.main.async { GoogleDriveHTTP.shared.cancel(); result(nil) }
    case "googleDriveDeleteDiagnostic":
      if AppDelegate.isDebugBuild, let args = call.arguments as? [String: Any],
         let attempt = args["attempt"] as? Int, attempt > 0, let stage = args["stage"] as? String,
         ["start", "authorized", "current_start", "current_verified", "selection_verified",
          "snapshot_start", "snapshot_verified", "file_start", "file_metadata", "delete_response",
          "file_done", "done", "failed"].contains(stage) {
        let file = (args["file"] as? String).flatMap { $0.utf8.count <= 128 ? $0 : nil }
        let status = args["status"] as? Int ?? 0
        RemoteStorageDeleteLog(provider:"google_drive", attempt:String(attempt)).record(stage,
          file:file, status:(100...599).contains(status) ? status : 0,
          code:args["code"] as? String ?? "-", count:args["count"] as? Int ?? 0)
      }
      result(nil)
    case "googleDriveRequest":
      guard let args = call.arguments as? [String: Any] else {
        result(FlutterError(code: "bad_args", message: nil, details: nil)); return
      }
      DispatchQueue.main.async {
        let drive = GoogleDriveHTTP.shared
        // 与取消共用主队列，先固定代际，再让异步任务启动。
        let generation = drive.generation
        Task { @MainActor in
          do { result(try await drive.perform(args, generation:generation)) }
          catch is CancellationError {
            result(FlutterError(code: "sync.errors.locked", message: NativePresentation.tr("sync.errors.locked"), details: nil))
          } catch let failure as SyncHTTPTransfer.Failure {
            result(FlutterError(code: failure.rawValue, message: NativePresentation.tr(failure.rawValue), details: nil))
          } catch let error as URLError where error.code == .cancelled {
            result(FlutterError(code: "sync.errors.locked", message: NativePresentation.tr("sync.errors.locked"), details: nil))
          } catch is GoogleDriveRequestError {
            result(FlutterError(code: "bad_args", message: nil, details: nil))
          } catch {
            let key = SyncHTTPTransfer.errorKey(error)
            result(FlutterError(code: key, message: NativePresentation.tr(key), details: nil))
          }
        }
      }
    case "googleDriveOpenAuthorization":
      guard let value = call.arguments as? String, let url = URL(string: value),
            url.scheme == "https", url.host == "accounts.google.com", url.path == "/o/oauth2/v2/auth",
            url.port == nil, url.user == nil, url.password == nil, NSWorkspace.shared.open(url) else {
        result(FlutterError(code: "sync.googleDrive.authorization", message: nil, details: nil)); return
      }
      result(nil)
    case "googleDriveSha256":
      guard let bytes = call.arguments as? FlutterStandardTypedData else {
        result(FlutterError(code: "bad_args", message: nil, details: nil)); return
      }
      result(SHA256.hash(data: bytes.data).map { String(format: "%02x", $0) }.joined())
    case "s3ReadCredentials", "s3StoreCredentials", "s3ForgetCredentials", "cloudReadCredential", "cloudStoreCredential", "cloudForgetCredential":
      guard agentIsUnlocked(), let args = call.arguments as? [String:Any],
            let loc = args["location"] as? String, loc.utf8.count == 64,
            loc.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
            let payload = LocalVaultUnlock.request(["type":"app_settings_get"]),
            (payload["warning"] as? String ?? "").isEmpty,
            let config = payload["settings"] as? [String:Any] else {
        result(FlutterError(code:"sync.errors.locked",message:nil,details:nil)); return
      }
      if args["expected_vault_id"] != nil || args["expected_generation"] != nil {
        guard let id=args["expected_vault_id"] as? String, let gen=args["expected_generation"] as? NSNumber,
              let status=LocalVaultUnlock.request(["type":"status"]), status["unlocked"] as? Bool == true,
              status["vault_id"] as? String == id, status["vault_lock_generation"] as? NSNumber == gen else {
          result(FlutterError(code:"sync.errors.locked",message:nil,details:nil)); return
        }
      }
      let rev = call.method.hasPrefix("cloud")
      let read = call.method=="s3ReadCredentials" || call.method=="cloudReadCredential"
      let current = config[rev ? "revision_cloud" : "aws_s3"] as? [String:Any]
      let bound = current?["location"] as? String == loc
      let available = current == nil && !(config[rev ? "aws_s3" : "revision_cloud"] is [String:Any]) && !(config["webdav"] is [String:Any]) && !(config["google_drive"] is [String:Any])
      guard (args["only_if_unbound"] as? Bool != true || ((call.method=="s3ForgetCredentials" || call.method=="cloudForgetCredential") && available)), bound || (!read && available) else {
        result(FlutterError(code:"sync.errors.configuration",message:nil,details:nil)); return
      }
      guard let now=LocalVaultUnlock.request(["type":"status"]),let vault=now["vault_id"] as? String,
            let epoch=now["vault_lock_generation"] as? NSNumber,now["unlocked"] as? Bool==true else {
        result(FlutterError(code:"sync.errors.locked",message:nil,details:nil));return
      }
      // Never rebase a queued cleanup onto a newly opened vault, even if both use the same cloud location.
      if let expected=args["expected_vault_id"] as? String,
         expected != vault || (args["expected_generation"] as? NSNumber) != epoch {
        result(FlutterError(code:"sync.errors.locked",message:nil,details:nil));return
      }
      let op:CPCloudKeyOp
      if read {op = .read}
      else if call.method=="s3StoreCredentials" || call.method=="cloudStoreCredential" {
        guard let record=args["record"] as? String,!record.isEmpty,record.utf8.count<=32768 else{
          result(FlutterError(code:"sync.errors.configuration",message:nil,details:nil));return
        }
        op = .store(Data(record.utf8))
      } else {op = .forget}
      let strict=args["only_if_unbound"] as? Bool == true
      Self.cloudKeyQueue.async {
        let live = { () -> Bool in
          guard let s=LocalVaultUnlock.request(["type":"status"]),s["unlocked"] as? Bool==true,
             s["vault_id"] as? String==vault,s["vault_lock_generation"] as? NSNumber==epoch,
             let app=LocalVaultUnlock.request(["type":"app_settings_get"]),(app["warning"] as? String ?? "").isEmpty,
             let cfg=app["settings"] as? [String:Any] else{return false}
          let binding=cfg[rev ? "revision_cloud":"aws_s3"] as? [String:Any]
          let empty = !["revision_cloud","aws_s3","webdav","google_drive"].contains{cfg[$0] is [String:Any]}
          return strict ? empty : (binding?["location"] as? String==loc || (!read && empty))
        }
        do {
          let slots=try CPSystemCloudSlots(service:AppDelegate.keychainService(rev ? "io.credpivot.revision-cloud":"io.credpivot.aws-s3"),account:loc)
          let bytes=try CPCloudKeyMigration.run(op,slots:slots,current:live)
          guard live() else {throw CPCloudKeyError("sync.errors.locked")}
          let answer=bytes.flatMap{String(data:$0,encoding:.utf8)}
          if bytes != nil && answer == nil {throw CPCloudKeyError.conflict}
          DispatchQueue.main.async {if live(){result(answer)}else{result(FlutterError(code:"sync.errors.locked",message:nil,details:nil))}}
        } catch {
          let key=(error as? CPCloudKeyError)?.key ?? "sync.errors.keychain"
          DispatchQueue.main.async {result(FlutterError(code:key,message:NativePresentation.tr(key),details:nil))}
        }
      }
    case "googleDriveReadToken", "googleDriveWriteToken":
      guard let args = call.arguments as? [String: Any], let location = args["location"] as? String,
            location.utf8.count == 64, location.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
        result(FlutterError(code: "sync.errors.locked", message: nil, details: nil)); return
      }
      let compatibilityOnly = call.method == "googleDriveReadToken" && args["compatibility_only"] as? Bool == true
      if compatibilityOnly {
        let access = LocalVaultUnlock.response(["type":"sync_compatibility_access", "location":location])
        guard access?["type"] as? String == "ok" else {
          let key = access?["message"] as? String ?? "sync.errors.operation"
          result(FlutterError(code:key, message:NativePresentation.tr(key), details:nil)); return
        }
      } else if !agentIsUnlocked() {
        result(FlutterError(code: "sync.errors.locked", message: nil, details: nil)); return
      }
      var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: AppDelegate.keychainService("io.credpivot.google-drive"), kSecAttrAccount as String: location,
        kSecUseDataProtectionKeychain as String: false]
      let status: OSStatus
      if call.method == "googleDriveReadToken" {
        query[kSecReturnData as String] = true
        var value: CFTypeRef?
        status = SecItemCopyMatching(query as CFDictionary, &value)
        if status == errSecSuccess, let data = value as? Data {
          result(String(data: data, encoding: .utf8)); return
        }
      } else if let token = args["token"] as? String {
        let data = Data(token.utf8)
        let updated = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if updated == errSecItemNotFound {
          query[kSecValueData as String] = data
          status = SecItemAdd(query as CFDictionary, nil)
        } else { status = updated }
      } else {
        status = SecItemDelete(query as CFDictionary)
      }
      if status == errSecSuccess || status == errSecItemNotFound { result(nil) }
      else { result(FlutterError(code: "sync.errors.keychain", message: nil, details: nil)) }
    case "captureAppIntegrations":
      do {
        try CredPivotGitSsh.captureForReset()
        result(nil)
      } catch {
        result(FlutterError(code: "reset_integration", message: NativePresentation.tr("localReset.failed"), details: nil))
      }
    case "discardAppIntegrationCapture":
      CredPivotGitSsh.discardResetCapture()
      result(nil)
    case "undoAppIntegrations":
      do {
        try AppIntegrationReset.undo()
        result(nil)
      } catch {
        result(FlutterError(code: "reset_integration", message: NativePresentation.tr("localReset.integrationFailed"), details: nil))
      }
    case "clearLocalSecrets":
      LocalVaultUnlock.clearMaterial()
      let webdav: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: AppDelegate.keychainService("io.credpivot.webdav"), kSecUseDataProtectionKeychain as String: false]
      SecItemDelete(webdav as CFDictionary)
      var googleDrive = webdav
      googleDrive[kSecAttrService as String] = AppDelegate.keychainService("io.credpivot.google-drive")
      SecItemDelete(googleDrive as CFDictionary)
      if call.arguments as? String == "app", #available(macOS 13.0, *) {try? SMAppService.mainApp.unregister()}
      let resetEpoch=LocalVaultUnlock.request(["type":"status"])?["vault_lock_generation"] as? NSNumber
      Self.cloudKeyQueue.async {
        do {
          try CPSystemCloudSlots.reset(services:["io.credpivot.aws-s3","io.credpivot.revision-cloud"].map{AppDelegate.keychainService($0)}) {
            guard let resetEpoch,let status=LocalVaultUnlock.request(["type":"status"]) else{return false}
            return status["vault_lock_generation"] as? NSNumber==resetEpoch && status["unlocked"] as? Bool==false
          }
          DispatchQueue.main.async{result(nil)}
        } catch {
          let key=(error as? CPCloudKeyError)?.key ?? "sync.errors.keychain"
          DispatchQueue.main.async{result(FlutterError(code:key,message:NativePresentation.tr(key),details:nil))}
        }
      }
    case "webdavCancel":
      Task { @MainActor in CredPivotWebDAV.shared.cancel(); result(nil) }
    case "webdavTestCancel":
      Task { @MainActor in CredPivotWebDAV.shared.cancel(reason:"sync.test.cancelled"); result(nil) }
    case "startAgent":
      let code = CredPivotRustFFI.start()
      if code == 0 { NativePresentation.reload(); applyInteractionSettings() }
      result(code == 0 ? nil : FlutterError(code: "agent", message: "start failed", details: code))
    case "restartAgent":
      let code = CredPivotRustFFI.restart()
      if code == 0 { NativePresentation.reload(); applyInteractionSettings() }
      result(code == 0)
    case "agentIsRunning":
      // 其他请求可能持有 FFI 锁，周期存活检查不能在主线程等锁。
      DispatchQueue.global(qos: .userInitiated).async {
        let running = CredPivotRustFFI.isRunning()
        DispatchQueue.main.async { result(running) }
      }
    case "relaunchApp":
      AppRelauncher.relaunch(resetWarnings: call.arguments as? [String], result: result)
    case "recordShortcut":
      guard let args = call.arguments as? [String: Any],
            let name = args["name"] as? String,
            let bindings = args["bindings"] as? [String: String],
            ["search", "lock", "new"].contains(name), let controller = shortcutController else {
        result(FlutterError(code: "bad_args", message: NativePresentation.tr("native.handle.message"), details: nil))
        return
      }
      result(controller.record(name: name, bindings: bindings))
    case "sessionSyncWork":
      guard let args=call.arguments as? [String:Any], let generation=args["generation"] as? NSNumber,
            let request=args["request"] as? [String:Any], let type=request["type"] as? String,
            ["sync_prepare","sync_backup_for_plan","sync_apply_prepared","sync_apply"].contains(type) else {
        result(FlutterError(code:"bad_args",message:"invalid sync worker request",details:nil)); return
      }
      let epoch = vaultOperationEpoch
      // Rust block_on 在调用线程执行；Debug 同步链路会耗尽 GCD 工作线程的小栈。
      let worker = Thread {
        let reply: [String:Any]? = autoreleasepool {
          guard let data=try? JSONSerialization.data(withJSONObject:["type":"sync_session_work","generation":generation,"request":request]),
                let wire=String(data:data,encoding:.utf8),
                let response=credpivotAgentRequestJsonString(wire).data(using:.utf8)
          else { return nil }
          return (try? JSONSerialization.jsonObject(with:response)) as? [String:Any]
        }
        DispatchQueue.main.async {
          guard self.vaultOperationEpoch == epoch else { result(["type":"err","code":"locked","message":"stale sync session"]); return }
          guard let reply else { result(FlutterError(code:"sync_error",message:"sync.errors.operation",details:nil)); return }
          if ["sync_apply","sync_apply_prepared"].contains(type), reply["type"] as? String == "ok",
             (reply["payload"] as? [String:Any])?["vault_switched"] as? Bool == true {
            LocalVaultUnlock.enroll(allowBiometricPrompt:false) { result(reply) }
          } else { result(reply) }
        }
      }
      worker.name = "credpivot.sync.worker"
      worker.qualityOfService = .userInitiated
      worker.stackSize = 8 * 1024 * 1024
      worker.start()
    case "agentRequest":
      guard let json = call.arguments as? String else {
        result(FlutterError(code: "bad_args", message: "expected json string", details: nil))
        return
      }
      var requestObject: [String: Any]?
      if let data = json.data(using: .utf8) {
        requestObject = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
      }
      let requestType = requestObject?["type"] as? String ?? ""
      if ["lock", "vault_open_dir", "sync_bootstrap_activate", "local_reset"].contains(requestType) {
        TouchIdGate.invalidateInFlightAuthentication()
      }
      let action = (requestObject?["action"] as? [String: Any])?["action"] as? String
      if ["ping", "status", "sync_status", "sync_unchanged", "app_settings_get", "browser_mfa_pending", "sync_ciphertext_read", "sync_ciphertext_write"].contains(requestType) ||
         (requestType == "vault_manage" && action == "ssh_auth_log") {
        let noticeKey = LocalVaultUnlock.setupNoticeKey
        // 后台入口的解锁由对应请求协调，避免 Flutter 启动时再弹一次验证。
        let backgroundLaunch = AppDelegate.launchedForBrowser || AppDelegate.launchedForTerminal
        DispatchQueue.global(qos: .userInitiated).async {
          var response = credpivotAgentRequestJsonString(json)
          if requestType == "status", let responseData = response.data(using: .utf8),
             var object = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any],
             var payload = object["payload"] as? [String: Any] {
            let state = LocalVaultUnlock.configurationState
            let reconfigureKey = LocalVaultUnlock.reconfigurationNoticeKey
            let needsReconfiguration = state.biometryChanged || noticeKey == reconfigureKey
            payload["local_unlock_configured"] = state.configured
            payload["local_unlock_reconfigure"] = needsReconfiguration
            let messageKey = needsReconfiguration ? reconfigureKey : noticeKey
            payload["local_unlock_notice"] = messageKey.isEmpty ? "" : NativePresentation.tr(messageKey)
            payload["browser_background_launch"] = backgroundLaunch
            for (key, value) in AppPreferences.syncHostInfo(vaultId: payload["vault_id"] as? String ?? "") {
              payload[key] = value
            }
            object["payload"] = payload
            if let data = try? JSONSerialization.data(withJSONObject: object),
               let updated = String(data: data, encoding: .utf8) { response = updated }
          }
          let reply = response
          DispatchQueue.main.async { result(reply) }
        }
        return
      }
      if ["vault_export_bundle", "vault_inspect_bundle", "vault_import_bundle", "vault_verify_ovb", "vault_rehearse_ovb", "sync_check_compatibility", "sync_s3_verify", "restore_point_verify"].contains(requestType) {
        DispatchQueue.global(qos: .userInitiated).async {
          let response = credpivotAgentRequestJsonString(json)
          DispatchQueue.main.async {
            if let data = response.data(using: .utf8),
               let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               object["type"] as? String == "ok" {
              if requestType == "vault_export_bundle" { LocalVaultUnlock.persistPolicy() }
              if requestType == "vault_import_bundle" {
                NativePresentation.reload()
                self.applyInteractionSettings()
              }
            }
            result(response)
          }
        }
        return
      }
      let executeRequest = CredPivotRustFFI.submittedRequest(json)
      CredPivotRustFFI.perform({
        let previousSettings = requestType == "app_settings_set" ? AppPreferences.settings() : nil
        return (previousSettings, executeRequest())
      }) { reply in
        let previousSettings = reply.0
        var response = reply.1
        var refreshLocalUnlock = false
        if let data = json.data(using: .utf8),
           let request = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           response.contains("\"type\":\"ok\"") {
          switch request["type"] as? String {
          case "vault_create", "vault_create_from_template", "vault_create_at", "vault_security_rebuild":
            if request["type"] as? String == "vault_create_at", response.contains("\"active\":false") { break }
            Task { @MainActor in CredPivotWebDAV.shared.cancel(reason:"sync.errors.localControlChanged") }
            refreshLocalUnlock = true
            if request["type"] as? String == "vault_create_from_template" || request["template"] is [String: Any] {
              NativePresentation.reload()
              self.applyInteractionSettings()
            }
          case "sync_bootstrap_finish":
            if request["template"] is [String: Any] {
              NativePresentation.reload()
              self.applyInteractionSettings()
            }
          case "vault_change_password", "vault_reset_recovery_key":
            Task { @MainActor in CredPivotWebDAV.shared.cancel(reason:"sync.errors.localChanged") }
            refreshLocalUnlock = true
          case "vault_export_ovb", "vault_export_json": LocalVaultUnlock.persistPolicy()
          case "vault_open_dir", "sync_bootstrap_activate":
            if requestType == "sync_bootstrap_activate" {
              // A verified copy can exist even when activating it failed.
              guard let data = response.data(using: .utf8),
                    let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                    object["type"] as? String == "ok", let payload = object["payload"] as? [String: Any],
                    payload["bootstrap_activated"] as? Bool == true else { break }
            }
            LocalVaultUnlock.invalidate()
            Task { @MainActor in CredPivotWebDAV.shared.cancel() }
          case "sync_apply":
            if let data = response.data(using:.utf8),
               let object = try? JSONSerialization.jsonObject(with:data) as? [String:Any],
               let payload = object["payload"] as? [String:Any], payload["vault_switched"] as? Bool == true {
              refreshLocalUnlock = true
            }
          case "app_settings_set":
            var notices: [String] = []
            let next = AppPreferences.settings()
            if previousSettings?["webdav"] is [String:Any], next["webdav"] is NSNull || next["webdav"] == nil {
              Task { @MainActor in try? CredPivotWebDAV.shared.forgetPasswords() }
            }
            NativePresentation.reload()
            self.applyInteractionSettings(next)
            // 显式保存时也重试应用系统偏好，避免上次注册失败后只能反复切换开关。
            if let notice = LoginItemRegistrar.applyPreference() { notices.append(notice) }
            if let data = response.data(using: .utf8),
               var object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               var payload = object["payload"] as? [String: Any] {
              payload["platform_notice"] = notices.joined(separator: "\n")
              object["payload"] = payload
              if let updated = try? JSONSerialization.data(withJSONObject: object),
                 let text = String(data: updated, encoding: .utf8) { response = text }
            }
          default: break
          }
        }
        if refreshLocalUnlock {
          let reply = response
          // 改密时只更新本机解锁策略，后量子密钥的指纹验证留到下次主动解锁或配置。
          let allowBiometricPrompt = requestType != "sync_apply" && requestType != "vault_change_password"
          LocalVaultUnlock.enroll(allowBiometricPrompt: allowBiometricPrompt) { result(reply) }
        } else {
          result(response)
        }
      }
    case "lockVault":
      TouchIdGate.invalidateInFlightAuthentication()
      _ = credpivotAgentRequestJsonString(#"{"type":"lock"}"#)
      CredPivotPlatform.publishVaultLocked()
      result(nil)
    case "unlockRestoredPassword":
      guard let args=call.arguments as? [String:Any], let password=args["password"] as? String,
            let id=args["vault_id"] as? String, let gen=args["generation"] as? NSNumber else { result(false); return }
      LocalVaultUnlock.unlockPassword(password, expected:["expected_vault_id":id,"expected_generation":gen]) { result($0) }
    case "unlockPassword":
      guard let password = call.arguments as? String else {
        result(false)
        return
      }
      LocalVaultUnlock.unlockPassword(password) { result($0) }
    case "touchIdEncryptionStatus":
      result(LocalVaultUnlock.encryptionStatus())
    case "configureTouchIdEncryption":
      guard let args = call.arguments as? [String: String], let scheme = args["scheme"],
            let password = args["password"] else {
        result("failed")
        return
      }
      LocalVaultUnlock.configureEncryption(scheme, password: password) { result($0) }
    case "authenticateTouchId":
      let reason = (call.arguments as? String) ?? NativePresentation.tr("agent.authenticateTouchId.reason")
      TouchIdGate.shared.authenticateSensitiveOperation(reason: reason) { ok in
        DispatchQueue.main.async {
          result(ok)
        }
      }
    case "unlockTouchId", "unlockTouchIdAutomatically":
      LocalVaultUnlock.unlockBiometric(automatic: call.method == "unlockTouchIdAutomatically") { ok in result(ok) }
    case "registerLoginItem":
      let enabled = (call.arguments as? Bool) ?? true
      LoginItemRegistrar.setEnabled(enabled, result: result)
    case "loginItemStatus":
      result(LoginItemRegistrar.status())
    case "chromeHostStatus":
      result(ChromeHostInstaller.status())
    case "installChromeHost":
      let extId = call.arguments as? String
      result(ChromeHostInstaller.install(extensionId: extId))
    case "revealChromeExtensionDir":
      result(ChromeHostInstaller.revealExtensionDirectory())
    case "openChromeExtensionsPage":
      result(ChromeHostInstaller.openChromeExtensionsPage())
    case "installFirefoxHost":
      result(ChromeHostInstaller.installFirefoxHost())
    case "openFirefoxDebuggingPage":
      result(ChromeHostInstaller.openFirefoxDebuggingPage())
    case "sshIdentityAgentStatus":
      result(SshIdentityAgentHelper.status())
    case "gitSshStatus":
      DispatchQueue.global(qos: .userInitiated).async {
        let value = CredPivotGitSsh.status()
        DispatchQueue.main.async { result(value) }
      }
    case "prepareSshIdentityFile":
      guard let id = call.arguments as? String else { result(FlutterError(code: "bad_args", message: "SSH identity required", details: nil)); return }
      do { result(try CredPivotGitSsh.publicReference(id).path) }
      catch { result(FlutterError(code: "ssh", message: NativePresentation.tr("ssh.git.failed"), details: nil)) }
    case "gitSshConfigure", "gitSshConfigureAutomaticIdentity":
      guard LocalVaultUnlock.request(["type": "sync_control_authorize"]) != nil else {
        result(FlutterError(code: "auth_required", message: NativePresentation.tr("common.unlockFirst"), details: nil)); return
      }
      let enabled = call.arguments as? Bool == true
      let configureAutomaticIdentity = call.method == "gitSshConfigureAutomaticIdentity"
      DispatchQueue.global(qos: .userInitiated).async {
        do {
          let value: [String: Any]
          if configureAutomaticIdentity {
            value = try CredPivotGitSsh.configureAutomaticIdentity(enabled: enabled)
          } else {
            value = try CredPivotGitSsh.configure(enabled: enabled)
          }
          DispatchQueue.main.async { result(value) }
        } catch {
          let key = configureAutomaticIdentity ? "ssh.git.identity.automaticFailed" : "ssh.git.configureFailed"
          let message = ["SSHConfig", "IPCHelper"].contains((error as NSError).domain) ? error.localizedDescription : NativePresentation.tr(key)
          DispatchQueue.main.async { result(FlutterError(code: "git_ssh", message: message, details: nil)) }
        }
      }
    case "appendSshIdentityAgent":
      if !agentIsUnlocked() {
        result([
          "ok": false,
          "message": NativePresentation.tr("native.result.text"),
        ])
        return
      }
      result(SshIdentityAgentHelper.appendSnippet())
    case "removeSshIdentityAgent":
      result(SshIdentityAgentHelper.removeSnippet())
    case "syncMemorySample":
      guard let args=call.arguments as? [String:Any], let id=args["id"] as? Int, let step=args["step"] as? String else { result(nil); return }
      SyncMemorySamples.shared.update(id:id,step:step,stage:args["stage"] as? String) { value in
        DispatchQueue.main.async { result(value) }
      }
    case "residentMemoryBytes":
      result(ProcessMemory.residentBytes())
    case "pickDirectory":
      DispatchQueue.main.async {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.prompt = NativePresentation.tr("native.result.text.item2")
        result(panel.runModal() == .OK ? panel.url?.path : nil)
      }
    case "pickOpenFileOrDirectory":
      DispatchQueue.main.async {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        result(panel.runModal() == .OK ? panel.url?.path : nil)
      }
    case "pickOpenFile":
      DispatchQueue.main.async {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.data]
        panel.prompt = NativePresentation.tr("native.result.text.item3")
        result(panel.runModal() == .OK ? panel.url?.path : nil)
      }
    case "pickSaveFile":
      let defaultName = (call.arguments as? String) ?? "backup.ovb"
      DispatchQueue.main.async {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = defaultName
        panel.allowedContentTypes = [.data]
        panel.prompt = NativePresentation.tr("common.save")
        result(panel.runModal() == .OK ? panel.url?.path : nil)
      }
    case "readTextFile":
      guard let path = call.arguments as? String else {
        result(FlutterError(code: "bad_args", message: "path required", details: nil))
        return
      }
      do {
        let url = URL(fileURLWithPath: path)
        guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
          throw CocoaError(.fileReadUnknown)
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: 4 * 1024 * 1024 + 1) ?? Data()
        guard data.count <= 4 * 1024 * 1024, let text = String(data: data, encoding: .utf8) else {
          throw CocoaError(.fileReadCorruptFile)
        }
        result(text)
      } catch {
        result(FlutterError(code: "io", message: NativePresentation.tr("native.result.message"), details: nil))
      }
    case "showMainWindow":
      (NSApp.delegate as? AppDelegate)?.showMainWindow()
      result(nil)
    case "scanQrImage":
      let embeddedImage = (call.arguments as? [String: String])?["image"]
      DispatchQueue.main.async {
        let imageData: Data?
        let imageUrl: URL?
        if let embeddedImage = embeddedImage {
          guard embeddedImage.utf8.count <= 2 * 1024 * 1024,
                embeddedImage.hasPrefix("data:image/png;base64,") || embeddedImage.hasPrefix("data:image/jpeg;base64,"),
                let separator = embeddedImage.firstIndex(of: ","),
                let data = Data(base64Encoded: String(embeddedImage[embeddedImage.index(after: separator)...])) else {
            result(FlutterError(code: "qr", message: NativePresentation.tr("native.result.message.item2"), details: nil)); return
          }
          imageData = data; imageUrl = nil
        } else {
          let panel = NSOpenPanel()
          panel.allowedContentTypes = [.image]
          panel.allowsMultipleSelection = false
          guard panel.runModal() == .OK, let url = panel.url else { result([]); return }
          imageUrl = url; imageData = nil
        }
        DispatchQueue.global(qos: .userInitiated).async {
          do {
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            let handler = imageData.map { VNImageRequestHandler(data: $0, options: [:]) } ?? VNImageRequestHandler(url: imageUrl!)
            try handler.perform([request])
            let uris = (request.results ?? []).compactMap { $0.payloadStringValue }
              .filter { $0.lowercased().hasPrefix("otpauth://totp/") }
            DispatchQueue.main.async { result(uris) }
          } catch {
            DispatchQueue.main.async { result(FlutterError(code: "qr", message: NativePresentation.tr("native.result.message.item2"), details: nil)) }
          }
        }
      }
    case "writeTextFile":
      guard let args = call.arguments as? [String: String], let path = args["path"],
            let text = args["text"], let data = text.data(using: .utf8) else {
        result(FlutterError(code: "bad_args", message: "path and text required", details: nil)); return
      }
      // 明文私钥和语言文件均使用私有临时文件，原子替换，避免短暂的宽权限文件。
      let temporary = path + "." + UUID().uuidString + ".tmp"
      let fd = Darwin.open(temporary, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR)
      guard fd >= 0 else { result(FlutterError(code: "io", message: NativePresentation.tr("native.result.message.item3"), details: nil)); return }
      do {
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try handle.write(contentsOf: data)
        try handle.synchronize()
        try handle.close()
        guard Darwin.rename(temporary, path) == 0 else { throw CocoaError(.fileWriteUnknown) }
        result(nil)
      } catch {
        try? FileManager.default.removeItem(atPath: temporary)
        result(FlutterError(code: "io", message: NativePresentation.tr("native.result.message.item4"), details: nil))
      }
    case "copyConcealed":
      guard let args = call.arguments as? [String: Any],
            let secret = args["secret"] as? String,
            let expected = args["vault_lock_generation"] as? NSNumber else {
        result(FlutterError(code: "bad_args", message: "secret and vault session required", details: nil))
        return
      }
      let seconds = (AppPreferences.settings()["clipboard_clear_seconds"] as? NSNumber)?.doubleValue ?? 5
      // 在实际写剪贴板的主线程同步校验，不能只依赖 Flutter 已关闭旧弹窗。
      guard let status = LocalVaultUnlock.request(["type": "status"]),
            status["unlocked"] as? Bool == true else {
        result(FlutterError(code: "locked", message: NativePresentation.tr("common.unlockFirst"), details: nil)); return
      }
      guard let generation = status["vault_lock_generation"] as? NSNumber,
            generation.uint64Value == expected.uint64Value else {
        result(FlutterError(code: "clipboard_session_changed", message: NativePresentation.tr("common.operationFailed"), details: nil)); return
      }
      ConcealedPasteboard.copyConcealed(secret, clearAfterSeconds: seconds)
      result(nil)
    case "getTerminalPreference":
      result(TerminalLauncher.preferencePayload())
    case "setTerminalLaunchConfig":
      guard let args = call.arguments as? [String: Any] else {
        result(FlutterError(code: "bad_args", message: "map required", details: nil))
        return
      }
      result(TerminalLauncher.applyLaunchConfig(args) ? nil : FlutterError(code: "settings_write", message: NativePresentation.tr("native.result.message.item5"), details: nil))
    case "pickTerminalApplication":
      if let picked = TerminalLauncher.pickApplication() {
        result(picked)
      } else {
        result(nil)
      }
    case "setTerminalPreference":
      guard let id = call.arguments as? String else {
        result(FlutterError(code: "bad_args", message: "terminal id required", details: nil))
        return
      }
      TerminalLauncher.setLegacyPreset(id)
      result(nil)
    case "openSshInTerminal":
      guard let args = call.arguments as? [String: Any],
            let host = args["host"] as? String,
            let username = args["username"] as? String else {
        result(FlutterError(code: "bad_args", message: "host/username required", details: nil))
        return
      }
      let port = args["port"] as? Int ?? 22
      if let err = TerminalLauncher.openSsh(host: host, port: port, user: username, identityFile: args["identityFile"] as? String) {
        result(err)
      } else {
        result(nil)
      }
    case "terminalConnectCommand", "openSshConnection":
      guard let id = call.arguments as? String, UUID(uuidString: id) != nil,
            let status = LocalVaultUnlock.request(["type": "status"]),
            let vaultId = status["vault_id"] as? String, UUID(uuidString: vaultId) != nil else {
        result(FlutterError(code: "terminal_connect", message: NativePresentation.tr("server.terminal.unavailable"), details: nil))
        return
      }
      do {
        let executable = try TerminalConnectLauncher.install()
        let arguments = ["--vault", vaultId, "--connection", id]
        if call.method == "terminalConnectCommand" {
          result(([executable] + arguments).map { TerminalLauncher.shellQuoteForPlan($0) }.joined(separator: " "))
        } else {
          guard let appPath = TerminalLauncher.currentAppPath(), !appPath.isEmpty else {
            result(NativePresentation.tr("native.openInTerminal.text.item2"))
            return
          }
          result(TerminalLauncher.launchShellCommandLine(appPath: appPath, executable: executable, arguments: arguments))
        }
      } catch { result(FlutterError(code: "terminal_connect", message: error.localizedDescription, details: nil)) }
    case "materializeSshAskpass", "openSshWithAskpass":
      result(FlutterError(code: "ssh_transport_required", message: "旧版 SSH 入口已停用，请使用新版连接入口", details: nil))
    default:
      result(FlutterMethodNotImplemented)
    }
  }

}

// MARK: - Chrome 扩展指纹门槛

enum ExtensionGateCoordinator {
  private static var started = false
  private static var pending = false
  private static var handledRequest: String?
  private static var pendingContents: String?
  private static var pendingEpoch: UInt64?
  private static var notificationToken: Int32 = 0
  private static var activity: NSObjectProtocol?
  private static var pendingStartedAt: TimeInterval = 0

  static func start() {
    guard !started else { return }
    started = true
    NotificationCenter.default.addObserver(
      forName: NSApplication.didBecomeActiveNotification,
      object: nil,
      queue: .main
    ) { _ in
      consumePendingIfNeeded()
    }
    _ = notify_register_dispatch("com.credpivot.browser-verification", &notificationToken, .main) { _ in
      consumePendingIfNeeded()
      consumeBrowserClipboard()
    }
    let timer = Timer(timeInterval: 1.0, repeats: true) { _ in
      consumePendingIfNeeded()
    }
    RunLoop.main.add(timer, forMode: .common)
    RunLoop.main.add(timer, forMode: .modalPanel)
    consumePendingIfNeeded()
  }

  private static func consumeBrowserClipboard() {
    guard let request = LocalVaultUnlock.request(["type":"browser_clipboard_take"]),
          let id = request["id"] as? String, let secret = request["secret"] as? String else { return }
    let seconds = (AppPreferences.settings()["clipboard_clear_seconds"] as? NSNumber)?.doubleValue ?? 5
    let copied = ConcealedPasteboard.copyConcealed(secret, clearAfterSeconds: seconds)
    _ = LocalVaultUnlock.request(["type":"browser_clipboard_done","id":id,"copied":copied])
  }

  private static var pendingPath: URL {
    AppDelegate.dataDirectory.appendingPathComponent("extension_gate.pending")
  }

  private static func consumePendingIfNeeded() {
    let contents = try? String(contentsOf: pendingPath, encoding: .utf8)
    if pending {
      // 网页面板撤销了当前请求时，取消对应的系统弹窗；不能误取消其他 App 操作的验证。
      if contents != pendingContents || (pendingEpoch != nil && !TouchIdGate.isAuthenticating) {
        let epoch = pendingEpoch
        let obsoleteRequest = handledRequest
        CredPivotRustFFI.logBrowserAuth(6, since: pendingStartedAt)
        finishPending()
        if epoch == TouchIdGate.authenticationEpoch { TouchIdGate.invalidateInFlightAuthentication() }
        if let requestId = obsoleteRequest { cancelRequest(requestId) }
      } else {
        return
      }
    }
    guard let contents = contents, let data = contents.data(using: .utf8),
          let request = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
          let session = request["session_id"] as? String, UUID(uuidString: session) != nil,
          let requestId = request["request_id"] as? String, UUID(uuidString: requestId) != nil,
          requestId != handledRequest else { return }
    let age = Date().timeIntervalSince1970 * 1000 - ((request["created_ms"] as? NSNumber)?.doubleValue ?? 0)
    let manual = request["manual"] as? Bool == true
    let startedAt = ProcessInfo.processInfo.systemUptime
    CredPivotRustFFI.logBrowserAuth(1, since: startedAt)
    // 无法立即验证时结束本次请求，避免在用户离开页面后弹出。
    if (!manual && !TouchIdGate.automaticPromptsAllowed) || TouchIdGate.isAuthenticating || NSApp.modalWindow != nil ||
       age < 0 || age > 15_000 {
      handledRequest = requestId
      CredPivotRustFFI.logBrowserAuth(7, since: startedAt)
      cancelRequest(requestId)
      return
    }
    // 即使清理标记失败，同一请求也只提示一次。手动重试会携带新的请求标识，无需冷却等待。
    handledRequest = requestId
    pendingContents = contents
    pending = true
    pendingStartedAt = startedAt
    activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep,
                                                     reason: "CredPivot browser verification")
    // 状态预检可能等待 Agent 锁，不能占用展示弹窗、处理取消回调的主线程。
    DispatchQueue.global(qos: .userInitiated).async {
      let status = LocalVaultUnlock.request(["type": "status"])
      DispatchQueue.main.async {
        guard pendingContents == contents else { return }
        CredPivotRustFFI.logBrowserAuth(2, since: startedAt)
        let currentAge = Date().timeIntervalSince1970 * 1000 - ((request["created_ms"] as? NSNumber)?.doubleValue ?? 0)
        guard let status = status, !TouchIdGate.isAuthenticating, NSApp.modalWindow == nil,
              currentAge >= 0, currentAge <= 15_000,
              (try? String(contentsOf: pendingPath, encoding: .utf8)) == contents else {
          CredPivotRustFFI.logBrowserAuth(7, since: startedAt)
          finishPending(); cancelRequest(requestId)
          return
        }
        // LocalAuthentication 自行展示系统弹窗，不激活 App，避免打断 Chrome。
        TouchIdGate.shared.authenticateForExtensionGate(
          reason: NativePresentation.tr("browser.authorization.reason"), preparedStatus: status, automatic: !manual
        ) { ok in
          // 旧系统弹窗的迟到回调不能清除新请求的在途状态。
          guard pendingContents == contents else { return }
          CredPivotRustFFI.logBrowserAuth(ok ? 4 : 5, since: startedAt)
          finishPending()
          // 授权提交和清理也不能阻塞下一次手动验证；Agent 会核对独立请求标识。
          DispatchQueue.global(qos: .userInitiated).async {
            if ok {
              let granted = LocalVaultUnlock.request(["type": "extension_gate_grant", "session_id": session,
                                                      "request_id": requestId, "ttl_secs": 0]) != nil
              CredPivotRustFFI.logBrowserAuth(granted ? 8 : 9, since: startedAt)
            }
            _ = LocalVaultUnlock.request(["type": "extension_gate_cancel", "request_id": requestId])
          }
        }
        CredPivotRustFFI.logBrowserAuth(3, since: startedAt)
        if pendingContents == contents { pendingEpoch = TouchIdGate.authenticationEpoch }
      }
    }
  }

  private static func cancelRequest(_ requestId: String) {
    DispatchQueue.global(qos: .userInitiated).async {
      _ = LocalVaultUnlock.request(["type": "extension_gate_cancel", "request_id": requestId])
    }
  }

  private static func finishPending() {
    pending = false
    pendingEpoch = nil
    pendingContents = nil
    if let token = activity { ProcessInfo.processInfo.endActivity(token) }
    activity = nil
  }
}

// MARK: - 用户偏好统一由 Rust 校验和原子写入 settings.json

enum AppPreferences {
  static func syncHostInfo(vaultId: String) -> [String: String] {
    let localized = Host.current().localizedName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    let raw = localized.isEmpty ? ProcessInfo.processInfo.hostName : localized
    let scalars = Array(raw.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.prefix(128))
    let computer = String(String.UnicodeScalarView(scalars))
    let names = settings()["sync_host_names"] as? [String: String] ?? [:]
    let custom = names[vaultId] ?? ""
    return ["sync_host_name": custom.isEmpty ? computer : custom,
            "sync_host_name_override": custom, "computer_name": computer]
  }

  static func settings() -> [String: Any] {
    LocalVaultUnlock.request(["type": "app_settings_get"])?["settings"] as? [String: Any] ?? [:]
  }

  @discardableResult
  static func update(_ changes: [String: Any]) -> Bool {
    guard let payload = LocalVaultUnlock.request(["type": "app_settings_get"]),
          (payload["warning"] as? String ?? "").isEmpty,
          var current = payload["settings"] as? [String: Any] else { return false }
    current.merge(changes) { _, new in new }
    return LocalVaultUnlock.request(["type": "app_settings_set", "settings": current]) != nil
  }

}

// MARK: - 本机解锁（Secure Enclave + 登录钥匙串，不依赖共享钥匙串 entitlement）

enum LocalVaultUnlock {
  private enum Scheme: String {
    case standard = "p256"
    case quantum = "mlkem768"
  }

  private enum Failure: String, Error {
    case unsupportedSystem, unsupportedDevice, biometryUnavailable, quantumUnavailable
    case wrongPassword, cancelled, failed
  }

  private static let service = AppDelegate.keychainService("com.credpivot.macos.local-unlock.v1")
  private static let materialAccount = "encrypted-vmk"
  private static let policyAccount = "verification-policy"
  private static let quantumKeyPrefix = "mlkem-key-"
  private static let biometryStatePrefix = "\(ProcessInfo.processInfo.operatingSystemVersion.majorVersion):"
  static let reconfigurationNoticeKey = "vault.unlockTouchId.reconfigure"
  private(set) static var setupNoticeKey = ""

  static func clearMaterial() {
    TouchIdGate.invalidateInFlightAuthentication()
    let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service, kSecUseDataProtectionKeychain as String: false]
    SecItemDelete(query as CFDictionary)
    setupNoticeKey = ""
    // Debug 只清除自己的钥匙串记录，避免扫描 Release 仍在用的硬件密钥。
    guard !AppDelegate.isDebugBuild else { return }
    // dataRepresentation 只是引用。安全芯片里的密钥要按本应用能访问的 Secure Enclave 项删除。
    let enclave: [String: Any] = [kSecClass as String: kSecClassKey,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave]
    SecItemDelete(enclave as CFDictionary)
  }

  static func request(_ body: [String: Any]) -> [String: Any]? {
    guard let result = response(body), result["type"] as? String == "ok" else { return nil }
    return result["payload"] as? [String: Any]
  }

  static func response(_ body: [String: Any]) -> [String: Any]? {
    guard let data = try? JSONSerialization.data(withJSONObject: body),
          let json = String(data: data, encoding: .utf8),
          let response = credpivotAgentRequestJsonString(json).data(using: .utf8) else { return nil }
    return try? JSONSerialization.jsonObject(with: response) as? [String: Any]
  }

  static func responseAsync(_ body: [String: Any]) async -> [String: Any]? {
    await withCheckedContinuation { continuation in
      CredPivotRustFFI.perform({ response(body) }) { continuation.resume(returning: $0) }
    }
  }

  static func requestAsync(_ body: [String: Any]) async -> [String: Any]? {
    guard let reply = await responseAsync(body), reply["type"] as? String == "ok" else { return nil }
    return reply["payload"] as? [String: Any]
  }

  private static func query(_ account: String) -> [String: Any] {
    // 临时签名不能假定具有 Data Protection Keychain 的访问组权限。
    // 登录钥匙串中只保存 Secure Enclave 加密材料，绝不保存主密码或明文 VMK。
    [kSecClass as String: kSecClassGenericPassword,
     kSecAttrService as String: service, kSecAttrAccount as String: account,
     kSecUseDataProtectionKeychain as String: false]
  }

  private static func read(_ account: String, allowPrompt: Bool = false) throws -> Data? {
    var q = query(account)
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    let context = LAContext()
    context.interactionNotAllowed = !allowPrompt
    defer { context.invalidate() }
    q[kSecUseAuthenticationContext as String] = context
    var item: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data else { throw Failure.failed }
    return data
  }

  private static func write(_ account: String, data: Data) -> Bool {
    let q = query(account)
    let status = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    if status == errSecSuccess { return true }
    guard status == errSecItemNotFound else { return false }
    var add = q
    add[kSecValueData as String] = data
    return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
  }

  private static func currentRecord(allowPrompt: Bool = false) throws -> [String: String]? {
    guard let data = try read(materialAccount, allowPrompt: allowPrompt) else { return nil }
    return try JSONDecoder().decode([String: String].self, from: data)
  }

  private static func scheme(of record: [String: String]) throws -> Scheme {
    if record.count == 1, let selection = record["selection"].flatMap(Scheme.init(rawValue:)) { return selection }
    if record["version"] == "2", record["algorithm_suite"] == Scheme.quantum.rawValue { return .quantum }
    // 旧记录没有版本字段，按原字段和原 KDF 读取。
    if record["version"] == nil, record["algorithm_suite"] == nil,
       record["enclave_key"] != nil, record["ephemeral_public_key"] != nil { return .standard }
    throw Failure.failed
  }

  private static func quantumKeyAccount(for record: [String: String]) -> String? {
    guard (try? scheme(of: record)) == .quantum, let id = record["key_id"],
          UUID(uuidString: id)?.uuidString == id else { return nil }
    return quantumKeyPrefix + id
  }

  private static func removeUncommittedQuantumKey(_ record: [String: String]) {
    if let account = quantumKeyAccount(for: record) { SecItemDelete(query(account) as CFDictionary) }
  }

  private static func quantumBlocker() -> Failure? {
    guard #available(macOS 26.0, *) else { return .unsupportedSystem }
    return SecureEnclave.isAvailable ? nil : .unsupportedDevice
  }

  private static func readyForBiometrics() -> Bool {
    let context = LAContext()
    defer { context.invalidate() }
    return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) &&
      context.biometryType == .touchID
  }

  private static func usableRecord(_ record: [String: String]) -> Bool {
    guard record["binding"]?.isEmpty == false, let selected = try? scheme(of: record) else { return false }
    if selected == .standard { return true }
    guard quantumBlocker() == nil, let account = quantumKeyAccount(for: record) else { return false }
    return (try? read(account)) != nil
  }

  private static func quantumBiometryChanged(_ record: [String: String]) -> Bool {
    // 系统大版本升级也可能改变摘要，更新后由实际解封装重新确认。
    guard (try? scheme(of: record)) == .quantum, let enrolled = record["biometry_state"],
          enrolled.hasPrefix(biometryStatePrefix) else { return false }
    let context = LAContext()
    defer { context.invalidate() }
    if let current = biometryState(in: context) { return current != enrolled }
    var error: NSError?
    _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    return error?.domain == LAError.errorDomain && error?.code == LAError.Code.biometryNotEnrolled.rawValue
  }

  private static func biometryState(in context: LAContext) -> String? {
    context.domainState.biometry.stateHash.map { biometryStatePrefix + $0.base64EncodedString() }
  }

  static var configurationState: (configured: Bool, biometryChanged: Bool) {
    guard let record = try? currentRecord(), usableRecord(record), let policy = storedPolicy(),
          policy["binding"] as? String == record["binding"] else { return (false, false) }
    let changed = quantumBiometryChanged(record)
    return (!changed, changed)
  }

  static var configured: Bool { configurationState.configured }

  static func encryptionStatus() -> [String: String] {
    var status: [String: String] = [:]
    let blocker = quantumBlocker()
    if let blocker { status["quantum_blocker"] = blocker.rawValue }
    let record = try? currentRecord()
    let recordedScheme = record.flatMap { try? scheme(of: $0) }
    let selected = recordedScheme ?? (blocker == nil ? .quantum : .standard)
    status["scheme"] = selected.rawValue
    if record?["binding"]?.isEmpty == false, let recordedScheme {
      status["configured_scheme"] = recordedScheme.rawValue
    }
    return status
  }

  private static func storedPolicy() -> [String: Any]? {
    guard let data = try? read(policyAccount) else { return nil }
    return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
  }

  private static func removeQuantumKeys(except account: String?) {
    var q = query(materialAccount)
    q.removeValue(forKey: kSecAttrAccount as String)
    q[kSecReturnAttributes as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitAll
    let context = LAContext()
    context.interactionNotAllowed = true
    defer { context.invalidate() }
    q[kSecUseAuthenticationContext as String] = context
    var items: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &items) == errSecSuccess,
          let entries = items as? [[String: Any]] else { return }
    for entry in entries {
      guard let name = entry[kSecAttrAccount as String] as? String, name != account,
            name.hasPrefix(quantumKeyPrefix),
            UUID(uuidString: String(name.dropFirst(quantumKeyPrefix.count))) != nil else { continue }
      SecItemDelete(query(name) as CFDictionary)
    }
  }

  static func restorePolicy() {
    do {
      // 重启后清理未提交或已被替换的密钥。读取出错时保留现有项。
      if let record = try currentRecord() {
        let selected = try scheme(of: record)
        let account = quantumKeyAccount(for: record)
        if selected == .standard || account != nil || record["selection"] != nil {
          removeQuantumKeys(except: account)
        }
      } else {
        removeQuantumKeys(except: nil)
      }
    } catch {
      // 原记录无法读取，无法判断哪些密钥可以删除。
    }
    if request(["type": "status"])?["unlocked"] as? Bool == true { return }
    guard let policy = storedPolicy() else { return }
    _ = request(["type": "local_unlock_policy_set", "policy": policy])
  }

  static func invalidate() {
    TouchIdGate.invalidateInFlightAuthentication()
    if let record = try? currentRecord(), let scheme = try? scheme(of: record),
       let preference = try? JSONEncoder().encode(["selection": scheme.rawValue]),
       write(materialAccount, data: preference) {
      removeQuantumKeys(except: nil)
    }
    _ = SecItemDelete(query(policyAccount) as CFDictionary)
    _ = request(["type": "local_unlock_policy_set", "policy": ["binding": "", "last_master_ms": 0, "last_unlock_ms": 0]])
    setupNoticeKey = ""
  }

  @discardableResult
  static func persistPolicy() -> Bool {
    guard let material = request(["type": "local_unlock_material"])?["material"] as? [String: Any],
          let policy = material["policy"] as? [String: Any] else { return false }
    return savePolicy(policy)
  }

  private static func savePolicy(_ policy: [String: Any]) -> Bool {
    guard let data = try? JSONSerialization.data(withJSONObject: policy) else { return false }
    return write(policyAccount, data: data)
  }

  private static func p256WrappingKey(_ secret: SharedSecret, aad: Data) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: aad,
                                  sharedInfo: Data("CredPivot local unlock v1".utf8), outputByteCount: 32)
  }

  private static func quantumContext(binding: String, id: String, encapsulated: Data) -> Data {
    // binding 已包含保险库、控制配置和主密码槽。固定长度的 ID 同时标识本机槽和密钥。
    var aad = Data("CredPivot local unlock v2\0ML-KEM-768/HKDF-SHA256/AES-256-GCM\0".utf8)
    let bindingData = Data(binding.utf8)
    var length = UInt64(bindingData.count).bigEndian
    withUnsafeBytes(of: &length) { aad.append(contentsOf: $0) }
    aad.append(bindingData)
    aad.append(contentsOf: id.utf8)
    aad.append(contentsOf: SHA256.hash(data: encapsulated))
    return aad
  }

  @available(macOS 26.0, *)
  private static func sealQuantum(_ vmk: Data, binding: String, access: SecAccessControl) throws -> [String: String] {
    let creation = LAContext()
    creation.interactionNotAllowed = true
    defer { creation.invalidate() }
    let enclave: SecureEnclave.MLKEM768.PrivateKey
    do {
      enclave = try SecureEnclave.MLKEM768.PrivateKey(accessControl: access, authenticationContext: creation)
    } catch {
      let failure = error as NSError
      if failure.domain == NSOSStatusErrorDomain && failure.code == Int(errSecUnimplemented) {
        throw Failure.unsupportedDevice
      }
      throw Failure.quantumUnavailable
    }
    let encapsulation = try enclave.publicKey.encapsulate()
    let id = UUID().uuidString
    let salt = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    let aad = quantumContext(binding: binding, id: id, encapsulated: encapsulation.encapsulated)
    let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: encapsulation.sharedSecret, salt: salt, info: aad, outputByteCount: 32)
    let sealed = try AES.GCM.seal(vmk, using: key, authenticating: aad)
    guard let combined = sealed.combined,
          write(quantumKeyPrefix + id, data: enclave.dataRepresentation) else { throw Failure.failed }
    return ["version": "2", "algorithm_suite": Scheme.quantum.rawValue, "binding": binding,
            "key_id": id, "kem_encapsulated": encapsulation.encapsulated.base64EncodedString(),
            "kdf_salt": salt.base64EncodedString(), "sealed_vmk": combined.base64EncodedString()]
  }

  private static func sealStandard(_ vmk: Data, binding: String, access: SecAccessControl) throws -> [String: String] {
    let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let ephemeral = P256.KeyAgreement.PrivateKey()
    let secret = try ephemeral.sharedSecretFromKeyAgreement(with: enclave.publicKey)
    let aad = Data(binding.utf8)
    let sealed = try AES.GCM.seal(vmk, using: p256WrappingKey(secret, aad: aad), authenticating: aad)
    guard let combined = sealed.combined else { throw Failure.failed }
    return ["enclave_key": enclave.dataRepresentation.base64EncodedString(),
            "ephemeral_public_key": ephemeral.publicKey.x963Representation.base64EncodedString(),
            "sealed_vmk": combined.base64EncodedString(), "binding": binding]
  }

  private static func open(_ record: [String: String], context: LAContext) throws -> Data {
    guard let binding = record["binding"], !binding.isEmpty,
          let sealed = record["sealed_vmk"].flatMap({ Data(base64Encoded: $0) }), sealed.count == 60 else {
      throw Failure.failed
    }
    let box = try AES.GCM.SealedBox(combined: sealed)
    switch try scheme(of: record) {
    case .standard:
      guard let enclaveData = record["enclave_key"].flatMap({ Data(base64Encoded: $0) }),
            let publicData = record["ephemeral_public_key"].flatMap({ Data(base64Encoded: $0) }),
            publicData.count == 65 else { throw Failure.failed }
      let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: enclaveData,
                                                                  authenticationContext: context)
      let publicKey = try P256.KeyAgreement.PublicKey(x963Representation: publicData)
      let secret = try enclave.sharedSecretFromKeyAgreement(with: publicKey)
      let aad = Data(binding.utf8)
      return try AES.GCM.open(box, using: p256WrappingKey(secret, aad: aad), authenticating: aad)
    case .quantum:
      guard #available(macOS 26.0, *), let id = record["key_id"],
            let account = quantumKeyAccount(for: record), let enclaveData = try read(account),
            let encapsulated = record["kem_encapsulated"].flatMap({ Data(base64Encoded: $0) }), encapsulated.count == 1088,
            let salt = record["kdf_salt"].flatMap({ Data(base64Encoded: $0) }), salt.count == 32 else {
        throw Failure.failed
      }
      let enclave = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: enclaveData, authenticationContext: context)
      let secret = try enclave.decapsulate(encapsulated)
      let aad = quantumContext(binding: binding, id: id, encapsulated: encapsulated)
      let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, salt: salt, info: aad, outputByteCount: 32)
      return try AES.GCM.open(box, using: key, authenticating: aad)
    }
  }

  private static func biometricOperation<T>(reason: String, work: @escaping (LAContext) throws -> T,
                                            discardLateResult: @escaping (T) -> Void = { _ in },
                                            completion: @escaping (Result<T, Error>, Bool) -> Void) {
    let context = LAContext()
    context.localizedReason = NativePresentation.tr(reason)
    context.localizedFallbackTitle = ""
    context.touchIDAuthenticationAllowableReuseDuration = 0
    let epoch = TouchIdGate.beginAuthentication(context: context)
    let deadline = DispatchTime.now() + .seconds(120)
    // 超时与系统回调都在主线程完成，超时后的结果只做清理。
    var reply: ((Result<T, Error>, Bool) -> Void)? = completion
    let timeout = DispatchWorkItem {
      guard let send = reply else { return }
      reply = nil
      if TouchIdGate.isAuthenticating && TouchIdGate.authenticationEpoch == epoch {
        TouchIdGate.invalidateInFlightAuthentication()
      }
      send(.failure(Failure.cancelled), false)
    }
    DispatchQueue.main.asyncAfter(deadline: deadline, execute: timeout)
    DispatchQueue.global(qos: .userInitiated).async {
      let outcome = Result { try work(context) }
      DispatchQueue.main.async {
        guard let send = reply else {
          if case .success(let value) = outcome { discardLateResult(value) }
          return
        }
        reply = nil
        timeout.cancel()
        let current = TouchIdGate.endAuthentication(epoch) && DispatchTime.now() < deadline
        context.invalidate()
        send(outcome, current)
      }
    }
  }

  private static func enroll(as requested: Scheme?, allowBiometricPrompt: Bool = true,
                             completion: @escaping (Failure?) -> Void) {
    guard !TouchIdGate.isAuthenticating else { completion(.failed); return }
    let epoch = TouchIdGate.authenticationEpoch
    CredPivotRustFFI.perform({
      (request(["type":"status"])?["vault_lock_generation"] as? NSNumber,
       request(["type":"local_unlock_material"])?["material"] as? [String:Any])
    }) { prepared in
      guard epoch == TouchIdGate.authenticationEpoch else { completion(.cancelled); return }
      enrollPrepared(as: requested, allowBiometricPrompt: allowBiometricPrompt,
        generation: prepared.0, material: prepared.1, completion: completion)
    }
  }

  private static func enrollPrepared(as requested: Scheme?, allowBiometricPrompt: Bool,
                                     generation: NSNumber?, material: [String: Any]?,
                                     completion: @escaping (Failure?) -> Void) {
    guard !TouchIdGate.isAuthenticating, let generation, let material,
          let policy = material["policy"] as? [String: Any],
          let binding = policy["binding"] as? String, !binding.isEmpty,
          let encoded = material["vmk"] as? String else { completion(.failed); return }
    let previous: [String: String]?
    let selected: Scheme
    do {
      if let requested {
        previous = nil
        selected = requested
      } else {
        previous = try currentRecord(allowPrompt: allowBiometricPrompt)
        if let previous { selected = try scheme(of: previous) }
        else { selected = quantumBlocker() == nil ? .quantum : .standard }
      }
    } catch { completion(.failed); return }
    if selected == .quantum, let blocker = quantumBlocker() { completion(blocker); return }
    if requested == nil, selected == .quantum, let previous,
       previous["binding"] == binding, usableRecord(previous) {
      if quantumBiometryChanged(previous) { setupNoticeKey = reconfigurationNoticeKey }
      completion(savePolicy(policy) ? nil : .failed)
      return
    }
    let verify = selected == .quantum || (requested != nil && allowBiometricPrompt)
    if verify && !allowBiometricPrompt {
      completion(savePolicy(policy) ? nil : .failed)
      return
    }
    if verify && !readyForBiometrics() { completion(.biometryUnavailable); return }
    biometricOperation(reason: "settings.security.touchIdEncryption.verify", work: { context in
      guard SecureEnclave.isAvailable, var vmk = Data(base64Encoded: encoded), vmk.count == 32,
            let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                        [.privateKeyUsage, .biometryCurrentSet], nil) else {
        throw Failure.failed
      }
      defer { vmk.resetBytes(in: 0..<vmk.count) }
      var candidate: [String: String]
      switch selected {
      case .standard:
        candidate = try sealStandard(vmk, binding: binding, access: access)
      case .quantum:
        guard #available(macOS 26.0, *) else { throw Failure.unsupportedSystem }
        candidate = try sealQuantum(vmk, binding: binding, access: access)
      }
      if verify {
        do {
          var recovered = try open(candidate, context: context)
          defer { recovered.resetBytes(in: 0..<recovered.count) }
          guard recovered == vmk else { throw Failure.failed }
          if selected == .quantum {
            candidate["biometry_state"] = biometryState(in: context)
          }
        } catch {
          removeUncommittedQuantumKey(candidate)
          throw error
        }
      }
      return candidate
    }, discardLateResult: removeUncommittedQuantumKey, completion: { outcome, current in
      switch outcome {
      case .success(let candidate):
        guard current else { removeUncommittedQuantumKey(candidate); completion(.cancelled); return }
        let epoch = TouchIdGate.authenticationEpoch
        CredPivotRustFFI.perform({
          (request(["type":"status"]), request(["type":"local_unlock_material"])?["material"] as? [String:Any])
        }) { checked in
          // 后台核对后仍须检查验证代次；锁定/切库不能提交迟到的本机密钥。
          let status = checked.0, fresh = checked.1
          guard epoch == TouchIdGate.authenticationEpoch, status?["unlocked"] as? Bool == true,
                status?["vault_lock_generation"] as? NSNumber == generation,
                let fresh, let freshPolicy = fresh["policy"] as? [String: Any],
                freshPolicy["binding"] as? String == binding, fresh["vmk"] as? String == encoded,
                let data = try? JSONEncoder().encode(candidate), savePolicy(freshPolicy),
                write(materialAccount, data: data) else {
            removeUncommittedQuantumKey(candidate)
            completion(epoch == TouchIdGate.authenticationEpoch ? .failed : .cancelled)
            return
          }
          removeQuantumKeys(except: quantumKeyAccount(for: candidate))
          setupNoticeKey = ""
          completion(nil)
        }
      case .failure(let error):
        if !current || TouchIdGate.isUserCancellation(error) {
          completion(.cancelled)
        } else if requested == nil, previous == nil, (error as? Failure) == .unsupportedDevice {
          enroll(as: .standard, allowBiometricPrompt: false, completion: completion)
        } else {
          completion(error as? Failure ?? .failed)
        }
      }
    })
  }

  static func enroll(allowBiometricPrompt: Bool = true, completion: @escaping () -> Void) {
    enroll(as: nil, allowBiometricPrompt: allowBiometricPrompt) { failure in
      if setupNoticeKey != reconfigurationNoticeKey {
        setupNoticeKey = failure == nil ? "" : "native.enroll.text"
      }
      completion()
    }
  }

  static func configureEncryption(_ rawScheme: String, password: String, completion: @escaping (String) -> Void) {
    guard let scheme = Scheme(rawValue: rawScheme), !TouchIdGate.isAuthenticating else {
      completion(Failure.failed.rawValue)
      return
    }
    if scheme == .quantum, let blocker = quantumBlocker() { completion(blocker.rawValue); return }
    guard request(["type": "verify_master_password", "password": password])?["verified"] as? Bool == true else {
      completion(Failure.wrongPassword.rawValue)
      return
    }
    TouchIdGate.resetAutomaticPromptCancellations()
    enroll(as: scheme) { failure in
      completion(failure?.rawValue ?? "ok")
    }
  }

  static func unlockPassword(_ password: String, expected: [String:Any] = [:], completion: @escaping (Bool) -> Void) {
    let epoch = TouchIdGate.beginAuthentication()
    Task { @MainActor in
      let status = await requestAsync(["type":"status"])
      guard TouchIdGate.authenticationEpoch == epoch,
            let id = status?["vault_id"] as? String,
            let generation = status?["vault_lock_generation"] as? NSNumber else {
        _ = TouchIdGate.endAuthentication(epoch)
        completion(false); return
      }
      // 普通解锁也绑定排队前的库与代次；恢复入口传入的绑定不能被当前状态覆盖。
      let binding = expected.isEmpty ? ["expected_vault_id":id,"expected_generation":generation] : expected
      let requestBody = binding.merging(["type":"unlock_password","password":password]) { _, value in value }
      let unlocked = await requestAsync(requestBody)?["unlocked"] as? Bool == true
      guard TouchIdGate.endAuthentication(epoch), unlocked else { completion(false); return }
      TouchIdGate.resetAutomaticPromptCancellations()
      enroll {
        let enrolledEpoch = TouchIdGate.authenticationEpoch
        Task { @MainActor in
          let current = await requestAsync(["type":"status"])
          completion(enrolledEpoch == TouchIdGate.authenticationEpoch && current?["unlocked"] as? Bool == true &&
            current?["vault_id"] as? String == id && current?["vault_lock_generation"] as? NSNumber == generation)
        }
      }
    }
  }

  static func verifyPassword(_ password: String, completion: @escaping (Bool) -> Void) {
    TouchIdGate.invalidateInFlightAuthentication()
    let unlocked = request(["type": "status"])?["unlocked"] as? Bool == true
    let type = unlocked ? "verify_master_password" : "unlock_password"
    let success = unlocked ? "verified" : "unlocked"
    guard request(["type": type, "password": password])?[success] as? Bool == true else {
      completion(false)
      return
    }
    TouchIdGate.resetAutomaticPromptCancellations()
    // 后台授权已通过主密码，留待 App 前台解锁或设置时验证新密钥。
    enroll(allowBiometricPrompt: false) { completion(request(["type": "status"])?["unlocked"] as? Bool == true) }
  }

  static func unlockBiometric(preparedStatus: [String: Any]? = nil, automatic: Bool = false,
                              completion: @escaping (Bool) -> Void) {
    let status = preparedStatus ?? request(["type": "status"]) ?? [:]
    guard !TouchIdGate.isAuthenticating,
          !automatic || TouchIdGate.automaticPromptsAllowed,
          status["master_password_required"] as? Bool == false,
          let generation = status["vault_lock_generation"] as? NSNumber,
          let record = try? currentRecord(), usableRecord(record),
          let binding = record["binding"],
          let policy = storedPolicy(),
          policy["binding"] as? String == binding else { completion(false); return }
    if quantumBiometryChanged(record) {
      setupNoticeKey = reconfigurationNoticeKey
      completion(false)
      return
    }
    let quantum = (try? scheme(of: record)) == .quantum
    biometricOperation(reason: "auth.biometric.unlockReason", work: { context in
      let vmk = try open(record, context: context)
      let state = quantum ? biometryState(in: context) : nil
      return (vmk: vmk, biometryState: state)
    }, completion: { outcome, current in
      switch outcome {
      case .success(let unlocked):
        var vmk = unlocked.vmk
        defer { vmk.resetBytes(in: 0..<vmk.count) }
        guard current else { completion(false); return }
        let material: [String: Any] = ["vmk": vmk.base64EncodedString(), "policy": policy]
        let ok = request(["type": "unlock_local", "material": material,
                          "expected_lock_generation": generation])?["unlocked"] as? Bool == true
        if ok {
          TouchIdGate.resetAutomaticPromptCancellations()
          persistPolicy()
          setupNoticeKey = ""
          // 旧后量子记录和跨系统大版本的记录，在实际解封装成功后补记指纹状态。
          if let state = unlocked.biometryState, state != record["biometry_state"],
             (try? currentRecord()) == record {
            var updated = record
            updated["biometry_state"] = state
            if let data = try? JSONEncoder().encode(updated) { _ = write(materialAccount, data: data) }
          }
        }
        completion(ok)
      case .failure(let error):
        if current && automatic { TouchIdGate.recordAutomaticPromptCancellation(error) }
        completion(false)
      }
    })
  }
}

final class TouchIdGate {
  static let shared = TouchIdGate()
  static var isAuthenticating = false
  private(set) static var authenticationEpoch: UInt64 = 0
  private static var activeContext: LAContext?
  private static var automaticPromptCancellationLimit = 3
  private static var automaticPromptCancellations = 0

  static var automaticPromptsAllowed: Bool { automaticPromptCancellations < automaticPromptCancellationLimit }

  static func applyAutomaticPromptSettings(_ settings: [String: Any]) {
    automaticPromptCancellationLimit = settings["automatic_touch_id_cancel_limit"] as? Int ?? 3
  }

  static func resetAutomaticPromptCancellations() { automaticPromptCancellations = 0 }

  static func recordAutomaticPromptCancellation(_ error: Error?) {
    if isUserCancellation(error) { automaticPromptCancellations += 1 }
  }

  static func isUserCancellation(_ error: Error?) -> Bool {
    // Secure Enclave 解锁也可能把用户取消包装为 Security 错误。
    var current = error.map { $0 as NSError }
    while let failure = current {
      if (failure.domain == LAError.errorDomain && failure.code == LAError.Code.userCancel.rawValue) ||
         (failure.domain == NSOSStatusErrorDomain && failure.code == Int(errSecUserCanceled)) {
        return true
      }
      current = failure.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return false
  }

  static func invalidateInFlightAuthentication() {
    authenticationEpoch &+= 1
    activeContext?.invalidate()
    activeContext = nil
    isAuthenticating = false
  }

  static func beginAuthentication(context: LAContext? = nil) -> UInt64 {
    authenticationEpoch &+= 1
    activeContext?.invalidate()
    activeContext = context
    isAuthenticating = true
    return authenticationEpoch
  }

  static func endAuthentication(_ epoch: UInt64) -> Bool {
    guard epoch == authenticationEpoch else { return false }
    isAuthenticating = false
    activeContext = nil
    return true
  }

  private func askMasterPassword(reason: String, completion: @escaping (Bool) -> Void) {
    let epoch = TouchIdGate.beginAuthentication()
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.messageText = NativePresentation.tr("auth.masterPassword.title")
    alert.informativeText = reason
    let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
    field.placeholderString = NativePresentation.tr("auth.masterPassword.placeholder")
    alert.accessoryView = field
    alert.addButton(withTitle: NativePresentation.tr("auth.verify"))
    alert.addButton(withTitle: NativePresentation.tr("common.cancel"))
    alert.window.initialFirstResponder = field
    let accepted = alert.runModal() == .alertFirstButtonReturn
    defer { field.stringValue = "" }
    guard TouchIdGate.endAuthentication(epoch), accepted else { completion(false); return }
    LocalVaultUnlock.verifyPassword(field.stringValue, completion: completion)
  }

  func authenticateForExtensionGate(reason: String, preparedStatus: [String: Any]? = nil, automatic: Bool,
                                    completion: @escaping (Bool) -> Void) {
    authenticate(reason: reason, allowReuse: false, preparedStatus: preparedStatus, automatic: automatic, completion: completion)
  }

  func authenticateSensitiveOperation(reason: String, preparedStatus: [String: Any]? = nil,
                                      automatic: Bool = false, completion: @escaping (Bool) -> Void) {
    authenticate(reason: reason, allowReuse: true, preparedStatus: preparedStatus, automatic: automatic, completion: completion)
  }

  private func authenticate(reason: String, allowReuse: Bool, preparedStatus: [String: Any]?, automatic: Bool,
                            completion: @escaping (Bool) -> Void) {
    let localizedReason = NativePresentation.tr(reason)
    guard !TouchIdGate.isAuthenticating else { completion(false); return }
    let status = preparedStatus ?? LocalVaultUnlock.request(["type": "status"]) ?? [:]
    if allowReuse && status["sensitive_auth_active"] as? Bool == true { completion(true); return }
    if status["master_password_required"] as? Bool != false {
      askMasterPassword(reason: localizedReason, completion: completion)
      return
    }
    guard !automatic || TouchIdGate.automaticPromptsAllowed else { completion(false); return }
    if status["unlocked"] as? Bool != true {
      let context = LAContext()
      var error: NSError?
      if !LocalVaultUnlock.configured || !context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
        askMasterPassword(reason: localizedReason, completion: completion)
      } else {
        LocalVaultUnlock.unlockBiometric(preparedStatus: status, automatic: automatic, completion: completion)
      }
      return
    }
    let context = LAContext()
    context.localizedFallbackTitle = NativePresentation.tr("vault.actions.useMasterPassword")
    var error: NSError?
    guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
      askMasterPassword(reason: localizedReason, completion: completion)
      return
    }
    let epoch = TouchIdGate.beginAuthentication(context: context)
    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: localizedReason) { success, error in
      DispatchQueue.main.async {
        if success && preparedStatus != nil {
          guard epoch == TouchIdGate.authenticationEpoch else { completion(false); return }
          DispatchQueue.global(qos: .userInitiated).async {
            let verified = LocalVaultUnlock.request(["type": "sensitive_auth_grant"])?["verified"] as? Bool == true
            DispatchQueue.main.async {
              guard TouchIdGate.endAuthentication(epoch) else { completion(false); return }
              if verified { TouchIdGate.resetAutomaticPromptCancellations() }
              completion(verified)
            }
          }
          return
        }
        guard TouchIdGate.endAuthentication(epoch) else { completion(false); return }
        if success {
          let verified = LocalVaultUnlock.request(["type": "sensitive_auth_grant"])?["verified"] as? Bool == true
          if verified { TouchIdGate.resetAutomaticPromptCancellations() }
          completion(verified)
        } else if let error = error as? LAError, error.code == .userFallback || error.code == .biometryLockout {
          self.askMasterPassword(reason: localizedReason, completion: completion)
        } else {
          if automatic { TouchIdGate.recordAutomaticPromptCancellation(error) }
          completion(false)
        }
      }
    }
  }
}

/// 在本机目录删除之后撤销系统配置。Git 的原值事先记在目录外，删除失败时不会动它。
enum AppIntegrationReset {
  static func undo() throws {
    guard !AppDelegate.isDebugBuild else { return }
    try CredPivotGitSsh.applyResetCapture()
    if CredPivotGitSsh.status()["enabled"] as? Bool == true {
      _ = try CredPivotGitSsh.configure(enabled: false)
    }
    if SshIdentityAgentHelper.status()["configured"] as? Bool == true {
      guard SshIdentityAgentHelper.removeSnippet()["ok"] as? Bool == true else {
        throw NSError(domain: "AppReset", code: 1)
      }
    }
    ChromeHostInstaller.removeManifests()
  }
}

enum LoginItemRegistrar {
  static func status() -> [String: Any] {
    if #available(macOS 13.0, *) {
      return ["supported": true, "enabled": SMAppService.mainApp.status == .enabled,
              "requires_approval": SMAppService.mainApp.status == .requiresApproval]
    }
    return ["supported": false, "enabled": false, "requires_approval": false]
  }

  /// JSON 保存用户意图，系统实际状态另行展示；注册失败不能伪装成已启用。
  static func applyPreference() -> String? {
    guard let desired = AppPreferences.settings()["launch_at_login"] as? Bool else { return nil }
    if #available(macOS 13.0, *) {
      let service = SMAppService.mainApp
      if desired && service.status == .requiresApproval { return NativePresentation.tr("native.applyPreference.text") }
      if desired && service.status == .enabled { return nil }
      if !desired && service.status != .enabled && service.status != .requiresApproval { return nil }
      do {
        if desired { try service.register() } else { try service.unregister() }
        if service.status == .requiresApproval { return NativePresentation.tr("native.applyPreference.text.item2") }
        return (service.status == .enabled) == desired ? nil : NativePresentation.tr("native.applyPreference.text.item3")
      } catch { return NativePresentation.tr("native.applyPreference.text.item4") }
    }
    return desired ? NativePresentation.tr("native.applyPreference.text.item5") : nil
  }

  static func setEnabled(_ enabled: Bool, result: @escaping FlutterResult) {
    guard AppPreferences.update(["launch_at_login": enabled]) else {
      result(FlutterError(code: "settings_write", message: NativePresentation.tr("native.setEnabled.message"), details: nil)); return
    }
    if let notice = applyPreference() { result(FlutterError(code: "login_item", message: notice, details: nil)) }
    else { result(nil) }
  }
}

// 安装前检查与 Mach 客户端相同的签名证书条件。运行时仍由 Agent 和助手双向验证。
private enum IPCHelper {
  static var signingError: NSError {
    NSError(domain: "IPCHelper", code: 1,
            userInfo: [NSLocalizedDescriptionKey: NativePresentation.tr("native.ipc.signingRequired")])
  }

  static func available(_ name: String) -> Bool {
    func signer(_ code: SecStaticCode) -> Data? {
      var info: CFDictionary?
      guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
            let chain = (info as? [String: Any])?[kSecCodeInfoCertificates as String] as? [SecCertificate],
            let leaf = chain.first else { return nil }
      return SecCertificateCopyData(leaf) as Data
    }
    var running: SecCode?
    var app: SecStaticCode?
    var helper: SecStaticCode?
    guard Bundle.main.bundleIdentifier == "com.credpivot.macos",
          let url = Bundle.main.url(forResource: name, withExtension: nil),
          SecCodeCopySelf([], &running) == errSecSuccess, let running,
          SecCodeCopyStaticCode(running, [], &app) == errSecSuccess, let app,
          let certificate = signer(app),
          SecStaticCodeCreateWithPath(url as CFURL, [], &helper) == errSecSuccess, let helper,
          SecStaticCodeCheckValidity(helper, [], nil) == errSecSuccess else { return false }
    return signer(helper) == certificate
  }
}

enum ChromeHostInstaller {
  private static let hostName = "com.credpivot.chrome.m0"
  private static var credPivotDir: URL { AppDelegate.dataDirectory }
  // 按内容寻址安装：运行中的旧 Host 不会被原地覆盖，新连接读取新清单即可切换。
  private static var installedHostPath: URL {
    guard let bundled = Bundle.main.path(forResource: "credpivot-native-host", ofType: nil),
          let data = try? Data(contentsOf: URL(fileURLWithPath: bundled)) else {
      return credPivotDir.appendingPathComponent("credpivot-native-host")
    }
    let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    return credPivotDir.appendingPathComponent("native-host/\(digest)/credpivot-native-host")
  }
  private static let manifestURL: URL = {
    FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(
        "Library/Application Support/Google/Chrome/NativeMessagingHosts/\(hostName).json",
        isDirectory: false
      )
  }()
  // Firefox 不读取 Chrome 的 Host 目录，也不认 allowed_origins。
  // 开发者版、Nightly 与正式版都从 Mozilla/NativeMessagingHosts 查找，允许列表必须是扩展清单里的 gecko.id。
  private static let firefoxManifestURL: URL = {
    FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(
        "Library/Application Support/Mozilla/NativeMessagingHosts/\(hostName).json",
        isDirectory: false
      )
  }()

  /// 重置 App 时删除浏览器读取的清单。插件本身由浏览器管理，这里不卸载。
  static func removeManifests() {
    for url in [manifestURL, firefoxManifestURL] {
      try? FileManager.default.removeItem(at: url)
    }
  }

  static func status() -> [String: Any] {
    if AppDelegate.isDebugBuild {
      return ["host_name": hostName, "message": NativePresentation.tr("native.debug.sharedIntegration")]
    }
    let preference = LocalVaultUnlock.request(["type": "browser_extension_id"])
    let stored = preference?["chrome_extension_id"] as? String ?? ""
    let manifestId = manifestExtensionId()
    let extensionDir = extensionDirectoryPath()
    let firefoxId = firefoxExtensionId() ?? ""
    let bundledHost = resolveSourceHostBinary()
    let signedHost = IPCHelper.available("credpivot-native-host")
    var trustedHostConfigured = false
    var installedHostCurrent = false
    var installedHostDigest = ""
    if let bundledHost {
      if let trusted = getenv("CREDPIVOT_TRUSTED_NATIVE_HOST") {
        trustedHostConfigured = URL(fileURLWithPath: String(cString: trusted)).resolvingSymlinksInPath()
          == URL(fileURLWithPath: bundledHost).resolvingSymlinksInPath()
      }
      if let source = try? Data(contentsOf: URL(fileURLWithPath: bundledHost)),
         let installed = try? Data(contentsOf: installedHostPath) {
        installedHostCurrent = SHA256.hash(data: source) == SHA256.hash(data: installed)
        installedHostDigest = SHA256.hash(data: installed).map { String(format: "%02x", $0) }.joined()
      }
    }
    var out: [String: Any] = [
      "host_name": hostName,
      "manifest_path": manifestURL.path,
      "manifest_exists": FileManager.default.fileExists(atPath: manifestURL.path),
      "installed_host_path": installedHostPath.path,
      "installed_host_exists": FileManager.default.fileExists(atPath: installedHostPath.path),
      "trusted_host_configured": signedHost && trustedHostConfigured,
      "installed_host_current": signedHost && installedHostCurrent,
      "signing_error": signedHost ? "" : IPCHelper.signingError.localizedDescription,
      "installed_host_sha256": installedHostDigest,
      "manifest_host_matches_installed": false,
      "stored_extension_id": stored,
      "extension_id_read_error": preference == nil,
      "manifest_extension_id": manifestId ?? "",
      "host_id_matches_manifest": !stored.isEmpty && manifestId == stored,
      "extension_dir_path": extensionDir ?? "",
      "extension_dir_exists": extensionDir != nil,
      "firefox_manifest_path": firefoxManifestURL.path,
      "firefox_manifest_exists": FileManager.default.fileExists(atPath: firefoxManifestURL.path),
      "firefox_extension_id": firefoxId,
      "firefox_manifest_extension_id": "",
      "firefox_id_matches": false,
      "firefox_host_matches_installed": false,
    ]
    if let data = try? Data(contentsOf: manifestURL),
       let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
      out["manifest_allowed_origins"] = json["allowed_origins"]
      out["manifest_host_binary"] = json["path"]
      out["manifest_host_matches_installed"] = (json["path"] as? String) == installedHostPath.path
    }
    if let data = try? Data(contentsOf: firefoxManifestURL),
       let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
      let allowed = json["allowed_extensions"] as? [String] ?? []
      out["firefox_manifest_extension_id"] = allowed.first ?? ""
      out["firefox_id_matches"] = !firefoxId.isEmpty && allowed.contains(firefoxId)
      out["firefox_host_matches_installed"] = (json["path"] as? String) == installedHostPath.path
    }
    return out
  }

  /// 供「加载已解压的扩展」使用；不固定扩展 ID，仅提供当前构建附带的目录。
  static func extensionDirectoryPath() -> String? {
    let manifestName = "manifest.json"
    if let bundled = Bundle.main.resourceURL?.appendingPathComponent("credpivot-chrome-extension", isDirectory: true) {
      if FileManager.default.fileExists(atPath: bundled.appendingPathComponent(manifestName).path) {
        // 开发者模式的 ID 与加载路径有关，固定目录避免 Debug/Release 切换改变扩展身份。
        let cached = credPivotDir.appendingPathComponent("chrome-extension", isDirectory: true)
        do {
          let files = try FileManager.default.contentsOfDirectory(at: bundled, includingPropertiesForKeys:[.isRegularFileKey, .isSymbolicLinkKey])
          try FileManager.default.createDirectory(at: cached, withIntermediateDirectories: true)
          // 先写脚本，最后写清单；每个文件原子替换，不留下先删除再复制的空窗。
          for file in files.sorted(by: { ($0.lastPathComponent == manifestName ? 1 : 0) < ($1.lastPathComponent == manifestName ? 1 : 0) }) {
            let values = try file.resourceValues(forKeys:[.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else { continue }
            let target = cached.appendingPathComponent(file.lastPathComponent)
            let data = try Data(contentsOf:file)
            if (try? Data(contentsOf:target)) != data { try data.write(to:target,options:.atomic) }
          }
          return cached.path
        } catch { return bundled.path }
      }
    }
    let cached = credPivotDir.appendingPathComponent("chrome-extension", isDirectory: true)
    if FileManager.default.fileExists(atPath: cached.appendingPathComponent(manifestName).path) {
      return cached.path
    }
    let pathFile = credPivotDir.appendingPathComponent("chrome_extension_dir.path")
    if let raw = try? String(contentsOf: pathFile, encoding: .utf8) {
      let p = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      if FileManager.default.fileExists(atPath: URL(fileURLWithPath: p).appendingPathComponent(manifestName).path) {
        return p
      }
    }
    return nil
  }

  static func manifestExtensionId() -> String? {
    guard let data = try? Data(contentsOf: manifestURL),
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let origins = json["allowed_origins"] as? [String],
          let first = origins.first
    else { return nil }
    return extensionIdFromOrigin(first)
  }

  /// Firefox 的 ID 来自专用清单，不能从 Chrome 扩展目录读取。
  private static func firefoxExtensionId() -> String? {
    guard let manifest = Bundle.main.url(forResource: "credpivot-firefox-manifest", withExtension: "json"),
          let data = try? Data(contentsOf: manifest),
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let gecko = (json["browser_specific_settings"] as? [String: Any])?["gecko"] as? [String: Any],
          let id = (gecko["id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
          id.contains("@"),
          id.count <= 200,
          id.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
    else { return nil }
    return id
  }

  private static func extensionIdFromOrigin(_ origin: String) -> String? {
    let prefix = "chrome-extension://"
    guard origin.hasPrefix(prefix) else { return nil }
    var s = String(origin.dropFirst(prefix.count))
    if s.hasSuffix("/") {
      s = String(s.dropLast())
    }
    return s.isEmpty ? nil : s
  }

  static func revealExtensionDirectory() -> [String: Any] {
    guard let path = extensionDirectoryPath() else {
      return [
        "ok": false,
        "message": NativePresentation.tr("native.revealExtensionDirectory.text"),
      ]
    }
    NSWorkspace.shared.selectFile(
      URL(fileURLWithPath: path).appendingPathComponent("manifest.json").path,
      inFileViewerRootedAtPath: path
    )
    return ["ok": true, "message": NativePresentation.tr("native.revealExtensionDirectory.text.item2"), "path": path]
  }

  static func openFirefoxDebuggingPage() -> [String: Any] {
    let workspace = NSWorkspace.shared
    let bundleIds = [
      "org.mozilla.firefoxdeveloperedition",
      "org.mozilla.nightly",
      "org.mozilla.firefox",
    ]
    guard let appURL = bundleIds.compactMap({ workspace.urlForApplication(withBundleIdentifier: $0) }).first,
          workspace.open(appURL) else {
      return ["ok": false, "message": NativePresentation.tr("browser.firefox.openFailed")]
    }
    return ["ok": true, "message": NativePresentation.tr("browser.firefox.opened")]
  }

  static func openChromeExtensionsPage() -> [String: Any] {
    guard let url = URL(string: "chrome://extensions") else {
      return ["ok": false, "message": NativePresentation.tr("native.openChromeExtensionsPage.text")]
    }
    NSWorkspace.shared.open(url)
    return [
      "ok": true,
      "message": NativePresentation.tr("native.openChromeExtensionsPage.text.item2"),
    ]
  }

  private static func resolveSourceHostBinary() -> String? {
    // 校验基准必须来自当前 App，不能把待校验的安装副本作为可信源。
    if let bundled = Bundle.main.path(forResource: "credpivot-native-host", ofType: nil) {
      return bundled
    }
    return nil
  }

  private static func materializeHostBinary() throws -> String {
    guard IPCHelper.available("credpivot-native-host") else { throw IPCHelper.signingError }
    guard let src = resolveSourceHostBinary() else {
      throw NSError(
        domain: "CredPivot",
        code: 1,
        userInfo: [NSLocalizedDescriptionKey: NativePresentation.tr("native.materializeHostBinary.text")]
      )
    }
    let source = try Data(contentsOf: URL(fileURLWithPath: src))
    let directory = installedHostPath.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    if (try? Data(contentsOf: installedHostPath)) != source {
      let staged = directory.appendingPathComponent(UUID().uuidString + ".tmp")
      defer { try? FileManager.default.removeItem(at: staged) }
      try source.write(to: staged, options: .atomic)
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: staged.path)
      guard Darwin.rename(staged.path, installedHostPath.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
    }
    // 冷启动绑定实际安装的 App 路径，避免 Launch Services 在 Debug/Release 同 Bundle ID 中任选。
    try Bundle.main.bundleURL.path.write(to: credPivotDir.appendingPathComponent("native_host_app.path"), atomically: true, encoding: .utf8)
    try writeNativeHostDigest(sourcePath: src)
    return installedHostPath.path
  }

  private static func writeNativeHostDigest(sourcePath: String) throws {
    let data = try Data(contentsOf: URL(fileURLWithPath: sourcePath))
    let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    let out = credPivotDir.appendingPathComponent("native_host.sha256")
    try digest.write(to: out, atomically: true, encoding: .utf8)
  }

  private static func normalizeExtensionId(_ input: String) -> String {
    var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
    if s.hasPrefix("chrome-extension://") {
      s = String(s.dropFirst("chrome-extension://".count))
    }
    if s.hasSuffix("/") {
      s = String(s.dropLast())
    }
    return s
  }

  /// Agent 使用 App 包内原件校验 Chrome 启动的安装副本。
  static func applyTrustedNativeHostEnv() {
    guard let bundled = Bundle.main.path(forResource: "credpivot-native-host", ofType: nil),
          !bundled.isEmpty else {
      return
    }
    setenv("CREDPIVOT_TRUSTED_NATIVE_HOST", bundled, 1)
  }

  static func install(extensionId: String?) -> [String: Any] {
    guard !AppDelegate.isDebugBuild else {
      return ["ok": false, "message": NativePresentation.tr("native.debug.sharedIntegration")]
    }
    guard let input = extensionId?.trimmingCharacters(in: .whitespacesAndNewlines) else {
      return ["ok": false, "message": NativePresentation.tr("native.install.text")]
    }
    let extId = normalizeExtensionId(input)
    guard input.isEmpty || extId.range(of: "^[a-p]{32}$", options: .regularExpression) != nil else {
      return ["ok": false, "message": NativePresentation.tr("native.install.text")]
    }
    if !extId.isEmpty && !IPCHelper.available("credpivot-native-host") {
      return ["ok": false, "message": IPCHelper.signingError.localizedDescription]
    }
    guard LocalVaultUnlock.request(["type": "browser_extension_id", "update": extId]) != nil else {
      return ["ok": false, "message": NativePresentation.tr("native.install.text.item2")]
    }
    return extId.isEmpty ? removeChromeManifest() : installChromeHost(extensionId: extId)
  }

  private static func installChromeHost(extensionId extId: String) -> [String: Any] {
    do {
      let host = try materializeHostBinary()
      try writeNativeManifest(at: manifestURL, payload: [
        "name": hostName,
        "description": "CredPivot Native Messaging Host",
        "path": host,
        "type": "stdio",
        "allowed_origins": ["chrome-extension://\(extId)/"],
      ])
      applyTrustedNativeHostEnv()
      let firefox = installFirefoxHost()
      let firefoxOk = firefox["ok"] as? Bool == true
      return [
        "ok": true,
        "message": NativePresentation.tr(firefoxOk ? "native.install.text.item4" : "native.install.text.item3"),
        "manifest_path": manifestURL.path,
        "extension_id": extId,
        "host_binary": host,
        "firefox_ok": firefoxOk,
        "firefox_message": firefox["message"] as? String ?? "",
      ]
    } catch {
      return ["ok": false, "message": error.localizedDescription]
    }
  }

  static func installFirefoxHost() -> [String: Any] {
    guard !AppDelegate.isDebugBuild else {
      return ["ok": false, "message": NativePresentation.tr("native.debug.sharedIntegration")]
    }
    guard let extensionId = firefoxExtensionId() else {
      return ["ok": false, "message": NativePresentation.tr("browser.firefox.idMissing")]
    }
    do {
      let host = try materializeHostBinary()
      try writeNativeManifest(at: firefoxManifestURL, payload: [
        "name": hostName,
        "description": "CredPivot Native Messaging Host",
        "path": host,
        "type": "stdio",
        "allowed_extensions": [extensionId],
      ])
      applyTrustedNativeHostEnv()
      return [
        "ok": true,
        "message": NativePresentation.tr("browser.firefox.installOk"),
        "manifest_path": firefoxManifestURL.path,
        "extension_id": extensionId,
        "host_binary": host,
      ]
    } catch {
      return ["ok": false, "message": error.localizedDescription]
    }
  }

  private static func writeNativeManifest(at url: URL, payload: [String: Any]) throws {
    try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    let data = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted])
    try data.write(to: url, options: .atomic)
  }

  private static func removeChromeManifest() -> [String: Any] {
    do {
      if FileManager.default.fileExists(atPath: manifestURL.path) {
        try FileManager.default.removeItem(at: manifestURL)
      }
      return ["ok": true, "message": NativePresentation.tr("native.handle.text.item2")]
    } catch {
      return ["ok": false, "message": NativePresentation.tr("native.applyPreference.text.item6")]
    }
  }

  static func applyPreference() -> [String: Any] {
    // 启动新版 App 时同步固定目录，避免只更新 Native Host、插件文件仍停留在旧版本。
    _ = extensionDirectoryPath()
    guard let preference = LocalVaultUnlock.request(["type": "browser_extension_id"]) else {
      _ = installFirefoxHost()
      return ["ok": false]
    }
    if let id = preference["chrome_extension_id"] as? String {
      if !id.isEmpty { return installChromeHost(extensionId: id) }
      _ = installFirefoxHost()
      return removeChromeManifest()
    }
    _ = installFirefoxHost()
    return ["ok": true]
  }
}

// Git 接入由已安装的 SSH 适配器和可选的命名 hook 提供。
enum CredPivotGitSsh {
  private static let lock = NSRecursiveLock()
  private static var directory: URL { AppDelegate.dataDirectory }
  private static var record: URL { directory.appendingPathComponent("git-ssh-installation.json") }
  private static var automaticHookConfig: URL { directory.appendingPathComponent("git-commit-identity-hook.config") }
  static func publicReference(_ id: String) throws -> URL {
    guard UUID(uuidString: id) != nil, LocalVaultUnlock.request(["type": "status"])?["unlocked"] as? Bool == true,
      let keys = LocalVaultUnlock.request(["type": "ssh_key_list"])?["items"] as? [[String: Any]],
      let publicKey = keys.first(where: { $0["id"] as? String == id })?["public_openssh"] as? String else { throw NSError(domain: "GitSSH", code: 7) }
    let folder = directory.appendingPathComponent("ssh-public", isDirectory: true)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let path = folder.appendingPathComponent(id + ".pub")
    try (publicKey + "\n").write(to: path, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
    return path
  }
  private static func run(_ arguments: [String]) throws -> (Int32, String) {
    let task = Process(), output = Pipe()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/git"); task.arguments = ["config", "--global"] + arguments
    task.standardOutput = output; task.standardError = FileHandle.nullDevice; task.standardInput = FileHandle.nullDevice
    try task.run()
    let data = output.fileHandleForReading.readDataToEndOfFile(); task.waitUntilExit()
    guard data.count < 65536, let text = String(data: data, encoding: .utf8) else { throw NSError(domain: "GitSSH", code: 1) }
    return (task.terminationStatus, text.trimmingCharacters(in: .newlines))
  }
  private static func current() throws -> String? {
    let (code, text) = try run(["--get", "core.sshCommand"])
    guard code == 0 || code == 1 else { throw NSError(domain: "GitSSH", code: 2) }
    return code == 0 ? text : nil
  }
  private static func saved() -> [String: Any]? {
    guard let data = try? Data(contentsOf: record) else { return nil }
    return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
  }
  private static func helperURL(for binary: Data) -> URL {
    let digest = SHA256.hash(data: binary).map { String(format: "%02x", $0) }.joined()
    return directory.appendingPathComponent("git-ssh/" + digest + "/credpivot-git-ssh")
  }
  private static func helperCommand(_ path: String) -> String {
    "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }
  private static func installedHelper(_ stored: [String: Any]?, command: String?) -> String? {
    guard let path = stored?["helper"] as? String, command == (stored?["current"] as? String),
          command == helperCommand(path),
          let bundled = Bundle.main.url(forResource: "credpivot-git-ssh", withExtension: nil),
          let binary = try? Data(contentsOf: bundled) else { return nil }
    let expected = helperURL(for: binary)
    guard path == expected.path, expected.resolvingSymlinksInPath().path == path,
          FileManager.default.isExecutableFile(atPath: path),
          (try? Data(contentsOf: expected)) == binary else { return nil }
    return path
  }
  private static func automaticIdentityRegistered() throws -> Bool {
    let (code, _) = try run(["--fixed-value", "--get-all", "include.path", automaticHookConfig.path])
    guard code == 0 || code == 1 else { throw NSError(domain: "GitSSH", code: 9) }
    return code == 0
  }
  private static func writeAutomaticHook(helper: String) throws {
    guard !helper.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
      throw NSError(domain: "GitSSH", code: 9)
    }
    let shell = "'" + helper.replacingOccurrences(of: "'", with: "'\\''") + "' --post-checkout"
    let quoted = shell.replacingOccurrences(of: "\\", with: "\\\\")
      .replacingOccurrences(of: "\"", with: "\\\"")
    // Git 2.54+ 会聚合命名 hook 与传统 hook，仓库原有 hooksPath 不用重写。
    let content = "[hook \"credpivot-commit-identity\"]\n\tevent = post-checkout\n\tcommand = \"\(quoted)\"\n"
    try content.write(to: automaticHookConfig, atomically: true, encoding: .utf8)
  }
  private static func unregisterAutomaticIdentity() throws {
    if try automaticIdentityRegistered() {
      let (code, _) = try run(["--fixed-value", "--unset-all", "include.path", automaticHookConfig.path])
      guard code == 0 || code == 5 else { throw NSError(domain: "GitSSH", code: 9) }
    }
  }
  static func configureAutomaticIdentity(enabled: Bool) throws -> [String: Any] {
    guard !AppDelegate.isDebugBuild else { throw NSError(domain: "GitSSH", code: 8) }
    lock.lock(); defer { lock.unlock() }
    if enabled {
      guard IPCHelper.available("credpivot-git-ssh") else { throw IPCHelper.signingError }
      guard let helper = installedHelper(saved(), command: try current()) else {
        throw NSError(domain: "GitSSH", code: 9)
      }
      try writeAutomaticHook(helper: helper)
      if !(try automaticIdentityRegistered()) {
        guard try run(["--add", "include.path", automaticHookConfig.path]).0 == 0 else {
          throw NSError(domain: "GitSSH", code: 9)
        }
      }
    } else {
      try unregisterAutomaticIdentity()
    }
    return status()
  }
  /// 放在 ~/.credpivot 外面。重置删掉运行目录后，仍能把 Git 还原成原来的命令。
  private static var resetCaptureURL: URL {
    FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Application Support/CredPivot/pending-git-restore.json")
  }
  static func captureForReset() throws {
    guard !AppDelegate.isDebugBuild else { return }
    if FileManager.default.fileExists(atPath: resetCaptureURL.path) { return }
    lock.lock(); defer { lock.unlock() }
    let value = try current(), stored = saved()
    let hookRegistered = try automaticIdentityRegistered()
    var object: [String: Any] = [:]
    if let current = value, current == (stored?["current"] as? String) {
      object["current"] = current
      if let previous = stored?["previous"] as? String { object["previous"] = previous }
    }
    if hookRegistered { object["automatic_identity"] = true }
    guard !object.isEmpty else { return }
    let folder = resetCaptureURL.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    try JSONSerialization.data(withJSONObject: object).write(to: resetCaptureURL, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: resetCaptureURL.path)
  }
  static func discardResetCapture() {
    guard !AppDelegate.isDebugBuild else { return }
    try? FileManager.default.removeItem(at: resetCaptureURL)
  }
  static func applyResetCapture() throws {
    let url = resetCaptureURL
    guard let data = try? Data(contentsOf: url),
          let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
    lock.lock(); defer { lock.unlock() }
    if let expected = object["current"] as? String, try current() == expected {
      let previous = object["previous"] as? String
      let result = try run(previous.map { ["--replace-all", "core.sshCommand", $0] } ?? ["--unset-all", "core.sshCommand"])
      guard result.0 == 0 || (previous == nil && result.0 == 5) else { throw NSError(domain: "GitSSH", code: 4) }
    }
    if object["automatic_identity"] as? Bool == true { try unregisterAutomaticIdentity() }
    try? FileManager.default.removeItem(at: url)
  }
  static func status() -> [String: Any] {
    if AppDelegate.isDebugBuild {
      return ["enabled": false, "helper_available": false, "error": NativePresentation.tr("native.debug.sharedIntegration")]
    }
    lock.lock(); defer { lock.unlock() }
    do {
      let value = try current(), stored = saved()
      // 即使安装副本失效，仍允许撤销托管配置和在启动时刷新助手。
      let enabled = value != nil && value == (stored?["current"] as? String)
      let signed = IPCHelper.available("credpivot-git-ssh")
      let available = signed && (!enabled || installedHelper(stored, command: value) != nil)
      return ["enabled": enabled, "current": value ?? "", "backup": stored == nil ? "" : record.path,
              "automatic_identity": try automaticIdentityRegistered(),
              "helper_available": available, "error": signed ? "" : IPCHelper.signingError.localizedDescription]
    } catch { return ["enabled": false, "error": NativePresentation.tr("ssh.git.configureFailed")] }
  }
  static func configure(enabled: Bool) throws -> [String: Any] {
    guard !AppDelegate.isDebugBuild else { throw NSError(domain: "GitSSH", code: 8) }
    lock.lock(); defer { lock.unlock() }
    let actual = try current(), stored = saved()
    if !enabled {
      guard let stored = stored, actual == (stored["current"] as? String) else { throw NSError(domain: "GitSSH", code: 3) }
      let previous = stored["previous"] as? String
      let result = try run(previous.map { ["--replace-all", "core.sshCommand", $0] } ?? ["--unset-all", "core.sshCommand"])
      guard result.0 == 0 || (previous == nil && result.0 == 5) else { throw NSError(domain: "GitSSH", code: 4) }
      try unregisterAutomaticIdentity()
      try FileManager.default.removeItem(at: record)
      return status()
    }
    guard IPCHelper.available("credpivot-git-ssh") else { throw IPCHelper.signingError }
    guard let bundled = Bundle.main.url(forResource: "credpivot-git-ssh", withExtension: nil) else { throw NSError(domain: "GitSSH", code: 5) }
    try SshIdentityAgentHelper.updateExistingSnippet()
    let binary = try Data(contentsOf: bundled)
    let helper = helperURL(for: binary)
    let destination = helper.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    guard helper.resolvingSymlinksInPath().path == helper.path else { throw NSError(domain: "GitSSH", code: 5) }
    if (try? Data(contentsOf: helper)) != binary { try binary.write(to: helper, options: .atomic) }
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helper.path)
    let command = helperCommand(helper.path)
    let managed = actual != nil && actual == (stored?["current"] as? String)
    var next: [String: Any] = ["current": command, "helper": helper.path]
    if let previous = managed ? stored?["previous"] as? String : actual { next["previous"] = previous }
    let oldData = try? Data(contentsOf: record)
    try JSONSerialization.data(withJSONObject: next).write(to: record, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: record.path)
    do {
      guard try run(["--replace-all", "core.sshCommand", command]).0 == 0 else { throw NSError(domain: "GitSSH", code: 6) }
    } catch {
      if let oldData = oldData { try? oldData.write(to: record, options: .atomic) } else { try? FileManager.default.removeItem(at: record) }
      throw error
    }
    if try automaticIdentityRegistered() { try writeAutomaticHook(helper: helper.path) }
    return status()
  }
  static func refreshIfManaged() {
    lock.lock(); defer { lock.unlock() }
    guard status()["enabled"] as? Bool == true else { return }
    do {
      _ = try configure(enabled: true)
    } catch {
      NSLog("CredPivot: Git SSH helper refresh failed (%@)", error.localizedDescription)
    }
  }
}

enum SshIdentityAgentHelper {
  private static let lock = NSLock()
  private static let markerStart = "# >>> CredPivot M0 IdentityAgent"
  private static let markerEnd = "# <<< CredPivot M0"
  private static let systemSshTest = #""/usr/bin/printenv CREDPIVOT_GIT_SYSTEM_SSH >/dev/null""#
  private static var configFile: URL { FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/config") }
  private static var socketPath: String { AppDelegate.dataDirectory.appendingPathComponent("ssh.sock").path }

  static func updateExistingSnippet() throws {
    _ = try writeSnippet(createIfMissing: false)
  }

  private static func writeSnippet(createIfMissing: Bool) throws -> Bool {
    lock.lock(); defer { lock.unlock() }
    let config = configFile.resolvingSymlinksInPath()
    let text: String
    do {
      text = try String(contentsOf: config, encoding: .utf8)
    } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
      guard createIfMissing else { return false }
      text = ""
    }
    let socket = socketPath.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    let block = #"""
\#(markerStart)
Match !exec \#(systemSshTest)
  IdentityAgent "\#(socket)"
Match all
\#(markerEnd)
"""#
    let next: String
    if let start = text.range(of: markerStart) {
      guard let end = text.range(of: markerEnd, range: start.upperBound..<text.endIndex) else {
        throw NSError(domain: "SSHConfig", code: 1, userInfo: [NSLocalizedDescriptionKey: NativePresentation.tr("native.status.text")])
      }
      let range = start.lowerBound..<end.upperBound
      let original = text[range]
      var lines = original.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map { String($0) }
      let active = lines.indices.dropFirst().dropLast().filter { index in
        let line = lines[index].trimmingCharacters(in: .whitespaces)
        return !line.isEmpty && !line.hasPrefix("#")
      }
      let separator = #"(?:[ \t]*=[ \t]*|[ \t]+)"#
      let endOfRule = #"[ \t]*(?:[ \t]+#.*)?$"#
      func matches(_ index: Int, _ keyword: String, _ value: String) -> Bool {
        let pattern = "^[ \\t]*(?i:\(keyword))\(separator)\(value)\(endOfRule)"
        return lines[index].range(of: pattern, options: .regularExpression) != nil
      }
      let relativeSocket = AppDelegate.dataDirectory.lastPathComponent + "/ssh.sock"
      let socketValues = [socketPath, "\"\(socket)\"", "~/\(relativeSocket)", "\"~/\(relativeSocket)\"",
                          "%d/\(relativeSocket)", "\"%d/\(relativeSocket)\""]
      let agentValue = "(?:" + socketValues.map { NSRegularExpression.escapedPattern(for: $0) }.joined(separator: "|") + ")"
      let hasGlobalHost = active.first.map { matches($0, "Host", #"(?:\*|"\*")"#) } ?? false
      let directives = hasGlobalHost ? Array(active.dropFirst()) : active
      let matchValue = #"(?i:!exec)[ \t]+"# + NSRegularExpression.escapedPattern(for: systemSshTest)
      if directives.count == 3, matches(directives[0], "Match", matchValue),
         matches(directives[1], "IdentityAgent", agentValue), matches(directives[2], "Match", "(?i:all)") {
        return false
      }
      // 只包住 CredPivot 的 Agent 指令，保留原来的 Host 行、注释和块外配置。
      guard hasGlobalHost, directives.count == 1, matches(directives[0], "IdentityAgent", agentValue) else {
        throw NSError(domain: "SSHConfig", code: 2, userInfo: [
          NSLocalizedDescriptionKey: "无法迁移 CredPivot 托管的 SSH 规则，请检查 ~/.ssh/config 中的 CredPivot 标记块。"
        ])
      }
      lines.insert("Match !exec \(systemSshTest)", at: directives[0])
      lines.insert("Match all", at: lines.count - 1)
      var updated = text
      updated.replaceSubrange(range, with: lines.joined(separator: original.contains("\r\n") ? "\r\n" : "\n"))
      next = updated
    } else {
      guard createIfMissing else { return false }
      let separator = text.isEmpty || text.hasSuffix("\n") ? "\n" : "\n\n"
      next = text + separator + block + "\n"
    }
    try FileManager.default.createDirectory(at: config.deletingLastPathComponent(), withIntermediateDirectories: true)
    try next.write(to: config, atomically: true, encoding: .utf8)
    return true
  }

  static func status() -> [String: Any] {
    if AppDelegate.isDebugBuild {
      return ["ok": false, "configured": false, "message": NativePresentation.tr("native.debug.sharedIntegration")]
    }
    let config = configFile
    guard FileManager.default.fileExists(atPath: config.path) else {
      return ["ok": true, "configured": false]
    }
    do {
      let text = try String(contentsOf: config, encoding: .utf8)
      // 只识别本应用管理的片段，不将用户自己的 IdentityAgent 配置视为已接入。
      if let start = text.range(of: markerStart),
         text.range(of: markerEnd, range: start.upperBound..<text.endIndex) == nil {
        return ["ok": false, "message": NativePresentation.tr("native.status.text")]
      }
      return ["ok": true, "configured": text.contains(markerStart)]
    } catch {
      return ["ok": false, "message": NativePresentation.tr("native.status.text.item2")]
    }
  }

  /// 写入 ~/.ssh/config；返回给 Flutter 展示结果（M0 无静默成功）。
  static func appendSnippet() -> [String: Any] {
    guard !AppDelegate.isDebugBuild else {
      return ["ok": false, "message": NativePresentation.tr("native.debug.sharedIntegration")]
    }
    let config = configFile
    do {
      let changed = try writeSnippet(createIfMissing: true)
      return [
        "ok": true,
        "already": !changed,
        "message": NativePresentation.tr(changed ? "native.appendSnippet.text.item2" : "native.appendSnippet.text"),
        "configPath": config.path,
        "socketPath": socketPath,
      ]
    } catch {
      return [
        "ok": false,
        "message": NativePresentation.tr("ssh.configuration.writeFailed", arguments: ["error": String(describing: error.localizedDescription)]),
        "configPath": config.path,
        "socketPath": socketPath,
      ]
    }
  }

  /// 从 ~/.ssh/config 移除 CredPivot 标记块（设计文档「一键撤销」）。
  static func removeSnippet() -> [String: Any] {
    guard !AppDelegate.isDebugBuild else {
      return ["ok": false, "message": NativePresentation.tr("native.debug.sharedIntegration")]
    }
    lock.lock(); defer { lock.unlock() }
    let config = configFile.resolvingSymlinksInPath()
    guard FileManager.default.fileExists(atPath: config.path) else {
      return [
        "ok": false,
        "message": NativePresentation.tr("native.removeSnippet.text"),
        "configPath": config.path,
      ]
    }
    do {
      var text = try String(contentsOf: config, encoding: .utf8)
      guard text.contains(markerStart) else {
        return [
          "ok": false,
          "message": NativePresentation.tr("native.removeSnippet.text.item2"),
          "configPath": config.path,
        ]
      }
      text = removeCredPivotBlock(from: text)
      try text.write(to: config, atomically: true, encoding: .utf8)
      return [
        "ok": true,
        "message": NativePresentation.tr("native.removeSnippet.text.item3"),
        "configPath": config.path,
      ]
    } catch {
      return [
        "ok": false,
        "message": NativePresentation.tr("ssh.configuration.removeFailed", arguments: ["error": String(describing: error.localizedDescription)]),
        "configPath": config.path,
      ]
    }
  }

  private static func removeCredPivotBlock(from text: String) -> String {
    guard let start = text.range(of: markerStart),
          let end = text.range(of: markerEnd) else {
      return text
    }
    var before = String(text[..<start.lowerBound])
    var after = String(text[end.upperBound...])
    while before.hasSuffix("\n") && before.count > 1 {
      before.removeLast()
    }
    while after.hasPrefix("\n") {
      after.removeFirst()
    }
    if before.isEmpty {
      return after
    }
    if after.isEmpty {
      return before + "\n"
    }
    return before + "\n" + after
  }
}

enum AppRelauncher {
  static let resetWarnings = ["localReset.cloudCleanupFailed", "localReset.integrationFailed"]

  static func relaunch(resetWarnings warnings: [String]?, result: @escaping FlutterResult) {
    let path = Bundle.main.bundlePath
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/open")
    var arguments = ["-n", path]
    if let warnings {
      let flags = resetWarnings.filter { warnings.contains($0) }.map { "--" + $0 }
      if !flags.isEmpty { arguments += ["--args"] + flags }
      // 重置密码库时运行目录仍在，新进程启动前必须释放 Agent 单写锁。
      _ = CredPivotRustFFI.stop()
    }
    task.arguments = arguments
    DispatchQueue.global(qos: .userInitiated).async {
      let launched: Bool
      do {
        try task.run()
        task.waitUntilExit()
        launched = task.terminationStatus == 0
      } catch { launched = false }
      DispatchQueue.main.async {
        guard launched else {
          result(FlutterError(code: "relaunch_failed", message: nil, details: nil))
          return
        }
        result(nil)
        NSApp.terminate(nil)
      }
    }
  }
}

// MARK: - M2-11 剪贴板：ConcealedType + changeCount 清理

enum ConcealedPasteboard {
  private static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
  private static let copyMarker = NSPasteboard.PasteboardType("com.credpivot.clipboard-copy")
  private static var clearWorkItem: DispatchWorkItem?
  private static var ownership: (change: Int, marker: String)?

  @discardableResult
  static func copyConcealed(_ secret: String, clearAfterSeconds: TimeInterval) -> Bool {
    let pb = NSPasteboard.general
    let item = NSPasteboardItem()
    let marker = UUID().uuidString
    guard item.setString(secret, forType: .string), item.setString("", forType: concealed),
          item.setString(marker, forType: copyMarker) else { return false }
    pb.clearContents()
    guard pb.writeObjects([item]) else { return false }
    // 只清除本次取得的所有权。相同文本也可能是用户后来从别处复制的。
    ownership = (pb.changeCount, marker)
    clearWorkItem?.cancel()
    let work = DispatchWorkItem {
      if ownership?.marker == marker { clearIfOwned() }
    }
    clearWorkItem = work
    DispatchQueue.main.asyncAfter(deadline: .now() + clearAfterSeconds, execute: work)
    return true
  }

  static func clearIfOwned() {
    guard let copy = ownership else { return }
    ownership = nil
    let board = NSPasteboard.general
    if board.changeCount == copy.change, board.string(forType: copyMarker) == copy.marker {
      board.clearContents()
    }
  }
}

enum TerminalLauncher {
  /// 旧版自定义启动项，已不再使用。
  private static let legacyLaunchModeKey = "credpivot.terminal.launch_mode"
  private static let legacyLauncherPathKey = "credpivot.terminal.launcher_path"
  private static let legacyArgvTemplateKey = "credpivot.terminal.argv_template"
  private static let legacyCwdKey = "credpivot.terminal.cwd"

  private static let launchScriptName = "terminal_launch.sh"

  static func preferencePayload() -> [String: String] {
    clearLegacyLaunchExtras()
    if let path = currentAppPath(), !path.isEmpty {
      let name = FileManager.default.displayName(atPath: path)
      return ["path": path, "name": name]
    }
    return ["path": "", "name": ""]
  }

  static func applyLaunchConfig(_ map: [String: Any]) -> Bool {
    if let appPath = map["path"] as? String, !appPath.isEmpty {
      guard setAppPath(appPath) else { return false }
    }
    clearLegacyLaunchExtras()
    return true
  }

  private static func clearLegacyLaunchExtras() {
    UserDefaults.standard.removeObject(forKey: legacyLaunchModeKey)
    UserDefaults.standard.removeObject(forKey: legacyLauncherPathKey)
    UserDefaults.standard.removeObject(forKey: legacyArgvTemplateKey)
    UserDefaults.standard.removeObject(forKey: legacyCwdKey)
  }

  static func currentAppPath() -> String? {
    let path = AppPreferences.settings()["terminal_app_path"] as? String ?? ""
    return path.isEmpty ? nil : path
  }

  /// 旧版预设 id（terminal/iterm/warp），首次选择 .app 后不再使用。
  static func setLegacyPreset(_ id: String) {
    if id == "terminal" {
      setAppPath("/System/Applications/Utilities/Terminal.app")
    } else if id == "iterm" {
      setAppPath("/Applications/iTerm.app")
    } else if id == "warp" {
      setAppPath("/Applications/Warp.app")
    }
  }

  @discardableResult
  static func setAppPath(_ path: String) -> Bool {
    return AppPreferences.update(["terminal_app_path": path])
  }

  static func pickApplication() -> [String: String]? {
    let panel = NSOpenPanel()
    panel.canChooseFiles = true
    panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false
    panel.allowedContentTypes = [UTType.application]
    panel.message = NativePresentation.tr("native.pickApplication.message")
    panel.prompt = NativePresentation.tr("native.result.text.item2")
    guard panel.runModal() == .OK, let url = panel.url else {
      return nil
    }
    let path = url.path
    // 选择只修改页面草稿，用户点击保存后才写统一配置。
    return ["path": path, "name": url.deletingPathExtension().lastPathComponent]
  }

  private static var lastLaunchPlanURL: URL {
    AppDelegate.dataDirectory.appendingPathComponent("last_terminal_launch.txt", isDirectory: false)
  }

  /// 供用户核对：一键连接实际执行的启动方式（不含真实密码）。
  static func describeLaunchPlan(appPath: String, shellCommand: String) -> String {
    let scriptPath = launchScriptURL(sessionId: nil).path
    _ = writeLaunchScript(shellCommand: shellCommand)
    var lines: [String] = []
    lines.append(NativePresentation.tr("native.describeLaunchPlan.text"))
    lines.append("")
    lines.append(NativePresentation.tr("native.describeLaunchPlan.text.item2"))
    lines.append(shellCommand)
    lines.append("")
    if let cli = tabbyCliPath(appPath: appPath) ?? inferredTabbyCli(appPath: appPath) {
      lines.append("【2】Tabby CLI：")
      lines.append("\(cli) run /bin/zsh \(scriptPath)")
    } else {
      lines.append(NativePresentation.tr("native.describeLaunchPlan.text.item3"))
      lines.append("/usr/bin/open -na \(shellQuote(appPath)) --args /bin/zsh \(scriptPath)")
    }
    lines.append("")
    lines.append(NativePresentation.tr("native.describeLaunchPlan.text.item4"))
    lines.append(NativePresentation.tr("native.describeLaunchPlan.text.item5"))
    let text = lines.joined(separator: "\n")
    persistLaunchPlan(text)
    return text
  }

  private static func inferredTabbyCli(appPath: String) -> String? {
    let lower = appPath.lowercased()
    if lower.contains("tabby") {
      return tabbyCliPath(appPath: appPath)
    }
    return nil
  }

  private static func persistLaunchPlan(_ text: String) {
    let dir = lastLaunchPlanURL.deletingLastPathComponent()
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    try? text.write(to: lastLaunchPlanURL, atomically: true, encoding: .utf8)
  }

  static func sshShellCommand(host: String, port: Int, user: String, identityFile: String? = nil) -> String {
    var args = ["ssh"]
    if let file = identityFile {
      args += ["-o", "IdentityAgent=" + AppDelegate.dataDirectory.appendingPathComponent("ssh.sock").path,
        "-o", "IdentitiesOnly=yes", "-o", "ControlPath=none", "-i", file]
    }
    if port != 22 { args += ["-p", String(port)] }
    args.append("\(user)@\(host)")
    return args.map { shellQuote($0) }.joined(separator: " ")
  }

  /// 成功返回 nil；失败返回错误文案。
  static func openSsh(host: String, port: Int, user: String, identityFile: String? = nil) -> String? {
    guard let appPath = currentAppPath(), !appPath.isEmpty else {
      return NativePresentation.tr("native.openSsh.text")
    }
    if !FileManager.default.fileExists(atPath: appPath) {
      return NativePresentation.tr("native.openSsh.text.item2", arguments: ["appPath": String(describing: appPath)])
    }
    let sshCmd = sshShellCommand(host: host, port: port, user: user, identityFile: identityFile)
    if let err = launchShellCommand(appPath: appPath, command: sshCmd) {
      let plan = describeLaunchPlan(appPath: appPath, shellCommand: sshCmd)
      return "\(err)\n\n\(plan)"
    }
    return nil
  }

  /// 在指定终端里执行一条 shell 命令（expect / ssh 等）。
  static func launchShellCommand(
    appPath: String,
    command: String,
    launchSessionId: String? = nil
  ) -> String? {
    if !FileManager.default.fileExists(atPath: appPath) {
      return NativePresentation.tr("native.openSsh.text.item2", arguments: ["appPath": String(describing: appPath)])
    }
    let bundleId = Bundle(path: appPath)?.bundleIdentifier ?? ""
    let appFile = (appPath as NSString).lastPathComponent.lowercased()

    let err: String?
    switch bundleId {
    case "com.apple.Terminal":
      let script = "tell application \"Terminal\" to do script \"\(escapeAppleScript(command))\""
      err = runOsascript(script)
    case "com.googlecode.iterm2":
      let script =
        "tell application \"iTerm\" to create window with default profile command \"\(escapeAppleScript(command))\""
      err = runOsascript(script)
    case "dev.warp.Warp-Stable", "dev.warp.Warp":
      let enc = command.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? command
      let url = "warp://action/new_tab?command=\(enc)"
      NSWorkspace.shared.open(URL(string: url)!)
      err = nil
    default:
      if appFile.contains("tabby") || bundleId.lowercased().contains("tabby") || tabbyCliPath(appPath: appPath) != nil {
        err = launchTabbyShellCommand(
          appPath: appPath,
          command: command,
          launchSessionId: launchSessionId
        )
      } else if let script = writeLaunchScript(shellCommand: command, sessionId: launchSessionId) {
        err = runProcess(
          executable: "/usr/bin/open",
          arguments: ["-na", appPath, "--args", "/bin/zsh", script],
          waitForExit: false
        )
      } else {
        err = NativePresentation.tr("native.launchShellCommand.text")
      }
    }

    if err == nil {
      schedulePurgeTerminalLaunchScripts(sessionId: launchSessionId)
    }
    return err
  }

  private static func launchScriptURL(sessionId: String?) -> URL {
    let name = sessionId.map { "terminal_launch_\($0).sh" } ?? launchScriptName
    return credPivotRuntimeDir.appendingPathComponent(name)
  }

  private static var credPivotRuntimeDir: URL {
    AppDelegate.dataDirectory
  }

  private static func launchScriptContainsLegacySecrets(_ url: URL) -> Bool {
    guard let text = try? String(contentsOf: url, encoding: .utf8) else {
      return false
    }
    return text.contains("password-file")
      || text.contains("--password-file")
      || text.contains("--otp '")
      || text.contains("--otp \"")
  }

  /// 旧版一键 SSH 会把密码/MFA 写进 `~/.credpivot/*.sh` 或诊断文件，启动时清掉。
  static func purgeLegacySensitiveLaunchScripts() {
    let dir = credPivotRuntimeDir
    guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else {
      return
    }
    for name in names where name.hasSuffix(".sh") {
      let url = dir.appendingPathComponent(name)
      if launchScriptContainsLegacySecrets(url) {
        try? FileManager.default.removeItem(at: url)
      }
    }
    let diag = lastLaunchPlanURL
    if launchScriptContainsLegacySecrets(diag) {
      try? FileManager.default.removeItem(at: diag)
    }
  }

  /// 启动脚本仅用于 Tabby/open 拉起 zsh，读后无保留价值。
  static func purgeTerminalLaunchScripts() {
    let dir = credPivotRuntimeDir
    guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else {
      return
    }
    for name in names {
      let isLaunchScript =
        name == launchScriptName
        || (name.hasPrefix("terminal_launch_") && name.hasSuffix(".sh"))
      if isLaunchScript {
        try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
      }
    }
    purgeLegacySensitiveLaunchScripts()
  }

  /// 终端进程启动后再删当次脚本，避免 Tabby/open 尚未 open(2) 文件。
  private static func schedulePurgeTerminalLaunchScripts(sessionId: String?) {
    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 3) {
      if let sessionId {
        try? FileManager.default.removeItem(at: launchScriptURL(sessionId: sessionId))
      }
      purgeTerminalLaunchScripts()
    }
  }

  /// 将整条 shell 命令写入 `~/.credpivot/terminal_launch*.sh`，供 `zsh <path>` 执行。
  private static func writeLaunchScript(shellCommand: String, sessionId: String? = nil) -> String? {
    let url = launchScriptURL(sessionId: sessionId)
    let dir = url.deletingLastPathComponent()
    do {
      try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
      let body = "#!/bin/zsh\n\(shellCommand)\n"
      try body.write(to: url, atomically: true, encoding: .utf8)
      try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
      return url.path
    } catch {
      return nil
    }
  }

  /// Tabby：`run [command...]`；`-c` 后仅传脚本路径，避免长命令被拆成多个「脚本文件」参数。
  private static func launchTabbyShellCommand(
    appPath: String,
    command: String,
    launchSessionId: String? = nil
  ) -> String? {
    let cli = "\(appPath)/Contents/MacOS/Tabby"
    guard FileManager.default.fileExists(atPath: cli) else {
      return NativePresentation.tr("native.launchTabbyShellCommand.text", arguments: ["cli": String(describing: cli)])
    }
    guard let script = writeLaunchScript(shellCommand: command, sessionId: launchSessionId) else {
      return NativePresentation.tr("native.launchTabbyShellCommand.text.item2")
    }
    return runProcess(executable: cli, arguments: ["run", "/bin/zsh", script], waitForExit: false)
  }

  private static func tabbyCliPath(appPath: String) -> String? {
    let cli = "\(appPath)/Contents/MacOS/Tabby"
    return FileManager.default.fileExists(atPath: cli) ? cli : nil
  }

  /// expect 等：拼成一条 shell 命令后走统一启动逻辑。
  static func launchShellCommandLine(
    appPath: String,
    executable: String,
    arguments: [String],
    launchSessionId: String? = nil
  ) -> String? {
    let shellCmd = ([executable] + arguments).map { shellQuote($0) }.joined(separator: " ")
    return launchShellCommand(
      appPath: appPath,
      command: shellCmd,
      launchSessionId: launchSessionId
    )
  }

  private static func runProcess(
    executable: String,
    arguments: [String],
    waitForExit: Bool = true
  ) -> String? {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments
    do {
      try proc.run()
      if waitForExit {
        proc.waitUntilExit()
        if proc.terminationStatus != 0 {
          return NativePresentation.tr("terminal.errors.processExit", arguments: ["exitCode": String(describing: proc.terminationStatus)])
        }
      }
      return nil
    } catch {
      return error.localizedDescription
    }
  }

  private static func runOsascript(_ source: String) -> String? {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    proc.arguments = ["-e", source]
    do {
      try proc.run()
      proc.waitUntilExit()
      if proc.terminationStatus != 0 {
        return NativePresentation.tr("terminal.errors.appleScriptExit", arguments: ["exitCode": String(describing: proc.terminationStatus)])
      }
      return nil
    } catch {
      return error.localizedDescription
    }
  }

  private static func shellQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }

  private static func escapeAppleScript(_ s: String) -> String {
    s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
  }
}

enum TerminalConnectLauncher {
  static func install() throws -> String {
    guard let source = Bundle.main.url(forResource: "credpivot-connect", withExtension: nil) else {
      throw NSError(domain: "CredPivot", code: 1, userInfo: [NSLocalizedDescriptionKey: NativePresentation.tr("server.terminal.componentMissing")])
    }
    let files = FileManager.default
    let root = AppDelegate.dataDirectory
    let data = try Data(contentsOf: source)
    let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    let directory = root.appendingPathComponent("connect/\(digest)", isDirectory: true)
    try files.createDirectory(at: directory, withIntermediateDirectories: true)
    let executable = directory.appendingPathComponent("credpivot-connect")
    if (try? Data(contentsOf: executable)) != data { try data.write(to: executable, options: .atomic) }
    try files.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
    let entry = root.appendingPathComponent("credpivot-connect")
    if (try? files.destinationOfSymbolicLink(atPath: entry.path)) != executable.path {
      let staged = root.appendingPathComponent(UUID().uuidString + ".tmp")
      defer { try? files.removeItem(at: staged) }
      try files.createSymbolicLink(at: staged, withDestinationURL: executable)
      guard Darwin.rename(staged.path, entry.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
    }
    try Bundle.main.bundleURL.path.write(to: root.appendingPathComponent("terminal-app.path"), atomically: true, encoding: .utf8)
    return entry.path
  }
}


extension TerminalLauncher {
  fileprivate static func shellQuoteForPlan(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }
}

// 只监听主窗口事件，不注册系统全局热键；原生录入期间暂停业务快捷键。
final class CredPivotShortcuts {
  private var localMonitor: Any?
  private var localBindings: [String: (UInt16, NSEvent.ModifierFlags)] = [:]
  private var recording = false
  private let action: (String) -> Void
  private let keys: [String: UInt16] = ["a":0,"s":1,"d":2,"f":3,"h":4,"g":5,"z":6,"x":7,"c":8,"v":9,"b":11,"q":12,"w":13,"e":14,"r":15,"y":16,"t":17,"1":18,"2":19,"3":20,"4":21,"6":22,"5":23,"9":25,"7":26,"8":28,"0":29,"o":31,"u":32,"i":34,"p":35,"l":37,"j":38,"k":40,"n":45,"m":46,"space":49]
  private let modifiers: NSEvent.ModifierFlags = [.command, .control, .option, .shift]
  private let labels = ["search": "shortcuts.actions.search", "lock": "vault.actions.lock", "new": "credentials.actions.new"]
  private let reserved = ["command+c", "command+v", "command+x", "command+a", "command+z", "command+shift+z", "command+w", "command+q", "command+h", "command+m"]

  init(action: @escaping (String) -> Void) {
    self.action = action
    localMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
      guard let self = self, !self.recording, NSApp.modalWindow == nil,
            let window = (NSApp.delegate as? AppDelegate)?.mainFlutterWindow,
            NSApp.isActive, event.window === window, window.isKeyWindow else { return event }
      let flags = event.modifierFlags.intersection(self.modifiers)
      for (name, binding) in self.localBindings where binding.0 == event.keyCode && binding.1 == flags {
        if !event.isARepeat { self.action(name) }
        return nil
      }
      return event
    }
  }

  private func parse(_ text: String) -> (UInt16, NSEvent.ModifierFlags)? {
    let parts = text.split(separator: "+").map(String.init)
    guard let last = parts.last, let key = keys[last], (2...5).contains(parts.count) else { return nil }
    var flags: NSEvent.ModifierFlags = []
    for part in parts.dropLast() {
      switch part {
      case "command": flags.insert(.command)
      case "control": flags.insert(.control)
      case "option": flags.insert(.option)
      case "shift": flags.insert(.shift)
      default: return nil
      }
    }
    guard flags.contains(.command) || flags.contains(.control) else { return nil }
    return (key, flags)
  }

  func apply(_ settings: [String: Any]) {
    localBindings.removeAll()
    for name in ["search", "lock", "new"] {
      if let text = settings["shortcut_" + name] as? String, let binding = parse(text) {
        localBindings[name] = binding
      }
    }
  }

  func record(name: String, bindings: [String: String]) -> String? {
    guard !recording, NSApp.modalWindow == nil else { return nil }
    recording = true
    defer { recording = false }
    let alert = NSAlert()
    alert.messageText = NativePresentation.tr("shortcuts.recorder.title", arguments: ["action": NativePresentation.tr(labels[name] ?? name)])
    alert.informativeText = NativePresentation.tr("native.record.text.item2")
    let preview = NSTextField(wrappingLabelWithString: NativePresentation.tr("native.record.text.item3"))
    preview.frame = NSRect(x: 0, y: 0, width: 380, height: 60)
    alert.accessoryView = preview
    alert.addButton(withTitle: NativePresentation.tr("native.record.text.item4"))
    alert.addButton(withTitle: NativePresentation.tr("common.cancel"))
    alert.buttons.first?.isEnabled = false
    var chosen: String?
    let monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
      guard let self = self, event.window === alert.window else { return event }
      let flags = event.modifierFlags.intersection(self.modifiers)
      if event.keyCode == 53 && flags.isEmpty {
        NSApp.abortModal()
        alert.window.orderOut(nil)
        return nil
      }
      if event.keyCode == 36 && flags.isEmpty && chosen != nil { return event }
      if event.isARepeat { return nil }
      chosen = nil
      alert.buttons.first?.isEnabled = false
      guard let key = self.keys.first(where: { $0.value == event.keyCode })?.key,
            flags.contains(.command) || flags.contains(.control) else {
        preview.stringValue = NativePresentation.tr("native.record.text.item5")
        return nil
      }
      if self.reserved.contains(where: { self.parse($0).map { $0.0 == event.keyCode && $0.1 == flags } ?? false }) {
        preview.stringValue = NativePresentation.tr("native.record.text.item6")
        return nil
      }
      if let duplicate = bindings.first(where: { entry in
        entry.key != name && (self.parse(entry.value).map { $0.0 == event.keyCode && $0.1 == flags } ?? false)
      }) {
        preview.stringValue = NativePresentation.tr("shortcuts.recorder.duplicate", arguments: ["action": NativePresentation.tr(self.labels[duplicate.key] ?? duplicate.key)])
        return nil
      }
      var parts: [String] = []
      if flags.contains(.control) { parts.append("control") }
      if flags.contains(.option) { parts.append("option") }
      if flags.contains(.shift) { parts.append("shift") }
      if flags.contains(.command) { parts.append("command") }
      chosen = (parts + [key]).joined(separator: "+")
      preview.stringValue = (flags.contains(.control) ? "⌃" : "") + (flags.contains(.option) ? "⌥" : "") + (flags.contains(.shift) ? "⇧" : "") + (flags.contains(.command) ? "⌘" : "") + (key == "space" ? "Space" : key.uppercased())
      alert.buttons.first?.isEnabled = true
      return nil
    }
    defer { if let monitor = monitor { NSEvent.removeMonitor(monitor) } }
    return alert.runModal() == .alertFirstButtonReturn ? chosen : nil
  }

  deinit {
    if let localMonitor = localMonitor { NSEvent.removeMonitor(localMonitor) }
  }
}

// 与 Flutter 共用用户导入的 JSON 语言包；这里只处理 UI 文案，不读取保险库内容。
enum NativePresentation {
  private static let lock = NSLock()
  private static let tokenPattern = try! NSRegularExpression(pattern: "\\{([a-zA-Z][a-zA-Z0-9_]*)\\}")
  private static let reference: [String: [String: Any]] = {
    // Flutter 已把同一份内置目录打包进 App.framework，无须复制或另存默认文案。
    guard let root = Bundle.main.privateFrameworksURL,
          let data = try? Data(contentsOf: root.appendingPathComponent("App.framework/Resources/flutter_assets/assets/languages/zh-CN.json")),
          let pack = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          pack["format"] as? String == "credpivot-language", pack["version"] as? Int == 2,
          let messages = pack["messages"] as? [String: [String: Any]] else { return [:] }
    return messages
  }()
  private static var messages: [String: String] = reference.reduce(into: [:]) { result, entry in
    result[entry.key] = entry.value["source"] as? String
  }

  private static func parameters(_ template: String) -> Set<String> {
    let text = template as NSString
    return Set(tokenPattern.matches(in: template, range: NSRange(location: 0, length: text.length)).map { text.substring(with: $0.range(at: 1)) })
  }

  static func reload() {
    var updated: [String: String] = reference.reduce(into: [:]) { result, entry in result[entry.key] = entry.value["source"] as? String }
    // 终端操作可能在后台线程返回错误文案，不能与主线程切换语言并发读写字典。
    defer { lock.lock(); messages = updated; lock.unlock() }
    guard let locale = AppPreferences.settings()["language"] as? String, locale != "zh-CN",
          locale.range(of: "^[a-zA-Z0-9_-]{1,64}$", options: .regularExpression) != nil else { return }
    let path = AppDelegate.dataDirectory.appendingPathComponent("languages/\(locale).json")
    guard let handle = try? FileHandle(forReadingFrom: path) else { return }
    defer { try? handle.close() }
    guard let data = try? handle.read(upToCount: 4 * 1024 * 1024 + 1), data.count <= 4 * 1024 * 1024,
          let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          value["format"] as? String == "credpivot-language", value["version"] as? Int == 2,
          value["locale"] as? String == locale,
          let translated = value["messages"] as? [String: [String: Any]], translated.count <= 10000 else { return }
    var candidate = updated
    for (key, entry) in translated {
      // 版本下线的文案不能让整份语言包失效，原生界面继续使用其余译文。
      guard let source = reference[key]?["source"] as? String else { continue }
      guard let translation = entry["translation"] as? String, translation.count <= 8192 else { return }
      if translation.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { continue }
      guard parameters(source) == parameters(translation) else { return }
      candidate[key] = translation
    }
    updated = candidate
  }

  static func tr(_ key: String, arguments: [String: String] = [:]) -> String {
    lock.lock()
    let template = messages[key] ?? key
    lock.unlock()
    guard !arguments.isEmpty else { return template }
    let text = template as NSString
    var result = template
    // 按原始范围逆序替换，不递归展开参数中的花括号或用户数据。
    for match in tokenPattern.matches(in: template, range: NSRange(location: 0, length: text.length)).reversed() {
      let name = text.substring(with: match.range(at: 1))
      guard let value = arguments[name], let range = Range(match.range, in: result) else { continue }
      result.replaceSubrange(range, with: value)
    }
    return result
  }
}
