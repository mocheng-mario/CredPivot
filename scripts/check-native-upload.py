#!/usr/bin/env python3
"""Check real Swift file/HTTP methods with synthetic metadata and loopback HTTP.
No App, Rust runtime, keychain, account lookup, CloudKit service, or real cloud data.
"""
from pathlib import Path
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import subprocess
import tempfile
import threading

root = Path(__file__).resolve().parents[1]
platform = (root / 'apps/macos/macos/Runner/CredPivotPlatform.swift').read_text()
file_body = platform[platform.index('private final class SyncCiphertextFile:'):platform.index('private final class SyncHTTPTransfer:')]
http_body = platform[platform.index('private final class SyncHTTPTransfer:'):platform.index('private typealias WebDAVTransfer')]
memory = (root / 'apps/macos/macos/Runner/ProcessMemory.swift').read_text()
memory_body = memory[memory.index('enum CleanupHTTPRole:'):memory.index('private struct CleanupHTTPTotals {')]
folder = root / 'target/security-upload-review/native'
folder.mkdir(parents=True, exist_ok=True)
body = r'''
import Foundation
import Darwin
import CryptoKit
import CloudKit
import OSLog
struct WebDAVFailure: Error { let key: String; init(_ key: String) { self.key = key } }
struct WebDAVHeadNotSent: Error { let key: String }
MEMORY_BODY
final class SyncMemorySamples {
  static let shared = SyncMemorySamples()
  func activeRun() -> Int? { nil }
  func recordCleanup(_ sample: CleanupHTTPSample) {}
  func recordNetwork(_ sample: CleanupHTTPSample) {}
}
enum NativeFixture { nonisolated(unsafe) static var metadata: [String:Any] = [:] }
enum LocalVaultUnlock {
  static func request(_ request: [String:Any]) -> [String:Any]? { NativeFixture.metadata }
  static func requestAsync(_ request: [String:Any]) async -> [String:Any]? { NativeFixture.metadata }
}
FILE_BODY
HTTP_BODY
private struct CheckFailure: Error { let message: String }
private func check(_ value: Bool, _ message: String) throws {
  guard value else { throw CheckFailure(message: message) }
  print("PASS: " + message)
}
private func reject(_ file: SyncCiphertextFile, _ message: String) throws {
  do { let input = try file.input(); try input.close(); throw CheckFailure(message: message) }
  catch is CheckFailure { throw CheckFailure(message: message) }
  catch { print("PASS: " + message) }
}
@main private enum NativeUploadChecks {
  static func main() async throws {
    let folder = URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
    let endpoint = URL(string:CommandLine.arguments[2])!
    let path = folder.appendingPathComponent("ciphertext.ovb")
    let payload = Data([79,86,66,49] + (0..<131072).map { UInt8($0 % 251) })
    let expected = SHA256.hash(data:payload).map { String(format:"%02x",$0) }.joined()
    try payload.write(to:path)
    try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:path.path)
    var info = stat()
    let probe = Darwin.open(path.path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC)
    guard probe>=0, fstat(probe,&info)==0 else { throw CheckFailure(message:"fixture stat failed") }
    Darwin.close(probe)
    NativeFixture.metadata = ["file":["id":"synthetic-file","generation":NSNumber(value:1)],"path":path.path,
      "bytes":payload.count,"sha256":expected,"device":UInt64(bitPattern:Int64(info.st_dev)),"inode":UInt64(info.st_ino)]
    let file = try await SyncCiphertextFile.inspect(["id":"synthetic-file","generation":1])
    var request = URLRequest(url:endpoint)
    request.httpMethod = "PUT"
    request.setValue(String(payload.count),forHTTPHeaderField:"Content-Length")
    let transfer = SyncHTTPTransfer(limit:1024)
    let reply = try await transfer.run(request,timeout:10,resourceTimeout:10,uploadFile:file)
    try check(reply.response.statusCode==200 && String(data:reply.data,encoding:.utf8)==expected,
      "production HTTP transfer uploads through its validated descriptor URL")

    let input = try file.input()
    defer { try? input.close() }
    let original = folder.appendingPathComponent("original.ovb")
    try FileManager.default.moveItem(at:path,to:original)
    try Data(repeating:120,count:payload.count).write(to:path)
    try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:path.path)
    let pinned = URL(fileURLWithPath:"/dev/fd/\(input.fileDescriptor)")
    try input.seek(toOffset:0)
    let asset = CKAsset(fileURL:pinned)
    guard let assetURL = asset.fileURL else { throw CheckFailure(message:"asset lost file URL") }
    try check(try Data(contentsOf:assetURL)==payload,"CloudKit asset URL still reads the original inode after pathname replacement")
    try input.seek(toOffset:0)
    let configuration = URLSessionConfiguration.ephemeral
    configuration.urlCache = nil; configuration.urlCredentialStorage = nil
    configuration.httpCookieStorage = nil; configuration.httpShouldSetCookies = false
    let session = URLSession(configuration:configuration)
    defer { session.invalidateAndCancel() }
    let (sent,response) = try await session.upload(for:request,fromFile:pinned)
    try check((response as? HTTPURLResponse)?.statusCode==200 && String(data:sent,encoding:.utf8)==expected,
      "Foundation file upload reads original bytes after pathname replacement")
    try reject(file,"native input rejects a different regular inode despite matching size and permissions")
    try FileManager.default.removeItem(at:path)
    try FileManager.default.moveItem(at:original,to:path)
    for kind in ["symlink","hardlink"] {
      try FileManager.default.moveItem(at:path,to:original)
      let other = folder.appendingPathComponent("outside-"+kind)
      try payload.write(to:other)
      try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:other.path)
      if kind=="symlink" { try FileManager.default.createSymbolicLink(at:path,withDestinationURL:other) }
      else { try FileManager.default.linkItem(at:other,to:path) }
      try reject(file,"native input rejects " + kind + " replacement")
      try FileManager.default.removeItem(at:path)
      try FileManager.default.moveItem(at:original,to:path)
    }
    try FileManager.default.setAttributes([.posixPermissions:0o644],ofItemAtPath:path.path)
    try reject(file,"native input rejects widened permissions")
    try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:path.path)
    try Data([79,86,66,49]).write(to:path)
    try reject(file,"native input rejects changed byte length")
    let legacyPath = folder.appendingPathComponent("legacy-head.json")
    FileManager.default.createFile(atPath:legacyPath.path,contents:nil,attributes:[.posixPermissions:0o600])
    let output = try SyncCiphertextFile.output(legacyPath.path)
    defer { try? output.close() }
    try output.write(contentsOf:Data("synthetic head".utf8)); try output.seek(toOffset:0)
    try check(try Data(contentsOf:URL(fileURLWithPath:"/dev/fd/\(output.fileDescriptor)"))==Data("synthetic head".utf8),
      "legacy asset staging descriptor is readable after writing without reopening its pathname")
  }
}
'''.replace('MEMORY_BODY', memory_body).replace('FILE_BODY', file_body).replace('HTTP_BODY', http_body)
source = folder / 'NativeUploadCheck.swift'
binary = folder / 'NativeUploadCheck'
source.write_text(body)
print('Extracted production methods SHA256:', hashlib.sha256((file_body + http_body + memory_body).encode()).hexdigest(), flush=True)
env = os.environ.copy()
env.setdefault('DEVELOPER_DIR', '/Applications/Xcode-27.1.0.app/Contents/Developer')
home = folder / 'home'
home.mkdir(exist_ok=True)
env['HOME'] = str(home)
subprocess.run(['/usr/bin/xcrun', 'swiftc', '-parse-as-library', '-target', 'arm64-apple-macos15.0',
                '-module-cache-path', str(folder / 'modules'), str(source), '-o', str(binary)],
               env=env, check=True, timeout=120)

class Handler(BaseHTTPRequestHandler):
    def do_PUT(self):
        self.connection.settimeout(10)
        length = int(self.headers.get('Content-Length', '0'))
        if not 0 < length <= 1024 * 1024:
            self.send_error(400)
            return
        data = self.rfile.read(length)
        digest = hashlib.sha256(data).hexdigest().encode()
        self.send_response(200 if len(data) == length else 400)
        self.send_header('Content-Length', str(len(digest)))
        self.end_headers()
        self.wfile.write(digest)
    def log_message(self, *args):
        pass

server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    with tempfile.TemporaryDirectory(prefix='fixture-', dir=folder) as fixture:
        subprocess.run([str(binary), fixture, f'http://127.0.0.1:{server.server_port}/synthetic'], env=env, check=True, timeout=60)
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
