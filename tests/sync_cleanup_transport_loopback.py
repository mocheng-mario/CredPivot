"""Run the production URLSession transfer/counters against synthetic loopback HTTP only (macOS)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import os
import subprocess
import tempfile
import threading
import time


class Fixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        n = int(self.headers["Content-Length"])
        assert self.path == "/wait" and n == 128
        self.rfile.read(n)
        time.sleep(.24)
        self.send_response(200)
        self.send_header("Content-Length", "64")
        self.end_headers()
        self.wfile.write(b"x" * 64)

    def do_GET(self):
        assert self.path in ("/transfer", "/partial")
        whole = self.path == "/transfer"
        size = 2 * 1024 * 1024 if whole else 8192
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(b"x" * 2048)
        self.wfile.flush()
        time.sleep(.24 if whole else .08)
        if whole:
            self.wfile.write(b"x" * (size - 2048))
        else:
            self.close_connection = True


ROOT = Path(__file__).resolve().parents[1]
runner = ROOT / "apps/macos/macos/Runner"
source = (runner / "CredPivotPlatform.swift").read_text()
# Compile the exact implementation, not a fake transport or duplicate copy. AppKit/Flutter
# are unnecessary here. Marker changes should fail the check, never skip it silently.
start = source.index("private final class SyncHTTPTransfer:")
end = source.index("private typealias WebDAVTransfer", start)
exception = source[source.index("private struct WebDAVHeadNotSent:"):].split("}", 1)[0] + "}"
swift = "import Foundation\nimport OSLog\n" + exception + "\n" + source[start:end] + r"""
@main enum Loopback {
  static func sample(_ step: String, _ phase: String?=nil) async -> [String:Any]? {
    await withCheckedContinuation { c in
      SyncMemorySamples.shared.update(id:1,step:step,stage:phase) { result in c.resume(returning:result) }
    }
  }
  static func main() async throws {
    let origin="http://127.0.0.1:" + CommandLine.arguments[1]
    _=await sample("begin");_=await sample("stage","cleanup")
    for (path,role) in [("/wait",CleanupHTTPRole.listing),("/transfer",.snapshot),("/partial",.metadata)] {
      var request=URLRequest(url:URL(string:origin + path)!)
      if path == "/wait" {request.httpMethod="POST";request.httpBody=Data(repeating:65,count:128)}
      let transfer=SyncHTTPTransfer(limit:4*1024*1024,cleanupContext:(1,role))
      do {
        let result=try await transfer.run(request)
        precondition(result.response.statusCode==200 && path != "/partial")
      } catch { if path != "/partial" {throw error} }
    }
    let row=await sample("end")!, groups=row["cleanup_http"] as! [String:[String:Int]]
    let wait=groups["listing"]!, payload=groups["snapshot"]!, partial=groups["metadata"]!
    precondition(wait["count"]==1 && wait["rx"]==64 && wait["tx"]==128 && wait["wait_us"]! >= 170_000)
    precondition(payload["count"]==1 && payload["rx"]==2*1024*1024 && payload["body_us"]! >= 170_000)
    precondition(partial["count"]==1 && partial["partial"]==1 && partial["missing"]==0 && partial["rx"]==2048)
    print("PASS actual URLSession cleanup: 64 B delayed headers \(wait["wait_us"]!) us; 2 MiB spaced body \(payload["body_us"]!) us; interrupted body \(partial["rx"]!) B; upload \(wait["tx"]!) B")
  }
}
"""
xcrun = "/usr/bin/xcrun"
compiler = subprocess.check_output([xcrun,"--sdk","macosx","--find","swiftc"],text=True).strip()
sdk = subprocess.check_output([xcrun,"--sdk","macosx","--show-sdk-path"],text=True).strip()
with tempfile.TemporaryDirectory(prefix="credpivot-cleanup-http-") as tmp:
    d=Path(tmp); main=d/"Fixture.swift"; main.write_text(swift)
    subprocess.run([compiler,"-sdk",sdk,"-parse-as-library","-module-cache-path",str(d/"modules"),
                    str(runner/"ProcessMemory.swift"),str(main),"-o",str(d/"check")],check=True)
    with ThreadingHTTPServer(("127.0.0.1",0),Fixture) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            subprocess.run([str(d/"check"),str(server.server_port)],check=True,timeout=30)
        finally:
            server.shutdown();worker.join()
