import Foundation
@main enum SyncMemorySamplingTest {
  static func invoke(_ id:Int,_ step:String,_ phase:String?=nil)->[String:Any]? {
    let ready=DispatchSemaphore(value:0)
    var output:[String:Any]?
    SyncMemorySamples.shared.update(id:id,step:step,stage:phase){ result in output=result;ready.signal() }
    precondition(ready.wait(timeout:.now()+4) == .success)
    return output
  }
  static func main() {
    _=invoke(1,"begin");_=invoke(1,"stage","prepare")
    var ballast=Data(repeating:113,count:16*1024*1024)
    ballast.withUnsafeMutableBytes { (b:UnsafeMutableRawBufferPointer) in
      for i in stride(from:0,to:b.count,by:4096){ b[i] = UInt8(truncatingIfNeeded:i/4096) }
    }
    Thread.sleep(forTimeInterval:0.35)
    withExtendedLifetime(ballast) {
      let row=invoke(1,"end")!
      let start=row["start"] as! Int,peak=row["peak"] as! Int,last=row["end"] as! Int
      precondition(start>0 && peak>=start && peak>=last && row["phase"] as? String=="prepare")
      print("PASS native process sampler: start=\(start) peak=\(peak) end=\(last) stage=prepare")
    }
    _=invoke(2,"begin");precondition(invoke(1,"end")==nil)
    _=invoke(2,"stage","not-a-stage");precondition(invoke(2,"end")?["phase"] as? String=="status")
    print("PASS completed/cancelled identifier isolation; fixed stage whitelist")

    _=invoke(3,"begin");_=invoke(3,"stage","cleanup")
    let clock: UInt64 = 1_000_000
    let small = CleanupHTTPAttempt(id:3,role:.listing,at:clock)
    small.headers(at:clock+125_000_000);small.data(200)
    SyncMemorySamples.shared.recordCleanup(small.finish(sent:32,interrupted:false,at:clock+130_000_000))
    let large = CleanupHTTPAttempt(id:3,role:.snapshot,at:clock)
    large.headers(at:clock+4_000_000);large.data(1024*1024);large.data(2*1024*1024)
    SyncMemorySamples.shared.recordCleanup(large.finish(sent:0,interrupted:false,at:clock+204_000_000))
    let abort = CleanupHTTPAttempt(id:3,role:.listing,at:clock)
    SyncMemorySamples.shared.recordCleanup(abort.finish(sent:0,interrupted:true,at:clock+25_000_000))
    let secret = CleanupHTTPAttempt(id:3,role:.auth,at:clock)
    secret.headers(at:clock+1_000_000);secret.data(65)
    SyncMemorySamples.shared.recordCleanup(secret.finish(sent:128,interrupted:false,at:clock+2_000_000))
    let result=invoke(3,"end")!["cleanup_http"] as! [String:[String:Int]]
    precondition(Set(result.keys)==Set(["listing","snapshot","auth"]))
    precondition(result["listing"]==["count":2,"missing":1,"partial":1,"wait_us":150000,"body_us":5000,"rx":200,"tx":32])
    precondition(result["snapshot"]==["count":1,"missing":0,"partial":0,"wait_us":4000,"body_us":200000,"rx":3145728,"tx":0])
    precondition(result["auth"]?["rx"]==0 && result["auth"]?["tx"]==0 && result["auth"]?["count"]==1)
    _=invoke(4,"begin");_=invoke(4,"stage","cleanup")
    SyncMemorySamples.shared.recordCleanup(large.finish(sent:0,interrupted:false,at:clock+210_000_000))
    precondition((invoke(4,"end")!["cleanup_http"] as! [String:[String:Int]]).isEmpty)
    _=invoke(5,"begin");precondition(invoke(5,"end")!["cleanup_http"]==nil)
    precondition(CleanupHTTPRole.webDAV(method:"PROPFIND",path:"snapshots/")==(.listing))
    precondition(CleanupHTTPRole.webDAV(method:"GET",path:"snapshots/synthetic.ovb")==(.snapshot))
    precondition(CleanupHTTPRole.webDAV(method:"GET",path:"backups/synthetic.json")==(.metadata))
    precondition(CleanupHTTPRole.webDAV(method:"DELETE",path:"snapshots/synthetic.ovb")==(.delete))
    print("PASS cleanup delayed headers, large body, partial failures, auth redaction, stale/empty/missing runs, fixed WebDAV roles")
  }
}
