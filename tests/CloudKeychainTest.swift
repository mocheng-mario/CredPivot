import Foundation
import Security

private final class Slots:CPCloudSlots {
  var old:CPCloudItem?,secure:CPCloudItem?,failRead=false,failDelete=false,race=false
  var onAdd:(()->Void)?;var log=[String]()
  static func row(_ value:String,_ ref:String)->CPCloudItem{CPCloudItem(value:Data(value.utf8),ref:Data(ref.utf8))}
  init(_ a:String?,_ b:String?=nil){old=a.map{Self.row($0,"o")};secure=b.map{Self.row($0,"n")}}
  func read(_ slot:CPCloudSlot)throws->CPCloudItem?{log.append(slot == .legacy ? "old":"new")
    if slot == .protectedStore && failRead{throw CPCloudKeyError.status(errSecInteractionNotAllowed)}
    return slot == .legacy ? old:secure}
  func addProtected(_ value:Data)throws{log.append("add"); if secure==nil{secure=CPCloudItem(value:value,ref:Data("n".utf8))};onAdd?();if race{secure=Self.row("changed","n")}}
  func updateProtected(_ exact:CPCloudItem,_ value:Data)throws{guard secure==exact else{throw CPCloudKeyError.conflict};secure=CPCloudItem(value:value,ref:exact.ref)}
  func remove(_ slot:CPCloudSlot,_ exact:CPCloudItem)throws{
    if slot == .legacy{guard old==exact else{throw CPCloudKeyError.conflict};if failDelete{throw CPCloudKeyError.status(errSecAuthFailed)};old=nil}
    else{guard secure==exact else{throw CPCloudKeyError.conflict};secure=nil}
  }
}
@main struct CloudKeychainTest {
  static func denied(_ key:String,_ act:()throws->Void){do{try act();fatalError("expected failure")}catch let e as CPCloudKeyError{precondition(e.key==key)}catch{fatalError()}}
  static func main()throws{
    let good=Slots("old");let x=try CPCloudKeyMigration.run(.read,slots:good){true};precondition(x==Data("old".utf8) && good.old==nil && good.secure?.value==x)
    let conflict=Slots("old","new");denied("sync.errors.cloudKeychainMigration"){_=try CPCloudKeyMigration.run(.read,slots:conflict){true}}
    precondition(conflict.old != nil && conflict.secure==Slots.row("new","n"))
    let different=Slots("old");different.race=true;denied("sync.errors.cloudKeychainMigration"){_=try CPCloudKeyMigration.run(.read,slots:different){true}};precondition(different.old != nil)
    let interrupted=Slots("old");var alive=true;interrupted.onAdd={alive=false}
    denied("sync.errors.locked"){_=try CPCloudKeyMigration.run(.read,slots:interrupted){alive}}
    precondition(interrupted.old != nil && interrupted.secure != nil);_=try CPCloudKeyMigration.run(.read,slots:interrupted){true};precondition(interrupted.old==nil)
    let fail=Slots("old");fail.failDelete=true;denied("sync.errors.cloudKeychainAccess"){_=try CPCloudKeyMigration.run(.forget,slots:fail){true}}
    precondition(fail.old != nil && fail.secure != nil);fail.failDelete=false
    _=try CPCloudKeyMigration.run(.store(Data("rotated".utf8)),slots:fail){true};precondition(fail.secure==Slots.row("rotated","n") && fail.old==nil)
    _=try CPCloudKeyMigration.run(.forget,slots:fail){true};precondition(fail.secure==nil)
    let locked=Slots("stable");locked.failRead=true;denied("sync.errors.cloudKeychainLocked"){_=try CPCloudKeyMigration.run(.read,slots:locked){true}}
    precondition(locked.log==["new"] && locked.old != nil)
    let fresh=Slots(nil);let empty=try CPCloudKeyMigration.run(.read,slots:fresh){true};precondition(empty==nil)
    precondition(CPCloudKeyError.status(errSecMissingEntitlement).key=="sync.errors.cloudKeychainSigning")
    // The isolated test executable has no access group. Never call SecItem on any live keychain.
    precondition(CPSystemCloudSlots.signedGroup()==nil)
    denied("sync.errors.cloudKeychainSigning"){_=try CPSystemCloudSlots(service:"test.not.queried",account:"fixture")}
    print("PASS private cloud Keychain: migration/restart/collision/rotation/lock/denial/default signing, no system items queried")
  }
}
