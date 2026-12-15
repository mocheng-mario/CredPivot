import Foundation
import Security
import LocalAuthentication

struct CPCloudKeyError: Error {
  let key: String
  init(_ key: String) { self.key = key }
  static let conflict = CPCloudKeyError("sync.errors.cloudKeychainMigration")
  static func status(_ value: OSStatus) -> Self {
    switch value {
    case errSecMissingEntitlement: return Self("sync.errors.cloudKeychainSigning")
    case errSecInteractionNotAllowed: return Self("sync.errors.cloudKeychainLocked")
    case errSecAuthFailed, errSecUserCanceled, errSecNoAccessForItem: return Self("sync.errors.cloudKeychainAccess")
    default: return Self("sync.errors.keychain")
    }
  }
}
struct CPCloudItem: Equatable {let value: Data; let ref: Data}
enum CPCloudSlot {case protectedStore, legacy}
protocol CPCloudSlots {
  func read(_ slot: CPCloudSlot) throws -> CPCloudItem?
  func addProtected(_ value: Data) throws // create-only; duplicate is never an update
  func updateProtected(_ item: CPCloudItem, _ value: Data) throws
  func remove(_ slot: CPCloudSlot, _ exact: CPCloudItem) throws
}
enum CPCloudKeyOp {case read, store(Data), forget}

// The caller serializes all changes. Only the protected store can be authoritative or returned.
// Interrupted copies retry idempotently. Contradictory values are never deleted or overwritten.
enum CPCloudKeyMigration {
  static func run(_ op: CPCloudKeyOp, slots: CPCloudSlots, current: () -> Bool) throws -> Data? {
    func gate() throws {if !current() {throw CPCloudKeyError("sync.errors.locked")}}
    try gate()
    var item=try slots.read(.protectedStore)
    try gate()
    if let old=try slots.read(.legacy) {
      if item == nil {
        try gate();try slots.addProtected(old.value)
        item=try slots.read(.protectedStore)
      }
      guard let copy=item, copy.value==old.value else {throw CPCloudKeyError.conflict}
      try gate()
      // Resolve exact references again immediately before modifying the source; do not delete by service.
      guard try slots.read(.protectedStore)==copy, try slots.read(.legacy)==old else {throw CPCloudKeyError.conflict}
      try gate();try slots.remove(.legacy,old)
    }
    try gate()
    switch op {
    case .read: return item?.value
    case .store(let value):
      guard !value.isEmpty,value.count<=32768 else {throw CPCloudKeyError("sync.errors.configuration")}
      if let prior=item {
        if prior.value != value {try gate();try slots.updateProtected(prior,value)}
      } else {try gate();try slots.addProtected(value)}
      guard try slots.read(.protectedStore)?.value==value else {throw CPCloudKeyError.conflict}
    case .forget:
      if let prior=item {try gate();try slots.remove(.protectedStore,prior)}
    }
    try gate();return nil
  }
}

struct CPSystemCloudSlots: CPCloudSlots {
  let service: String
  let account: String
  let group: String
  init(service: String, account: String) throws {
    guard let group=Self.signedGroup() else {throw CPCloudKeyError("sync.errors.cloudKeychainSigning")}
    self.service=service;self.account=account;self.group=group
  }
  // No signing changes or shared group fallback: use this signed bundle's own application identifier.
  static func signedGroup() -> String? {
    var me:SecCode?,code:SecStaticCode?,raw:CFDictionary?
    guard SecCodeCopySelf([], &me)==errSecSuccess,let me,
      SecCodeCopyStaticCode(me,[],&code)==errSecSuccess,let code,
      SecCodeCopySigningInformation(code,SecCSFlags(rawValue:kSecCSSigningInformation),&raw)==errSecSuccess,
      let info=raw as? [String:Any],let team=info[kSecCodeInfoTeamIdentifier as String] as? String,!team.isEmpty,
      let ent=info[kSecCodeInfoEntitlementsDict as String] as? [String:Any],
      let id=(ent["com.apple.application-identifier"] ?? ent["application-identifier"]) as? String,
      let bundle=Bundle.main.bundleIdentifier,id.hasSuffix("."+bundle),
      let prefix=id.split(separator:".").first,prefix.count==10,prefix.allSatisfy({$0.isASCII && ($0.isUppercase || $0.isNumber)}),
      id==String(prefix)+"."+bundle else{return nil}
    return id
  }
  // Explicitly confirmed local RESET only; unlike migration this intentionally clears all accounts
  // in this build's two service namespaces, never the whole keychain or an unrelated access group.
  static func reset(services:[String],current:()->Bool) throws {
    let group=signedGroup()
    var first:CPCloudKeyError? = group == nil ? CPCloudKeyError("sync.errors.cloudKeychainSigning") : nil
    // Even an unsigned build can honour an explicit purge of its legacy services.
    // It cannot check the protected store, so never report a complete purge in that case.
    for s in services {for dp in [true,false] where !dp || group != nil {
      guard current() else {throw CPCloudKeyError("sync.errors.locked")}
      let context=LAContext();context.interactionNotAllowed=true
      var q:[String:Any]=[kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:dp ? s+".dp.v1" : s,
        kSecAttrSynchronizable as String:false,kSecUseDataProtectionKeychain as String:dp,kSecUseAuthenticationContext as String:context]
      if dp,let group {q[kSecAttrAccessGroup as String]=group}
      let r=SecItemDelete(q as CFDictionary)
      if r != errSecSuccess && r != errSecItemNotFound {first=first ?? CPCloudKeyError.status(r)}
    }}
    if let first {throw first}
  }
  private func query(_ slot: CPCloudSlot)->[String:Any] {
    let dp=slot == .protectedStore,auth=LAContext();auth.interactionNotAllowed=true
    var q:[String:Any]=[kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:dp ? service+".dp.v1" : service,
      kSecAttrAccount as String:account,kSecAttrSynchronizable as String:false,kSecUseDataProtectionKeychain as String:dp,
      kSecUseAuthenticationContext as String:auth]
    if dp {q[kSecAttrAccessGroup as String]=group}
    return q
  }
  func read(_ slot: CPCloudSlot) throws -> CPCloudItem? {
    var q=query(slot),r:CFTypeRef?
    q[kSecReturnData as String]=true;q[kSecReturnAttributes as String]=true;q[kSecReturnPersistentRef as String]=true
    q[kSecMatchLimit as String]=kSecMatchLimitOne
    let status=SecItemCopyMatching(q as CFDictionary,&r)
    if status==errSecItemNotFound {return nil}
    guard status==errSecSuccess else {throw CPCloudKeyError.status(status)}
    guard let m=r as? [String:Any],let v=m[kSecValueData as String] as? Data,!v.isEmpty,v.count<=32768,
      let ref=m[kSecValuePersistentRef as String] as? Data,!ref.isEmpty else {throw CPCloudKeyError.conflict}
    if slot == .protectedStore {
      guard m[kSecAttrAccessible as String] as? String==kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
            m[kSecAttrAccessGroup as String] as? String==group,
            (m[kSecAttrSynchronizable as String] as? NSNumber)?.boolValue != true else {throw CPCloudKeyError.conflict}
    }
    return CPCloudItem(value:v,ref:ref)
  }
  func addProtected(_ value:Data) throws {
    var q=query(.protectedStore);q[kSecAttrAccessible as String]=kSecAttrAccessibleWhenUnlockedThisDeviceOnly;q[kSecValueData as String]=value
    let st=SecItemAdd(q as CFDictionary,nil)
    if st != errSecSuccess && st != errSecDuplicateItem {throw CPCloudKeyError.status(st)}
    // The caller verifies the value even after a duplicate; it may belong to a newer attempt.
  }
  private func exact(_ slot:CPCloudSlot,_ item:CPCloudItem) throws -> CFDictionary {
    guard try read(slot)==item else{throw CPCloudKeyError.conflict}
    let auth=LAContext();auth.interactionNotAllowed=true
    return [kSecValuePersistentRef as String:item.ref,kSecUseDataProtectionKeychain as String:slot == .protectedStore,
            kSecUseAuthenticationContext as String:auth] as CFDictionary
  }
  func updateProtected(_ item:CPCloudItem,_ value:Data) throws {
    let st=SecItemUpdate(try exact(.protectedStore,item),[kSecValueData as String:value] as CFDictionary)
    guard st==errSecSuccess else{throw CPCloudKeyError.status(st)}
  }
  func remove(_ slot:CPCloudSlot,_ item:CPCloudItem) throws {
    let st=SecItemDelete(try exact(slot,item))
    guard st==errSecSuccess || st==errSecItemNotFound else {throw CPCloudKeyError.status(st)}
  }
}
