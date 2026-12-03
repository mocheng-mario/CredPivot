import Darwin
import Foundation
import LightweightCodeRequirements
import Security

private let chromeTeam = "EQHXZ8M8AV"
private let chromeIdentifiers = [
    "com.google.Chrome", "com.google.Chrome.canary",
    "com.google.Chrome.helper", "com.google.Chrome.helper.GPU",
    "com.google.Chrome.helper.renderer", "com.google.Chrome.helper.Renderer",
    "com.google.Chrome.canary.helper", "com.google.Chrome.canary.helper.GPU",
    "com.google.Chrome.canary.helper.renderer", "com.google.Chrome.canary.helper.Renderer",
]
private let firefoxIdentifiers = [
    "org.mozilla.firefox", "org.mozilla.firefoxdeveloperedition", "org.mozilla.nightly", "nmhproxy",
]

private enum BrowserCheck: Int32 {
    case chrome = 0
    case firefox = 1
    case chromeVerifiedAfterUpdate = 2
    case parentUnknown = -1
    case signatureRejected = -2
    case verificationUnavailable = -3
}

@_cdecl("credpivot_check_browser_signature")
public func checkBrowserSignature(_ pid: pid_t) -> Int32 {
    let token = auditToken(for: pid)
    let attributes: [String: Any]
    if let token {
        // 普通校验与更新后的进程校验绑定到同一个进程实例。
        attributes = [kSecGuestAttributeAudit as String: withUnsafeBytes(of: token) { Data($0) }]
    } else {
        attributes = [kSecGuestAttributePid as String: pid]
    }
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess,
          let code else { return BrowserCheck.parentUnknown.rawValue }

    guard let chromeStatus = checkSignature(code, team: chromeTeam, identifiers: chromeIdentifiers) else {
        return BrowserCheck.verificationUnavailable.rawValue
    }
    if chromeStatus == errSecSuccess { return BrowserCheck.chrome.rawValue }

    guard let firefoxStatus = checkSignature(code, team: "43AQ936H96", identifiers: firefoxIdentifiers) else {
        return BrowserCheck.verificationUnavailable.rawValue
    }
    if firefoxStatus == errSecSuccess { return BrowserCheck.firefox.rawValue }

    guard chromeStatus == errSecCSStaticCodeChanged, let token, verifyRunningChrome(token) else {
        return BrowserCheck.signatureRejected.rawValue
    }
    return BrowserCheck.chromeVerifiedAfterUpdate.rawValue
}

private func checkSignature(_ code: SecCode, team: String, identifiers: [String]) -> OSStatus? {
    let identities = identifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ")
    let expression = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and (\(identities))"
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString(expression as CFString, [], &requirement) == errSecSuccess,
          let requirement else { return nil }
    return SecCodeCheckValidity(code, [], requirement)
}

private func verifyRunningChrome(_ token: audit_token_t) -> Bool {
    guard let task = SecTaskCreateWithAuditToken(nil, token) else { return false }
    do {
        let requirement = try ProcessCodeRequirement.allOf {
            ValidationCategory(.developerID)
            TeamIdentifier(chromeTeam)
            SigningIdentifier.in(chromeIdentifiers)
            ProcessCodeSigningFlags.isSuperset(of: [.isSigned, .isDynamicallyValid])
        }
        return try SecTaskValidateForRequirement(task: task, requirement: requirement)
    } catch {
        return false
    }
}

private func auditToken(for pid: pid_t) -> audit_token_t? {
    var port: mach_port_name_t = 0
    guard task_name_for_pid(mach_task_self_, pid, &port) == KERN_SUCCESS else { return nil }
    defer { mach_port_deallocate(mach_task_self_, port) }

    var token = audit_token_t()
    let expectedCount = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.stride)
    var count = expectedCount
    let status = withUnsafeMutablePointer(to: &token) { pointer in
        pointer.withMemoryRebound(to: integer_t.self, capacity: Int(expectedCount)) {
            task_info(port, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
        }
    }
    return status == KERN_SUCCESS && count == expectedCount ? token : nil
}
