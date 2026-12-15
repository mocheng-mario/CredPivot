//! Validate the *dynamic* code for the socket PID using macOS Security.framework.
use std::ffi::{c_char, c_void, CString};
use std::ptr;

type Ref = *const c_void;
type Out = *mut Ref;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(value: Ref);
    fn CFNumberCreate(allocator: Ref, kind: isize, value: Ref) -> Ref;
    fn CFDictionaryCreate(allocator: Ref, keys: *const Ref, values: *const Ref, count: isize,
                          key_callbacks: Ref, value_callbacks: Ref) -> Ref;
    fn CFStringCreateWithCString(allocator: Ref, value: *const c_char, encoding: u32) -> Ref;
    fn CFDataCreate(allocator: Ref, bytes: *const u8, length: isize) -> Ref;
    fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    fn CFEqual(a: Ref, b: Ref) -> bool;
    fn CFStringGetCString(string: Ref, buffer: *mut c_char, size: isize, encoding: u32) -> bool;
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecGuestAttributePid: Ref;
    static kSecGuestAttributeAudit: Ref;
    static kSecCodeInfoTeamIdentifier: Ref;
    static kSecCodeInfoCertificates: Ref;
    fn SecCertificateCopyData(certificate: Ref) -> Ref;
    fn SecCodeCopySelf(flags: u32, result: Out) -> i32;
    fn SecCodeCopySigningInformation(code: Ref, flags: u32, result: Out) -> i32;
    fn SecCodeCopyGuestWithAttributes(host: Ref, attributes: Ref, flags: u32, guest: Out) -> i32;
    fn SecRequirementCreateWithString(text: Ref, flags: u32, result: Out) -> i32;
    fn SecCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> i32;
}

struct Owned(Ref);
impl Owned {
    fn nonnull(value: Ref) -> Option<Self> { (!value.is_null()).then_some(Self(value)) }
    fn copied(call: impl FnOnce(Out) -> i32) -> Option<Self> {
        let mut out = ptr::null();
        let status = call(&mut out);
        #[cfg(test)] if status != 0 { eprintln!("Security.framework Create/Copy status: {status}"); }
        let value = Self::nonnull(out)?;
        (status == 0).then_some(value)
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // All instances own a +1 result of a Core Foundation Create/Copy operation.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// Read the running helper's signer, not replaceable on-disk metadata.
pub(super) fn own_team_identifier() -> Option<String> {
    unsafe {
        let code=Owned::copied(|out|SecCodeCopySelf(0,out))?;
        let info=Owned::copied(|out|SecCodeCopySigningInformation(code.0,2,out))?;
        let team=CFDictionaryGetValue(info.0,kSecCodeInfoTeamIdentifier);
        if team.is_null() {return None;}
        let mut buffer=[0i8;128];
        if !CFStringGetCString(team,buffer.as_mut_ptr(),buffer.len() as isize,0x08000100) {return None;}
        let text=std::ffi::CStr::from_ptr(buffer.as_ptr()).to_str().ok()?;
        if text.is_empty() || !text.bytes().all(|b|b.is_ascii_alphanumeric()) {return None;}
        Some(text.to_owned())
    }
}

/// Match the exact signing certificate, not a self-reported Team or certificate name.
/// This accepts a shared genuine self-signed certificate but never an ad-hoc signature.
pub(super) fn matches_audit_with_own_signer(token: &[u8; 32], identifier: &str) -> bool {
    fn certificate(code: &Owned) -> Option<Owned> {
        unsafe {
            let info = Owned::copied(|out| SecCodeCopySigningInformation(code.0, 2, out))?;
            let certificates = CFDictionaryGetValue(info.0, kSecCodeInfoCertificates);
            if certificates.is_null() || CFArrayGetCount(certificates) == 0 { return None; }
            Owned::nonnull(SecCertificateCopyData(CFArrayGetValueAtIndex(certificates, 0)))
        }
    }
    let check = || -> Option<bool> {
        let requirement = CString::new(format!("identifier \"{identifier}\"")).ok()?;
        unsafe {
            let own = Owned::copied(|out| SecCodeCopySelf(0, out))?;
            if SecCodeCheckValidity(own.0, 0, ptr::null()) != 0 { return Some(false); }
            let own_certificate = certificate(&own)?;
            let data = Owned::nonnull(CFDataCreate(ptr::null(), token.as_ptr(), token.len() as isize))?;
            let key = kSecGuestAttributeAudit;
            let attrs = Owned::nonnull(CFDictionaryCreate(ptr::null(), &key, &data.0, 1, ptr::null(), ptr::null()))?;
            let guest = Owned::copied(|out| SecCodeCopyGuestWithAttributes(ptr::null(), attrs.0, 0, out))?;
            let text = Owned::nonnull(CFStringCreateWithCString(ptr::null(), requirement.as_ptr(), 0x08000100))?;
            let requirement = Owned::copied(|out| SecRequirementCreateWithString(text.0, 0, out))?;
            if SecCodeCheckValidity(guest.0, 0, requirement.0) != 0 { return Some(false); }
            let guest_certificate = certificate(&guest)?;
            Some(CFEqual(own_certificate.0, guest_certificate.0))
        }
    };
    check().unwrap_or(false)
}

pub(super) fn matches(pid: u32, requirement: &str) -> bool {
    lookup(pid, requirement).unwrap_or(false)
}

/// 用连接开始时取到的 audit token 校验代码身份，避免之后再按 PID 重新查找进程。
pub(super) fn matches_audit(token: &[u8; 32], requirement: &str) -> bool {
    lookup_audit(token, requirement).unwrap_or(false)
}

fn lookup_audit(token: &[u8; 32], requirement: &str) -> Option<bool> {
    let source = CString::new(requirement).ok()?;
    unsafe {
        let data = Owned::nonnull(CFDataCreate(ptr::null(), token.as_ptr(), token.len() as isize))?;
        let key = kSecGuestAttributeAudit;
        let attrs = Owned::nonnull(CFDictionaryCreate(ptr::null(), &key, &data.0, 1,
            ptr::null(), ptr::null()))?;
        let guest = Owned::copied(|out| SecCodeCopyGuestWithAttributes(ptr::null(), attrs.0, 0, out))?;
        let text = Owned::nonnull(CFStringCreateWithCString(ptr::null(), source.as_ptr(),
            0x08000100))?;
        let req = Owned::copied(|out| SecRequirementCreateWithString(text.0, 0, out))?;
        let status = SecCodeCheckValidity(guest.0, 0, req.0);
        #[cfg(test)] if status != 0 { eprintln!("Security.framework validity status: {status}"); }
        Some(status == 0)
    }
}

fn lookup(pid: u32, requirement: &str) -> Option<bool> {
    let pid = i32::try_from(pid).ok()?;
    let source = CString::new(requirement).ok()?;
    // The array's key is an immortal CFString, and number lives longer than the
    // non-retaining dictionary. All further lookups use the OS's dynamic SecCode.
    unsafe {
        let number = Owned::nonnull(CFNumberCreate(ptr::null(), 3 /* kCFNumberSInt32Type */,
            (&pid as *const i32).cast()))?;
        let key = kSecGuestAttributePid;
        let attrs = Owned::nonnull(CFDictionaryCreate(ptr::null(), &key, &number.0, 1,
            ptr::null(), ptr::null()))?;
        let guest = Owned::copied(|out| SecCodeCopyGuestWithAttributes(ptr::null(), attrs.0, 0, out))?;
        let text = Owned::nonnull(CFStringCreateWithCString(ptr::null(), source.as_ptr(),
            0x08000100 /* kCFStringEncodingUTF8 */))?;
        let req = Owned::copied(|out| SecRequirementCreateWithString(text.0, 0, out))?;
        let status = SecCodeCheckValidity(guest.0, 0, req.0);
        #[cfg(test)] if status != 0 { eprintln!("Security.framework validity status: {status}"); }
        Some(status == 0)
    }
}
