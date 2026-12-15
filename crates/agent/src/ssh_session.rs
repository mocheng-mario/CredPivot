use crate::error::{AgentError, Result};
use crate::vault_session::VaultSession;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SSH_SESSION_TTL_MS: u128 = 5 * 60 * 1000;
const MAX_PASSWORD_PROMPTS: u8 = 6;
const MAX_OTP_PROMPTS: u8 = 8;

// 自动取密仅由 macOS SSH 通道使用；其他平台仅在单元测试中保留该路径。
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Default)]
struct HiddenSecret(String);

#[cfg(any(target_os = "macos", test))]
impl std::fmt::Debug for HiddenSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() { "empty" } else { "[redacted]" })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshSessionGrant {
    pub session_id: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub login_credential_id: String,
    pub totp_id: Option<String>,
    pub expires_at_ms: u128,
    pub password_uses_left: u8,
    pub otp_uses_left: u8,
    #[serde(default)]
    pub allow_account_mfa_fallback: bool,
    #[cfg(any(target_os = "macos", test))]
    #[serde(skip)]
    manual_secret: HiddenSecret,
    #[cfg(any(target_os = "macos", test))]
    #[serde(skip)]
    pub(crate) connection_source: Option<crate::terminal_connect::SessionSource>,
}

pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn purge_expired_sessions(map: &mut HashMap<String, SshSessionGrant>) {
    let now = now_ms();
    map.retain(|_, g| g.expires_at_ms > now);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskpassKind {
    Password,
    Otp,
    Deny,
}

/// 根据 OpenSSH 提示分类；拒绝主机指纹确认等交互。
pub fn classify_askpass_prompt(prompt: &str) -> AskpassKind {
    let p = prompt.to_lowercase();
    if p.is_empty() {
        return AskpassKind::Password;
    }
    if looks_like_host_key_prompt(&p) {
        return AskpassKind::Deny;
    }
    if looks_like_yes_no(&p) {
        return AskpassKind::Deny;
    }
    if looks_like_passphrase(&p) {
        return AskpassKind::Deny;
    }
    if looks_like_otp(&p) {
        return AskpassKind::Otp;
    }
    if looks_like_password(&p) {
        return AskpassKind::Password;
    }
    AskpassKind::Deny
}

fn looks_like_host_key_prompt(p: &str) -> bool {
    p.contains("fingerprint")
        || p.contains("authenticity of host")
        || p.contains("host key")
        || p.contains("known_hosts")
}

fn looks_like_yes_no(p: &str) -> bool {
    p.contains("(yes/no")
        || p.contains("[yes/no")
        || p.trim_end().ends_with("?") && p.contains("continue connecting")
}

fn looks_like_passphrase(p: &str) -> bool {
    p.contains("passphrase") || p.contains("pass phrase")
}

/// MFA/OTP 提示关键词（须像输入提示，避免误匹配登录后 banner）。
fn looks_like_otp(p: &str) -> bool {
    let has_kw = p.contains("mfa") || p.contains("otp") || p.contains("2fa") || p.contains("验证码")
        || p.contains("verification code") || p.contains("authentication code")
        || p.contains("one-time password") || p.contains("one time password");
    if !has_kw {
        return false;
    }
    let promptish = p.contains("请输入")
        || p.contains("enter")
        || p.contains("verification code")
        || p.contains('：')
        || p.contains(':');
    has_kw && promptish
}

fn looks_like_password(p: &str) -> bool {
    p.contains("password")
        || p.contains("passwd")
        || p.contains("'s password")
        || p.contains("密码")
        || p.contains("口令")
}

pub fn prepare_session(
    map: &mut HashMap<String, SshSessionGrant>,
    host: &str,
    port: u16,
    user: &str,
    login_credential_id: &str,
    totp_id: Option<String>,
    _manual_secret: &str,
) -> String {
    purge_expired_sessions(map);
    let session_id = uuid::Uuid::new_v4().to_string();
    let now = now_ms();
    let grant = SshSessionGrant {
        session_id: session_id.clone(),
        host: host.trim().to_string(),
        port,
        user: user.trim().to_string(),
        login_credential_id: login_credential_id.trim().to_string(),
        totp_id: totp_id.filter(|s| !s.trim().is_empty()),
        expires_at_ms: now + SSH_SESSION_TTL_MS,
        password_uses_left: MAX_PASSWORD_PROMPTS,
        otp_uses_left: MAX_OTP_PROMPTS,
        allow_account_mfa_fallback: true,
        #[cfg(any(target_os = "macos", test))]
        manual_secret: HiddenSecret(_manual_secret.to_string()),
        #[cfg(any(target_os = "macos", test))]
        connection_source: None,
    };
    map.insert(session_id.clone(), grant);
    session_id
}

#[cfg(any(target_os = "macos", test))]
pub fn consume_askpass_secret(
    map: &mut HashMap<String, SshSessionGrant>,
    vault: &mut VaultSession,
    session_id: &str,
    prompt: &str,
    force_kind: Option<&str>,
) -> Result<String> {
    purge_expired_sessions(map);
    let grant = map
        .get_mut(session_id)
        .ok_or_else(|| AgentError::Protocol("unknown or expired ssh session".into()))?;
    if now_ms() > grant.expires_at_ms {
        map.remove(session_id);
        return Err(AgentError::Protocol("ssh session expired".into()));
    }
    if let Some(source) = &grant.connection_source {
        if let Err(message) = source.validate(vault) {
            map.remove(session_id);
            return Err(AgentError::Protocol(message));
        }
    }
    let kind = match force_kind.map(|s| s.trim().to_lowercase()) {
        Some(k) if k == "password" => AskpassKind::Password,
        Some(k) if k == "otp" => AskpassKind::Otp,
        Some(_) => {
            return Err(AgentError::Protocol("invalid force_kind".into()));
        }
        None => classify_askpass_prompt(prompt),
    };
    let login_id = grant.login_credential_id.clone();
    let session_totp = grant.totp_id.clone();
    match kind {
        AskpassKind::Deny => Err(AgentError::Protocol(
            "prompt not allowed for automatic response".into(),
        )),
        AskpassKind::Password => {
            if grant.password_uses_left == 0 {
                return Err(AgentError::Protocol("password prompt budget exhausted".into()));
            }
            grant.password_uses_left -= 1;
            if grant.login_credential_id.is_empty() {
                if let Some(source) = &grant.connection_source {
                    return source.password(vault).map_err(AgentError::Protocol);
                }
                return Ok(grant.manual_secret.0.clone());
            }
            let cred = vault.get_credential(&login_id)?;
            Ok(cred.password)
        }
        AskpassKind::Otp => {
            if grant.otp_uses_left == 0 {
                return Err(AgentError::Protocol("otp prompt budget exhausted".into()));
            }
            grant.otp_uses_left -= 1;
            // 已指定 MFA 时不再读取账户；独立连接没有账户 ID。
            let totp_id = if let Some(id) = session_totp {
                Some(id)
            } else if login_id.is_empty() || !grant.allow_account_mfa_fallback {
                None
            } else {
                cred_totp_id(vault, &login_id)?
            };
            let id = totp_id.ok_or_else(|| AgentError::Protocol(
                grant.connection_source.as_ref().map_or("no MFA configured for this session", |source| source.missing_mfa_message()).into()
            ))?;
            vault.totp_code(&id)
        }
    }
}

pub(crate) fn account_mfa_ids(vault: &VaultSession, login_id: &str) -> Result<Vec<String>> {
    if !vault.unlocked { return Err(AgentError::Locked); }
    vault.db.as_ref().ok_or(AgentError::Locked)?.login_mfa_ids(login_id)
        .map_err(|_| AgentError::Protocol("MFA associations unavailable".into()))
}

#[cfg(any(target_os = "macos", test))]
fn cred_totp_id(vault: &VaultSession, login_id: &str) -> Result<Option<String>> {
    let ids = account_mfa_ids(vault, login_id)?;
    match ids.as_slice() {
        [] => Ok(None),
        [id] => Ok(Some(id.clone())),
        // No implicit choice among multiple factors. Password-only connections still work;
        // an OTP can be selected explicitly through the existing server profile/UI.
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implicit_mfa_uses_associations_without_guessing_among_multiple_factors() {
        let dir = tempfile::tempdir().unwrap();
        let material = credpivot_core::bootstrap_vault_dir(dir.path(), "synthetic-mfa-password").unwrap();
        let db = credpivot_core::VaultDatabase::open(dir.path(), &material.vmk).unwrap();
        let login = db.insert_login("https://example.invalid", "fixture", "synthetic-only").unwrap();
        let mut vault = VaultSession::new_at(dir.path().into());
        vault.db = Some(db);
        vault.unlocked = true;
        assert_eq!(cred_totp_id(&vault, &login.id).unwrap(), None);
        let db = vault.db.as_ref().unwrap();
        let a = db.add_totp("A", "fixture", "JBSWY3DPEHPK3PXP", None).unwrap();
        db.conn().execute("INSERT INTO credential_links(account_item_id,target_item_id,kind,created_at_ms) VALUES(?1,?2,'mfa',0)",
            [&login.item_id, &a.item_id]).unwrap();
        assert_eq!(cred_totp_id(&vault, &login.id).unwrap().as_deref(), Some(a.id.as_str()));
        let b = db.add_totp("B", "fixture", "GEZDGNBVGY3TQOJQ", None).unwrap();
        db.conn().execute("INSERT INTO credential_links(account_item_id,target_item_id,kind,created_at_ms) VALUES(?1,?2,'mfa',0)",
            [&login.item_id, &b.item_id]).unwrap();
        assert_eq!(cred_totp_id(&vault, &login.id).unwrap(), None);
        let mut grants = HashMap::new();
        let session = prepare_session(&mut grants, "ssh.example.invalid", 22, "fixture", &login.id, None, "");
        assert_eq!(consume_askpass_secret(&mut grants, &mut vault, &session, "Password:", None).unwrap(), "synthetic-only",
            "ambiguous OTP must not break a password-only session");
        vault.unlocked = false;
        assert!(matches!(cred_totp_id(&vault, &login.id), Err(AgentError::Locked)));
    }

    #[test]
    fn deny_host_key() {
        assert_eq!(
            classify_askpass_prompt("The authenticity of host 'x' can't be established."),
            AskpassKind::Deny
        );
    }

    #[test]
    fn password_prompt() {
        assert_eq!(
            classify_askpass_prompt("user@host's password:"),
            AskpassKind::Password
        );
    }

    #[test]
    fn otp_prompt() {
        assert_eq!(
            classify_askpass_prompt("Enter OTP code:"),
            AskpassKind::Otp
        );
    }

    #[test]
    fn otp_prompt_chinese_mfa() {
        assert_eq!(
            classify_askpass_prompt("请输入 MFA 验证码（第 1/3 次）："),
            AskpassKind::Otp
        );
    }

    #[test]
    fn otp_not_banner_noise() {
        assert_eq!(
            classify_askpass_prompt("Your account has 2FA enabled. Welcome!"),
            AskpassKind::Deny
        );
    }
}
