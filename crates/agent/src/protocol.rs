use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_VERSION: u32 = 2;
pub const MIN_COMPATIBLE_PROTOCOL: u32 = 2;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisconnectSession {pub vault_id:uuid::Uuid,pub generation:u64}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyncCiphertextRef { pub id: uuid::Uuid, pub generation: u64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKind {
    Chrome,
    Firefox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub struct BrowserSession {
    pub browser: BrowserKind,
    pub id: uuid::Uuid,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictSide {
    Local,
    Remote,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AndroidSaveVault {
    pub id: uuid::Uuid,
    pub path: std::path::PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppOperationAction {
    Begin,
    Refresh,
    End,
}

/// A rehearsal must use exactly one credential. Never include its value in a debug message.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OvbRehearsalCredential {
    MasterPassword(String),
    RecoveryKey(String),
}

impl std::fmt::Debug for OvbRehearsalCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OvbRehearsalCredential([REDACTED])")
    }
}

impl Drop for OvbRehearsalCredential {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            Self::MasterPassword(value) | Self::RecoveryKey(value) => value.zeroize(),
        }
    }
}

impl std::fmt::Debug for AgentRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentRequest([REDACTED])")
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentRequest {
    /// App 的列表/创建请求携带分区；浏览器仍按网站匹配全库，不继承 App 页面状态。
    PartitionRequest { partition_id: String, request: Box<AgentRequest> },
    AndroidPasswordSave {
        vault: AndroidSaveVault,
        partition_id: Option<String>,
        request: Box<AgentRequest>,
    },
    Ping,
    Status,
    AppOperation {
        vault_lock_generation: u64,
        operation_id: uuid::Uuid,
        action: AppOperationAction,
        foreground: bool,
        #[serde(default)]
        allow_background: bool,
    },
    SyncStatus,
    SyncUnchanged {
        location: String,
        head: credpivot_core::sync::Head,
        #[serde(default)] version_token: Option<String>,
        #[serde(default)] download_only: bool,
    },
    SyncSessionWork { generation: u64, request: Box<AgentRequest> },
    SyncCompatibilityAccess {
        location: Option<String>,
        #[serde(default)]
        include_pending_upload: bool,
    },
    SyncCheckCompatibility {
        location: String,
        head: credpivot_core::sync::Head,
        #[serde(default)] remote_ovb: String,
        #[serde(default)] remote_file: Option<SyncCiphertextRef>,
        #[serde(default)]
        current: bool,
    },
    SyncCiphertextBegin { #[serde(default)] generation: Option<u64>, #[serde(default)] empty: bool },
    SyncCiphertextInspect { file: SyncCiphertextRef, #[serde(default)] metadata_only: bool },
    SyncCiphertextRead { file: SyncCiphertextRef, offset: u64, length: usize, expected_bytes: u64 },
    SyncCiphertextWrite { file: SyncCiphertextRef, offset: u64, bytes: String },
    SyncCiphertextEnd { file: SyncCiphertextRef },
    CloudStageBegin { id: uuid::Uuid, generation: u64, #[serde(default)] empty: bool },
    CloudStageEnd { id: uuid::Uuid },
    SyncS3HistoryIntent { plan_id: String },
    SyncS3Verify { proof: crate::s3_proof::Request },
    SyncVerifyHistory { location: String, heads: Vec<credpivot_core::sync::Head> },
    SyncPolicyGet { #[serde(default)] location: String },
    SyncPolicySet { #[serde(default)] location: String, policy: credpivot_core::sync_policy::SyncPolicy },
    SyncControlAuthorize,
    SyncCancel,
    SyncPrepare {
        location: String,
        #[serde(default)] s3_etag: Option<String>,
        #[serde(default)] version_token: Option<String>,
        #[serde(default)] download_only: bool,
        #[serde(default)] legacy_head: bool,
        #[serde(default)] head: Option<credpivot_core::sync::Head>,
        #[serde(default)] remote_ovb: Option<String>,
        #[serde(default)] remote_file: Option<SyncCiphertextRef>,
        #[serde(default)] strategy: Option<String>,
        #[serde(default)] remote_password: String,
    },
    SyncResolve { plan_id: String, decisions: std::collections::BTreeMap<String,String> },
    SyncConflictPassword { plan_id: String, key: String, side: SyncConflictSide, password: String },
    SyncPreviewPage { plan_id: String, offset: usize, limit: usize },
    SyncApply { plan_id: String, #[serde(default)] host_name: String, #[serde(default)] output_file: Option<SyncCiphertextRef> },
    SyncBackupForPlan { plan_id: String, host_name: String },
    SyncApplyPrepared { plan_id: String, host_name: String, backup_ticket: String, #[serde(default)] output_file: Option<SyncCiphertextRef> },
    SyncPublishAuthorize {
        location: String,
        head: credpivot_core::sync::Head,
        #[serde(default)]
        drive_upload: Option<credpivot_core::sync::DriveUpload>,
    },
    SyncAcknowledge { location: String, head: credpivot_core::sync::Head },
    SyncDisconnect,
    SyncAwsS3Configure { settings: Option<credpivot_core::s3_settings::S3Settings>,
        #[serde(default)] disconnect_location: Option<String>, #[serde(default)] disconnect_session:Option<DisconnectSession>,
        #[serde(default)] bootstrap_head: Option<credpivot_core::sync::Head>, #[serde(default)] bootstrap_generation: Option<u64> },
    SyncRevisionCloudConfigure {settings:Option<credpivot_core::s3_settings::RevisionCloudSettings>,
        #[serde(default)] disconnect_location:Option<String>, #[serde(default)] disconnect_session:Option<DisconnectSession>,
        #[serde(default)] bootstrap_head:Option<credpivot_core::sync::Head>,#[serde(default)] bootstrap_generation:Option<u64>},
    SyncGoogleDriveConfigure { settings: Option<credpivot_core::sync::GoogleDriveSettings> },
    SyncBootstrapPrepare { location: String, head: credpivot_core::sync::Head, #[serde(default)] remote_ovb: String,
        #[serde(default)] remote_file: Option<SyncCiphertextRef>, password: String },
    SyncBootstrapApply { plan_id: String },
    SyncBootstrapActivate { plan_id: String },
    SyncBootstrapCancel,
    SyncBootstrapFinish { location: String, head: credpivot_core::sync::Head,
        #[serde(default)] template: Option<credpivot_core::settings_sync::TemplateSelection> },
    SettingsTemplateGet,
    SettingsTemplatePreview { template: credpivot_core::settings_sync::SettingsTemplate },
    AppAutofillLogin { credential_id: String, #[serde(default)] expected_revision: Option<String> },
    BrowserClipboardCopy { password: String },
    BrowserClipboardStatus { id: String },
    BrowserClipboardTake,
    BrowserClipboardDone { id: String, copied: bool },
    SshAuthorizationsPending,
    SshAuthorizationResolve { request_id: String, approved: bool, #[serde(default)] key_id: String, #[serde(default)] remember: bool },
    AppSettingsGet,
    AppSettingsBackup,
    AppSettingsSet { settings: credpivot_core::AppSettings },
    SettingsSyncGet { kind: String },
    SettingsSyncApply { kind: String, document: credpivot_core::settings_sync::SettingsDocument },
    BrowserSettingsSync { #[serde(default)] document: Option<credpivot_core::settings_sync::SettingsDocument> },
    BrowserExtensionId { #[serde(default)] update: Option<String> },
    BrowserIntegration { browser: BrowserKind, #[serde(default)] paused: Option<bool> },
    /// 只清除本机数据。`vault` 保留应用配置，`app` 回到刚安装。两者都不访问远端。
    LocalReset { scope: String },
    PasskeySitesReport { sites: serde_json::Value },
    PasskeySitesGet,
    /// 浏览器会话由扩展的 session storage 持有，不能跨浏览器启动复用。
    BrowserRequest { #[serde(default)] browser: Option<BrowserKind>, session_id: String, request: Box<AgentRequest> },
    /// 扩展「连接」：必须由 App 对当前浏览器会话完成指纹/主密码验证。
    ExtensionConnect {
        request_id: String,
        #[serde(default)]
        manual: bool,
    },
    /// 只撤销对应的待验证请求，不撤销已经授予的浏览器授权。
    ExtensionGateCancel { request_id: String },
    /// App 完成当前会话的身份验证后授予 Chrome 扩展短时访问（秒）。
    ExtensionGateGrant {
        session_id: String,
        request_id: String,
        #[serde(default = "default_extension_gate_ttl")]
        ttl_secs: u64,
    },
    Lock,
    UnlockPassword { password: String, #[serde(default)] expected_vault_id: Option<String>, #[serde(default)] expected_generation: Option<u64> },
    LocalUnlockPolicySet { policy: crate::vault_session::LocalUnlockPolicy },
    LocalUnlockMaterial,
    UnlockLocal {
        material: crate::vault_session::LocalUnlockMaterial,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_lock_generation: Option<u64>,
    },
    VerifyMasterPassword { password: String },
    SensitiveAuthGrant,
    PasskeyBegin {
        request_id: String,
        kind: String,
        origin: String,
        options: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        related_origins: Vec<String>,
        #[serde(default)]
        show_origin_warning: bool,
        #[serde(default)]
        origin_lookup_retryable: bool,
        #[serde(default)]
        suggested_linked_login_id: String,
        #[serde(default)]
        suggested_mfa_id: String,
    },
    PasskeyPoll { request_id: String, origin: String },
    PasskeyCancel { request_id: String },
    PasskeyRequestsPending { #[serde(default)] status_only: bool },
    PasskeyResolve { request_id: String, approved: bool, #[serde(default)] credential_id: String, #[serde(default)] use_browser: bool,
        #[serde(default)] linked_login_id: String, #[serde(default)] partition_id: Option<String>,
        #[serde(default)] retry_origin: bool },
    PasskeyList,
    BrowserMfaBegin { request_id: String, origin: String, image: String },
    BrowserMfaPoll { request_id: String, origin: String },
    BrowserMfaCancel { request_id: String },
    BrowserMfaPending { #[serde(default)] request_id: String },
    #[serde(alias = "browser_mfa_resolve_website")]
    BrowserMfaResolve { request_id: String, approved: bool, #[serde(default)] linked_login_id: String,
        #[serde(default)] issuer: String, #[serde(default)] account: String, #[serde(default)] input: String,
        #[serde(default)] website_matching_enabled: Option<bool>,
        #[serde(default)] website_rules: Vec<credpivot_core::UriRule> },
    AppPasskey {
        kind: String, origin: String, options: Value, package_name: String,
        #[serde(default)] client_data_hash: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] related_origins_document: Option<String>,
        #[serde(default)] validate_only: bool,
        #[serde(default)] complete: bool,
        #[serde(default)] credential_id: String,
        #[serde(default)] linked_login_id: String,
    },
    #[serde(alias = "credential_save_website")]
    CredentialSave {
        #[serde(default)]
        website_matching_enabled: Option<bool>,
        #[serde(default)]
        password_active_since_ms: Option<i64>,
        request_id: String,
        origin: String,
        username: String,
        password: String,
        #[serde(default)]
        display_name: String,
        #[serde(default)]
        connection_host: String,
        #[serde(default)]
        linked_totp_id: Option<String>,
        #[serde(default)]
        group_id: Option<String>,
        #[serde(default)]
        website_rules: Option<Vec<credpivot_core::UriRule>>,
        #[serde(default)]
        linked_mfa_ids: Option<Vec<String>>,
        #[serde(default)]
        linked_ssh_key_ids: Option<Vec<String>>,
        #[serde(default)]
        linked_passkey_ids: Option<Vec<String>>,
        /// 仅浏览器新建账号时使用。App 仍走 PartitionRequest，空值表示个人分区。
        #[serde(default)]
        partition_id: String,
    },
    BrowserPartitions,
    BrowserCredentialUpdate { credential_id: String, expected_revision: String, origin: String, username: String, password: String },
    BrowserCredentialPasswordCheck { origin: String, username: String, password: String },
    /// Android 系统保存界面明确确认后更新当前密码；保留历史和所有关联资料。
    AppCredentialPasswordUpdate { credential_id: String, expected_revision: String, username: String, password: String },
    BrowserTotpCode { #[serde(default)] credential_id: String, origin: String, #[serde(default)] totp_id: String },
    BrowserMfaSuggest { origin: String, #[serde(default)] credential_id: String, #[serde(default)] include_other_matches: bool },
    BrowserMfaAccounts { origin: String },
    CredentialSuggest {
        origin: String,
    },
    CredentialFillPrepare {
        request_id: String,
        credential_id: String,
        origin: String,
        tab_id: u64,
        frame_id: i64,
        document_id: String,
    },
    CredentialFillConsume {
        request_id: String,
        frame_id: i64,
        document_id: String,
        #[serde(default)]
        origin: String,
    },
    CancelRequest { request_id: String },
    CredentialList {
        query: Option<String>,
        limit: Option<u32>,
        #[serde(default)]
        offset: u32,
    },
    CredentialGet { credential_id: String },
    #[serde(alias = "credential_update_website")]
    CredentialUpdate {
        #[serde(default)]
        website_matching_enabled: Option<bool>,
        credential_id: String,
        expected_revision: String,
        origin: String,
        username: String,
        #[serde(default)]
        display_name: String,
        #[serde(default)]
        group_id: String,
        #[serde(default)]
        connection_host: String,
        #[serde(default)]
        linked_totp_id: String,
        password: Option<String>,
        #[serde(default)]
        website_rules: Option<Vec<credpivot_core::UriRule>>,
        #[serde(default)]
        linked_mfa_ids: Option<Vec<String>>,
        #[serde(default)]
        linked_ssh_key_ids: Option<Vec<String>>,
        #[serde(default)]
        linked_passkey_ids: Option<Vec<String>>,
    },
    CredentialTrash { item_id: String },
    VaultManage { action: credpivot_core::VaultAction },
    SecuritySummary,
    ImportBitwarden { json: String },
    TotpList,
    #[serde(alias = "totp_create_website")]
    TotpCreate {
        #[serde(default)]
        website_matching_enabled: Option<bool>,
        #[serde(default)]
        website_rules: Vec<credpivot_core::UriRule>,
        issuer: String,
        account: String,
        secret_base32: String,
        #[serde(default)]
        group_id: Option<String>,
    },
    TotpCode { totp_id: String },
    TotpReveal { totp_id: String },
    CredentialGroupList { scope: String },
    CredentialGroupCreate { scope: String, name: String },
    CredentialGroupDelete { id: String },
    CredentialItemSetGroup { item_id: String, group_id: String },
    ServerProfileList,
    ServerProfileCreate {
        label: String,
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        #[serde(default)]
        manual_username: String,
        #[serde(default)]
        linked_login_id: Option<String>,
        #[serde(default)]
        linked_totp_id: Option<String>,
        #[serde(default)]
        linked_ssh_key_id: Option<String>,
        #[serde(default)]
        group_id: Option<String>,
        #[serde(default)]
        manual_secret: Option<String>,
    },
    ServerProfileUpdate {
        id: String,
        expected_revision: String,
        label: String,
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        #[serde(default)]
        manual_username: String,
        #[serde(default)]
        linked_login_id: String,
        #[serde(default)]
        linked_totp_id: String,
        #[serde(default)]
        linked_ssh_key_id: String,
        #[serde(default)]
        group_id: String,
        #[serde(default)]
        manual_secret: Option<String>,
    },
    SshKeyList,
    SshKeyGenerate {
        label: String,
        set_default: Option<bool>,
        #[serde(default)]
        group_id: Option<String>,
        #[serde(default)]
        comment: String,
        #[serde(default)]
        sign_policy: String,
        #[serde(default)]
        git_rules: Vec<String>,
    },
    /// 将 CredPivot SSH Agent 当前身份切换为指定库内密钥。
    SshSelectKey { key_id: String },
    /// 已停用的 Unix SSH 入口；保留反序列化以便向旧客户端明确拒绝。
    TerminalConnect { vault_id: String, connection_id: String },
    TerminalConnectPending,
    TerminalConnectResolve { request_id: String, approved: bool },
    /// 旧版会话创建接口已停用；授权只在进程绑定的 SSH 通道内部创建。
    SshSessionPrepare {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        user: String,
        login_credential_id: String,
        #[serde(default)]
        totp_id: Option<String>,
        #[serde(default)]
        server_profile_id: String,
    },
    /// 已停用的 bearer-session 取密协议，不再允许任何对端领取秘密。
    SshAskpass {
        session_id: String,
        #[serde(default)]
        prompt: String,
        /// expect 等调用方强制取密类型：`password` | `otp`（不依赖提示文案）。
        #[serde(default)]
        force_kind: Option<String>,
    },
    VaultCreate { password: String, #[serde(default)] expected_generation: Option<u64> },
    VaultCreateFromTemplate { password: String, template: credpivot_core::settings_sync::TemplateSelection, #[serde(default)] expected_generation: Option<u64> },
    VaultCreateAt { password: String, path: String, #[serde(default)] template: Option<credpivot_core::settings_sync::TemplateSelection>, #[serde(default)] expected_generation: Option<u64> },
    VaultChangePassword {
        old_password: String,
        new_password: String,
    },
    VaultExportOvb {
        output_path: String,
        password: String,
    },
    VaultRecoverOvb {
        ovb_path: String,
        target_dir: String,
        password: Option<String>,
        recovery_key: Option<String>,
    },
    /// 锁定状态下切换本地工作库目录（须含 vault.json）。
    VaultOpenDir { path: String },
    RecoveryCodesList,
    RecoveryCodesGet { id: String },
    RecoveryCodesCreate {
        service_name: String,
        codes: Vec<String>,
    },
    RecoveryCodesUpdate {
        id: String,
        expected_revision: String,
        service_name: String,
        codes: Vec<String>,
    },
    RestorePointsList,
    RestorePointVerify {
        created_at_ms: i64,
        password: Option<String>,
    },
    RestorePointRecover {
        created_at_ms: i64,
        target_dir: String,
        password: Option<String>,
    },
    VaultMigrate { target_dir: String },
    VaultSecurityRebuild {
        password: String,
        recovery_key: String,
    },
    BackupStatus,
    VaultVerifyOvb {
        ovb_path: String,
        password: String,
    },
    VaultRehearseOvb { ovb_path: String, vault_lock_generation: u64, credential: OvbRehearsalCredential, #[serde(default)] backup_bytes:bool },
    VaultVerifyRecoveryKey { recovery_key: String },
    VaultResetRecoveryKey { password: String, recovery_key: String },
    VaultExportBundle { output_path: String, password: String },
    VaultInspectBundle { input_path: String },
    VaultImportBundle { input_path: String, target_dir: String, password: String, preview_token: String,
        #[serde(default)] restore_settings: bool, #[serde(default)] use_recovery: bool },
    VaultExportJson { output_path: String, password: String },
    VaultImportJson { input_path: String, target_dir: String, password: String },
    DiagnosticLogTail {
        #[serde(default = "default_log_tail_lines")]
        max_lines: usize,
        #[serde(default)]
        file: Option<String>,
    },
    DiagnosticLogSetLevel { level: crate::diagnostics::LogLevel },
    DiagnosticGoogleDriveAuth {
        attempt: u32,
        stage: String,
        outcome: String,
        http_status: Option<u16>,
        reason: Option<String>,
    },
}

impl AgentRequest {
    pub(crate) fn is_read_only_vault_check(&self) -> bool {
        self.is_sync_compatibility_request() || matches!(self, Self::SyncCiphertextBegin { .. } | Self::SyncCiphertextInspect { .. }
            | Self::SyncCiphertextRead { .. } | Self::SyncCiphertextWrite { .. } | Self::CloudStageBegin { .. }
            | Self::SyncUnchanged { .. } | Self::DiagnosticGoogleDriveAuth { .. } | Self::RestorePointsList | Self::RestorePointVerify { .. }
            | Self::VaultRehearseOvb { .. } | Self::AppPasskey { validate_only: true, complete: false, .. })
    }

    pub(crate) fn is_sync_compatibility_request(&self) -> bool {
        matches!(self, Self::SyncCompatibilityAccess { .. } | Self::SyncCheckCompatibility { .. })
    }

    /// Release the runtime gate for long App workers and lightweight UI polling.
    /// Polls and operation leases must not hold it while waiting for a sync transaction.
    /// Mutating sync work still checks the captured generation inside its transaction lane.
    pub fn uses_concurrent_app_worker(&self) -> bool {
        #[cfg(not(target_os = "android"))]
        if self.is_ssh_auth_log() { return true; }
        matches!(self, Self::VaultRehearseOvb { .. } | Self::SyncS3Verify { .. } | Self::SyncSessionWork { .. }
            | Self::SyncCiphertextBegin { .. } | Self::SyncCiphertextInspect { .. } | Self::SyncCiphertextRead { .. } | Self::SyncCiphertextWrite { .. } | Self::SyncCiphertextEnd { .. }
            | Self::Ping | Self::Status | Self::SyncStatus | Self::SyncUnchanged {..} | Self::AppSettingsGet
            | Self::AppOperation { .. } | Self::BrowserMfaPending { .. } | Self::PasskeyRequestsPending { .. }
            | Self::SshAuthorizationsPending | Self::TerminalConnectPending)
    }

    #[cfg(not(target_os = "android"))]
    pub fn is_ssh_auth_log(&self) -> bool {
        matches!(self, Self::VaultManage { action: credpivot_core::VaultAction::SshAuthLog })
    }

    /// 仅记录固定操作名，不序列化含密码、令牌或导入内容的请求。
    pub fn operation(&self) -> &'static str {
        match self {
            Self::PartitionRequest {request,..} => request.operation(),
            Self::AndroidPasswordSave { .. } => "android_password_save",
            Self::Ping => "ping",
            Self::Status => "status",
            Self::AppOperation { .. } => "app_operation",
            Self::SyncStatus => "sync_status",
            Self::SyncUnchanged { .. } => "sync_unchanged",
            Self::SyncSessionWork { .. } => "sync_session_work",
            Self::SyncCompatibilityAccess { .. } => "sync_compatibility_access",
            Self::SyncCheckCompatibility { .. } => "sync_check_compatibility",
            Self::SyncCiphertextBegin {..} => "sync_ciphertext_begin",
            Self::SyncCiphertextInspect {..} => "sync_ciphertext_inspect",
            Self::SyncCiphertextRead {..} => "sync_ciphertext_read",
            Self::SyncCiphertextWrite {..} => "sync_ciphertext_write",
            Self::SyncCiphertextEnd {..} => "sync_ciphertext_end",
            Self::CloudStageBegin {..} => "cloud_stage_begin",
            Self::CloudStageEnd {..} => "cloud_stage_end",
            Self::SyncS3HistoryIntent { .. } => "sync_s3_history_intent",
            Self::SyncS3Verify { .. } => "sync_s3_verify",
            Self::SyncVerifyHistory { .. } => "sync_verify_history",
            Self::SyncPolicyGet { .. } => "sync_policy_get",
            Self::SyncPolicySet { .. } => "sync_policy_set",
            Self::SyncControlAuthorize => "sync_control_authorize",
            Self::SyncCancel => "sync_cancel",
            Self::SyncPrepare { .. } => "sync_prepare",
            Self::SyncResolve { .. } => "sync_resolve",
            Self::SyncConflictPassword { .. } => "sync_conflict_password",
            Self::SyncPreviewPage { .. } => "sync_preview_page",
            Self::SyncApply { .. } => "sync_apply",
            Self::SyncBackupForPlan { .. } => "sync_backup_for_plan",
            Self::SyncApplyPrepared { .. } => "sync_apply_prepared",
            Self::SyncPublishAuthorize { .. } => "sync_publish_authorize",
            Self::SyncAcknowledge { .. } => "sync_acknowledge",
            Self::SyncDisconnect => "sync_disconnect",
            Self::SyncRevisionCloudConfigure{..} => "sync_revision_cloud_configure",
            Self::SyncAwsS3Configure { .. } => "sync_aws_s3_configure",
            Self::SyncGoogleDriveConfigure { .. } => "sync_google_drive_configure",
            Self::SyncBootstrapPrepare { .. } => "sync_bootstrap_prepare",
            Self::SyncBootstrapApply { .. } => "sync_bootstrap_apply",
            Self::SyncBootstrapActivate { .. } => "sync_bootstrap_activate",
            Self::SyncBootstrapCancel => "sync_bootstrap_cancel",
            Self::SyncBootstrapFinish { .. } => "sync_bootstrap_finish",
            Self::SettingsTemplateGet => "settings_template_get",
            Self::SettingsTemplatePreview { .. } => "settings_template_preview",
            Self::AppAutofillLogin { .. } => "app_autofill_login",
            Self::BrowserClipboardCopy { .. } => "browser_clipboard_copy",
            Self::BrowserClipboardStatus { .. } => "browser_clipboard_status",
            Self::BrowserClipboardTake => "browser_clipboard_take",
            Self::BrowserClipboardDone { .. } => "browser_clipboard_done",
            Self::SshAuthorizationsPending => "ssh_authorizations_pending",
            Self::SshAuthorizationResolve { .. } => "ssh_authorization_resolve",
            Self::AppSettingsGet => "app_settings_get",
            Self::AppSettingsBackup => "app_settings_backup",
            Self::AppSettingsSet { .. } => "app_settings_set",
            Self::SettingsSyncGet { .. } => "settings_sync_get",
            Self::SettingsSyncApply { .. } => "settings_sync_apply",
            Self::BrowserSettingsSync { .. } => "browser_settings_sync",
            Self::BrowserExtensionId { .. } => "browser_extension_id",
            Self::BrowserIntegration { .. } => "browser_integration",
            Self::LocalReset { .. } => "local_reset",
            Self::PasskeySitesReport { .. } => "passkey_sites_report",
            Self::PasskeySitesGet => "passkey_sites_get",
            Self::BrowserRequest { .. } => "browser_request",
            Self::ExtensionConnect { .. } => "extension_connect",
            Self::ExtensionGateCancel { .. } => "extension_gate_cancel",
            Self::ExtensionGateGrant { .. } => "extension_gate_grant",
            Self::Lock => "lock",
            Self::UnlockPassword { .. } => "unlock_password",
            Self::LocalUnlockPolicySet { .. } => "local_unlock_policy_set",
            Self::LocalUnlockMaterial => "local_unlock_material",
            Self::UnlockLocal { .. } => "unlock_local",
            Self::VerifyMasterPassword { .. } => "verify_master_password",
            Self::SensitiveAuthGrant => "sensitive_auth_grant",
            Self::PasskeyBegin { .. } => "passkey_begin",
            Self::PasskeyPoll { .. } => "passkey_poll",
            Self::PasskeyCancel { .. } => "passkey_cancel",
            Self::PasskeyRequestsPending { .. } => "passkey_requests_pending",
            Self::PasskeyResolve { .. } => "passkey_resolve",
            Self::PasskeyList => "passkey_list",
            Self::BrowserMfaBegin { .. } => "browser_mfa_begin",
            Self::BrowserMfaPoll { .. } => "browser_mfa_poll",
            Self::BrowserMfaCancel { .. } => "browser_mfa_cancel",
            Self::BrowserMfaPending { .. } => "browser_mfa_pending",
            Self::BrowserMfaResolve { .. } => "browser_mfa_resolve",
            Self::AppPasskey { .. } => "app_passkey",
            Self::CredentialSave { .. } => "credential_save",
            Self::BrowserPartitions => "browser_partitions",
            Self::BrowserCredentialUpdate { .. } => "browser_credential_update",
            Self::BrowserCredentialPasswordCheck { .. } => "browser_credential_password_check",
            Self::AppCredentialPasswordUpdate { .. } => "app_credential_password_update",
            Self::BrowserMfaSuggest { .. } => "browser_mfa_suggest",
            Self::BrowserMfaAccounts { .. } => "browser_mfa_accounts",
            Self::BrowserTotpCode { .. } => "browser_totp_code",
            Self::CredentialSuggest { .. } => "credential_suggest",
            Self::CredentialFillPrepare { .. } => "credential_fill_prepare",
            Self::CredentialFillConsume { .. } => "credential_fill_consume",
            Self::CancelRequest { .. } => "cancel_request",
            Self::CredentialList { .. } => "credential_list",
            Self::CredentialGet { .. } => "credential_get",
            Self::CredentialUpdate { .. } => "credential_update",
            Self::CredentialTrash { .. } => "credential_trash",
            Self::VaultManage { .. } => "vault_manage",
            Self::SecuritySummary => "security_summary",
            Self::ImportBitwarden { .. } => "import_bitwarden",
            Self::TotpList => "totp_list",
            Self::TotpCreate { .. } => "totp_create",
            Self::TotpCode { .. } => "totp_code",
            Self::TotpReveal { .. } => "totp_reveal",
            Self::CredentialGroupList { .. } => "credential_group_list",
            Self::CredentialGroupCreate { .. } => "credential_group_create",
            Self::CredentialGroupDelete { .. } => "credential_group_delete",
            Self::CredentialItemSetGroup { .. } => "credential_item_set_group",
            Self::ServerProfileList => "server_profile_list",
            Self::ServerProfileCreate { .. } => "server_profile_create",
            Self::ServerProfileUpdate { .. } => "server_profile_update",
            Self::SshKeyList => "ssh_key_list",
            Self::SshKeyGenerate { .. } => "ssh_key_generate",
            Self::SshSelectKey { .. } => "ssh_select_key",
            Self::SshSessionPrepare { .. } => "ssh_session_prepare",
            Self::TerminalConnect { .. } => "terminal_connect",
            Self::TerminalConnectPending => "terminal_connect_pending",
            Self::TerminalConnectResolve { .. } => "terminal_connect_resolve",
            Self::SshAskpass { .. } => "ssh_askpass",
            Self::VaultCreate { .. } => "vault_create",
            Self::VaultCreateFromTemplate { .. } => "vault_create_from_template",
            Self::VaultCreateAt { .. } => "vault_create_at",
            Self::VaultChangePassword { .. } => "vault_change_password",
            Self::VaultExportOvb { .. } => "vault_export_ovb",
            Self::VaultRecoverOvb { .. } => "vault_recover_ovb",
            Self::VaultOpenDir { .. } => "vault_open_dir",
            Self::RecoveryCodesList => "recovery_codes_list",
            Self::RecoveryCodesGet { .. } => "recovery_codes_get",
            Self::RecoveryCodesCreate { .. } => "recovery_codes_create",
            Self::RecoveryCodesUpdate { .. } => "recovery_codes_update",
            Self::RestorePointsList => "restore_points_list",
            Self::RestorePointVerify { .. } => "restore_point_verify",
            Self::RestorePointRecover { .. } => "restore_point_recover",
            Self::VaultMigrate { .. } => "vault_migrate",
            Self::VaultSecurityRebuild { .. } => "vault_security_rebuild",
            Self::BackupStatus => "backup_status",
            Self::VaultVerifyOvb { .. } => "vault_verify_ovb",
            Self::VaultRehearseOvb { .. } => "vault_rehearse_ovb",
            Self::VaultVerifyRecoveryKey { .. } => "vault_verify_recovery_key",
            Self::VaultResetRecoveryKey { .. } => "vault_reset_recovery_key",
            Self::VaultExportBundle { .. } => "vault_export_bundle",
            Self::VaultInspectBundle { .. } => "vault_inspect_bundle",
            Self::VaultImportBundle { .. } => "vault_import_bundle",
            Self::VaultExportJson { .. } => "vault_export_json",
            Self::VaultImportJson { .. } => "vault_import_json",
            Self::DiagnosticLogTail { .. } => "diagnostic_log_tail",
            Self::DiagnosticLogSetLevel { .. } => "diagnostic_log_set_level",
            Self::DiagnosticGoogleDriveAuth { .. } => "diagnostic_google_drive_auth",
        }
    }
}

fn default_log_tail_lines() -> usize {
    400
}

fn default_ssh_port() -> u16 {
    22
}

fn default_extension_gate_ttl() -> u64 {
    300
}

impl std::fmt::Debug for AgentResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentResponse([REDACTED])")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentResponse {
    Ok {
        protocol_version: u32,
        payload: Value,
    },
    Err {
        protocol_version: u32,
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        details: Option<Value>,
    },
}

impl AgentResponse {
    pub fn ok(payload: Value) -> Self {
        Self::Ok {
            protocol_version: PROTOCOL_VERSION,
            payload,
        }
    }

    pub fn err(code: &str, message: impl Into<String>) -> Self {
        let message = message.into();
        Self::Err {
            protocol_version: PROTOCOL_VERSION,
            code: code.into(),
            message,
            details: None,
        }
    }

    pub fn err_with_details(code: &str, message: impl Into<String>, details: Value) -> Self {
        Self::Err {
            protocol_version: PROTOCOL_VERSION, code: code.into(), message: message.into(), details: Some(details),
        }
    }
}
