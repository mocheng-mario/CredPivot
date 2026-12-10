use crate::{
    error::{AgentError, Result},
    protocol::{AgentRequest, SyncConflictSide},
    vault_session::VaultSession,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use credpivot_core::{sync, VaultDatabase};
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

fn vault_error(e: credpivot_core::CoreError) -> AgentError {
    let e = match e {
        credpivot_core::CoreError::SyncSchemaMismatch { local, remote } => {
            return AgentError::SyncSchemaMismatch { local, remote };
        }
        credpivot_core::CoreError::RecordValidation { record, source } => {
            return match vault_error(*source) {
                AgentError::Vault(message) => AgentError::SyncRecord { message, record },
                error => error,
            };
        }
        error => error,
    };
    let key = match e {
        credpivot_core::CoreError::Format(message) if message.starts_with("sync.") || message.starts_with("partitions.errors.") => message,
        credpivot_core::CoreError::Auth | credpivot_core::CoreError::BadSecret => {
            "sync.errors.remotePassword".into()
        }
        credpivot_core::CoreError::Conflict => "sync.errors.localChanged".into(),
        credpivot_core::CoreError::Limit(_) => "sync.errors.responseTooLarge".into(),
        _ => "sync.errors.operation".into(),
    };
    AgentError::Vault(key)
}

fn apply_error(error: credpivot_core::CoreError, stage: &'static str) -> AgentError {
    // 本地数据库异常可能含记录内容或路径，只记录固定阶段，保留明确的业务错误供界面提示。
    crate::diagnostics::error("sync_apply", stage);
    match vault_error(error) {
        AgentError::Vault(key) if key == "sync.errors.operation" || key == "sync.errors.remotePassword" => {
            // 此处处理本地备份/快照，不把本地完整性校验失败误报成远端主密码错误。
            AgentError::Vault(stage.into())
        }
        AgentError::SyncRecord { message, record } => {
            let message = if ["sync.errors.operation", "sync.errors.remotePassword", "sync.errors.format"].contains(&message.as_str()) {
                stage.into()
            } else { message };
            AgentError::SyncRecord { message, record }
        }
        error => error,
    }
}

fn compatibility_settings(vault: &VaultSession) -> Result<credpivot_core::AppSettings> {
    let settings = credpivot_core::read_app_settings()
        .map_err(|_| AgentError::Vault("sync.errors.settingsRead".into()))?;
    if !vault.unlocked || vault.idle_expired_with_settings(&settings) {
        return Err(AgentError::Vault("sync.errors.locked".into()));
    }
    Ok(settings)
}

fn compatibility_policy(location: &str) -> Result<credpivot_core::sync_policy::SyncPolicy> {
    let policy = credpivot_core::sync_policy::get(location)
        .map_err(|_| AgentError::Vault("sync.policy.invalid".into()))?;
    if !policy.vault.download {
        return Err(AgentError::Vault("sync.policy.disabled".into()));
    }
    Ok(policy)
}

pub(crate) fn handle(vault: &mut VaultSession, request: AgentRequest) -> Result<Value> {
    let request = match request {
        AgentRequest::SyncBootstrapCancel => { vault.bootstrap_plan = None; return Ok(json!({"cancelled":true})); },
        AgentRequest::SyncBootstrapPrepare { location, head, remote_ovb, password } => {
            vault.bootstrap_plan = None;
            if vault.vault_exists() || vault.unlocked { return Err(AgentError::Vault("sync.bootstrap.existing".into())); }
            if remote_ovb.len() > sync::MAX_SYNC_BYTES * 4 / 3 + 8 { return Err(AgentError::Vault("sync.errors.responseTooLarge".into())); }
            let password = Zeroizing::new(password);
            let bytes = STANDARD.decode(remote_ovb).map_err(|_|AgentError::Vault("sync.errors.format".into()))?;
            let plan = sync::bootstrap_prepare(&location,head,bytes,&password).map_err(vault_error)?;
            let preview = plan.preview(); vault.bootstrap_plan = Some(plan);
            return Ok(preview);
        },
        AgentRequest::SyncBootstrapApply { plan_id } => {
            if vault.vault_exists() || vault.unlocked { return Err(AgentError::Vault("sync.bootstrap.existing".into())); }
            let plan = vault.bootstrap_plan.take().filter(|p|p.id == plan_id && !p.expired())
                .ok_or_else(||AgentError::Vault("sync.errors.previewExpired".into()))?;
            let parent = crate::paths::runtime_dir().join("vaults");
            let target = parent.join(format!("webdav-{}",Uuid::new_v4()));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)] { use std::os::unix::fs::DirBuilderExt; builder.mode(0o700); }
            builder.recursive(true).create(&parent).map_err(|_|AgentError::Vault("sync.bootstrap.localWrite".into()))?;
            builder.recursive(false).create(&target).map_err(|_|AgentError::Vault("sync.bootstrap.localWrite".into()))?;
            if let Err(error) = plan.restore(&target) {
                // 仅删除本次独占创建的失败目录，不触碰其他保险库。
                let _ = std::fs::remove_dir_all(&target);
                return Err(vault_error(error));
            }
            return Ok(json!({"target_dir":target.to_string_lossy()}));
        },
        AgentRequest::SyncBootstrapFinish { location, head, template } => {
            if !vault.unlocked { return Err(AgentError::Locked); }
            let settings = credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?;
            if settings.sync_location() != Some(location.as_str()) {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let config = credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
            sync::bootstrap_finish(db.conn(),&config,vault.vmk.as_ref().ok_or(AgentError::Locked)?,&location,&head).map_err(vault_error)?;
            // 消费首次接入标记后再应用模板，重复 finish 和普通重连无法重新应用。
            let template_failed = template.as_ref().is_some_and(|template| template.apply().is_err());
            if template.is_some() && !template_failed {
                vault.apply_settings(credpivot_core::effective_app_settings());
            }
            return Ok(json!({"connected":true,"template_failed":template_failed,
                "template_applied":template.is_some() && !template_failed}));
        },
        request => request,
    };
    if !vault.unlocked && !request.is_sync_compatibility_request() {
        return Err(AgentError::Locked);
    }
    match request {
        AgentRequest::SyncVerifyHistory { location, heads } => {
            if compatibility_settings(vault)?.sync_location() != Some(location.as_str()) {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            compatibility_policy(&location)?;
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let vmk = vault.vmk.as_ref().ok_or(AgentError::Locked)?;
            let verified = sync::verify_history_heads(db.conn(), vmk, &location, &heads).map_err(vault_error)?;
            Ok(json!({"verified":verified}))
        }
        AgentRequest::SyncCancel => {
            vault.sync_plan = None;
            Ok(json!({"cancelled":true}))
        }
        AgentRequest::SyncControlAuthorize => {
            if !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            Ok(json!({"authorized":true}))
        }
        AgentRequest::SyncStatus => {
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let config = credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
            let mut status = sync::status(db.conn()).map_err(vault_error)?;
            let password_status = sync::password_status(db.conn(), &config).map_err(vault_error)?;
            if let (Some(status), Some(password_status)) = (status.as_object_mut(), password_status.as_object()) {
                status.extend(password_status.clone());
            }
            Ok(status)
        }
        AgentRequest::SyncDisconnect => {
            if !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            sync::disconnect(vault.db.as_ref().ok_or(AgentError::Locked)?.conn())
                .map_err(vault_error)?;
            vault.sync_plan = None;
            Ok(json!({"disconnected":true}))
        }
        AgentRequest::SyncGoogleDriveConfigure { settings } => {
            if !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            let mut app = credpivot_core::read_app_settings()
                .map_err(|_| AgentError::Vault("sync.errors.settingsRead".into()))?;
            if app.webdav.is_some() || settings.as_ref().is_some_and(|config| !config.valid())
                || matches!((&app.google_drive, &settings), (Some(old), Some(new)) if old.location != new.location)
            {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            let previous = std::mem::replace(&mut app.google_drive, settings);
            let disconnect = if app.google_drive.is_none() && previous.is_some() {
                let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
                let tx = db.conn().unchecked_transaction().map_err(|error| vault_error(error.into()))?;
                sync::disconnect(&tx).map_err(vault_error)?;
                Some(tx)
            } else {
                None
            };
            credpivot_core::write_app_settings(&app)
                .map_err(|_| AgentError::Vault("sync.googleDrive.settingsWrite".into()))?;
            if let Some(tx) = disconnect {
                if let Err(error) = tx.commit() {
                    let rollback = credpivot_core::read_app_settings().and_then(|mut current| {
                        if current.sync_location().is_some() {
                            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                        }
                        current.google_drive = previous;
                        credpivot_core::write_app_settings(&current)
                    });
                    if rollback.is_err() {
                        crate::diagnostics::error("sync_google_drive_configure", "disconnect failed and connection settings could not be restored");
                        return Err(AgentError::Vault("sync.googleDrive.disconnectRollback".into()));
                    }
                    return Err(vault_error(error.into()));
                }
                vault.sync_plan = None;
            }
            Ok(json!({"saved": true}))
        }
        AgentRequest::SyncCompatibilityAccess { location, include_pending_upload } => {
            let settings = compatibility_settings(vault)?;
            let configured = settings.sync_location()
                .filter(|configured| location.as_deref().is_none_or(|location| location == *configured))
                .ok_or_else(|| AgentError::Vault("sync.errors.configuration".into()))?;
            let policy = compatibility_policy(configured)?;
            let pending_upload = if include_pending_upload {
                let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
                Some(sync::has_pending_upload(db.conn(), configured).map_err(vault_error)?)
            } else {
                None
            };
            Ok(json!({"webdav":settings.webdav,"policy":policy,"pending_upload":pending_upload}))
        }
        AgentRequest::SyncCheckCompatibility { location, head, remote_ovb, current } => {
            if compatibility_settings(vault)?.sync_location() != Some(location.as_str()) {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let vmk = vault.vmk.as_ref().ok_or(AgentError::Locked)?;
            compatibility_policy(&location)?;
            if remote_ovb.len() > sync::MAX_SYNC_BYTES * 4 / 3 + 8 {
                return Err(AgentError::Vault("sync.errors.responseTooLarge".into()));
            }
            let bytes = STANDARD.decode(remote_ovb).map_err(|_| AgentError::Vault("sync.errors.format".into()))?;
            let (remote, pending_matches_remote) = sync::check_compatibility(db.conn(), &location, &head, &bytes, vmk, current)
                .map_err(vault_error)?;
            Ok(json!({
                "local_schema_version":credpivot_core::SCHEMA_USER_VERSION,
                "remote_schema_version":remote,
                "pending_matches_remote":pending_matches_remote,
            }))
        }
        AgentRequest::SyncPrepare {
            location,
            download_only,
            legacy_head,
            head,
            remote_ovb,
            strategy,
            remote_password,
        } => {
            vault.sync_plan = None;
            let direction = credpivot_core::sync_policy::get(&location)
                .map_err(|_| AgentError::Vault("sync.policy.invalid".into()))?.vault;
            let download_only = download_only || !direction.upload;
            if !direction.download { return Err(AgentError::Vault("sync.policy.disabled".into())); }
            if download_only && strategy.as_deref().is_some_and(|value| value != "merge") {
                return Err(AgentError::Vault("sync.policy.mergeOnly".into()));
            }
            if download_only && head.is_none() { return Err(AgentError::Vault("sync.errors.remoteEmpty".into())); }
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let config = credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
            if let Some(head) = &head {
                // 上传成功但确认响应丢失时，重读相同已签名入口后恢复本地进度。
                if strategy.is_none() {
                    sync::acknowledge_observed(db.conn(), &config, &location, head).map_err(vault_error)?;
                }
            }
            let bytes = remote_ovb
                .map(|s| {
                    if s.len() > sync::MAX_SYNC_BYTES * 4 / 3 + 8 {
                        return Err(AgentError::Vault("sync.errors.responseTooLarge".into()));
                    }
                    STANDARD
                        .decode(s)
                        .map_err(|_| AgentError::Vault("sync.errors.format".into()))
                })
                .transpose()?;
            let password = Zeroizing::new(remote_password);
            let mut plan = sync::prepare(
                db.conn(),
                &config,
                vault.vmk.as_ref().ok_or(AgentError::Locked)?,
                &location,
                head,
                bytes.as_deref(),
                strategy.as_deref(),
                &password,
            )
            .map_err(vault_error)?;
            plan.download_only = download_only;
            if legacy_head && plan.remote_head.is_none() {
                let settings = credpivot_core::read_app_settings()
                    .map_err(|_| AgentError::Vault("sync.errors.settingsRead".into()))?;
                if !settings.google_drive.as_ref().is_some_and(|drive| drive.location == location) {
                    return Err(AgentError::Vault("sync.errors.configuration".into()));
                }
                plan.legacy_empty_head = true;
            }
            let preview = plan.preview();
            if plan.password_updated { vault.grant_sensitive_auth(); }
            vault.sync_plan = Some(plan);
            Ok(preview)
        }
        AgentRequest::SyncPreviewPage { plan_id, offset, limit } => {
            let plan = vault.sync_plan.as_ref().filter(|p| p.id == plan_id)
                .ok_or_else(|| AgentError::Vault("sync.errors.previewExpired".into()))?;
            Ok(plan.preview_changes(offset, limit))
        }
        AgentRequest::SyncResolve { plan_id, decisions } => {
            let plan = vault
                .sync_plan
                .as_mut()
                .filter(|p| p.id == plan_id)
                .ok_or_else(|| AgentError::Vault("sync.errors.previewExpired".into()))?;
            plan.resolve(decisions).map_err(vault_error)?;
            Ok(plan.preview())
        }
        AgentRequest::SyncConflictPassword { plan_id, key, side, password } => {
            let password = Zeroizing::new(password);
            if vault.idle_expired() {
                vault.lock();
                return Err(AgentError::Locked);
            }
            let plan = vault.sync_plan.as_ref().filter(|plan| plan.id == plan_id)
                .ok_or_else(|| AgentError::Vault("sync.errors.previewExpired".into()))?;
            if !plan.conflicts.contains(&key) {
                return Err(AgentError::Vault("sync.conflict.itemUnavailable".into()));
            }
            let settings = compatibility_settings(vault)?;
            if settings.sync_location() != Some(plan.location.as_str()) {
                return Err(AgentError::Vault("sync.errors.previewExpired".into()));
            }
            compatibility_policy(&plan.location)?;
            let config = credpivot_core::read_vault_json(&vault.vault_dir)
                .map_err(|_| AgentError::Vault("sync.conflict.controlRead".into()))?;
            let vmk = vault.vmk.as_deref().ok_or(AgentError::Locked)?;
            if sync::control_hash(&config).map_err(vault_error)? != plan.local_control_hash {
                return Err(AgentError::Vault("sync.conflict.localControlChanged".into()));
            }
            config.verify_mac(vmk).map_err(|_| AgentError::Vault("sync.conflict.controlInvalid".into()))?;
            let verified = config.unlock_master(&password).map_err(|error| match error {
                credpivot_core::CoreError::Auth => AgentError::Vault("sync.conflict.wrongMasterPassword".into()),
                _ => AgentError::Vault("sync.conflict.masterVerificationUnavailable".into()),
            })?;
            if &*verified != vmk {
                return Err(AgentError::Vault("sync.conflict.controlInvalid".into()));
            }
            if vault.idle_expired() {
                vault.lock();
                return Err(AgentError::Locked);
            }
            let secret = plan.conflict_password(&key, matches!(side, SyncConflictSide::Remote))
                .ok_or_else(|| AgentError::Vault("sync.conflict.passwordUnavailable".into()))?;
            Ok(json!({"password":secret}))
        }
        AgentRequest::SyncApply { plan_id, host_name } => {
            if !sync::valid_host_name(&host_name) {
                return Err(AgentError::Vault("vault.syncHost.invalid".into()));
            }
            let plan = vault
                .sync_plan
                .as_ref()
                .filter(|p| p.id == plan_id)
                .ok_or_else(|| AgentError::Vault("sync.errors.previewExpired".into()))?;
            let manual = plan.initial || plan.password_updated || plan.independent_password_confirmed
                || plan.lineage_confirmation_required || !plan.conflicts.is_empty();
            if manual && !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            // 预检、备份或归档失败时保留预览；直到开始写入才消费，允许用户直接重试。
            let plan = vault.sync_plan.as_mut().ok_or(AgentError::Locked)?;
            let direction = credpivot_core::sync_policy::get(&plan.location)
                .map_err(|_| AgentError::Vault("sync.policy.invalid".into()))?.vault;
            if !direction.download { return Err(AgentError::Vault("sync.policy.disabled".into())); }
            if !direction.upload && plan.strategy != "merge" {
                return Err(AgentError::Vault("sync.policy.mergeOnly".into()));
            }
            plan.download_only |= !direction.upload;
            plan.host_name = host_name.trim().to_string();
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let current = sync::capture(db.conn())
                .map_err(|e| apply_error(e, "sync.errors.readLocal"))?;
            let current_config =
                credpivot_core::read_vault_json(&vault.vault_dir)
                    .map_err(|e| apply_error(e, "sync.errors.readLocal"))?;
            if sync::fingerprint(&current).map_err(vault_error)? != plan.local_fingerprint
                || sync::control_hash(&current_config).map_err(vault_error)?
                    != plan.local_control_hash
            {
                crate::diagnostics::warn("sync_apply", "preview invalidated by local changes");
                return Err(AgentError::Vault("sync.errors.localChanged".into()));
            }
            if let Err(error) = plan.finish() {
                return Err(apply_error(error, "sync.errors.previewValidation"));
            }
            let switches = sync::control_hash(&plan.target_config).map_err(vault_error)?
                != sync::control_hash(&current_config).map_err(vault_error)?;
            if plan.no_upload && !plan.changes_local() && !switches {
                sync::store_current(db.conn(), plan)
                    .map_err(|e| apply_error(e, "sync.errors.applyLocal"))?;
                vault.sync_plan = None;
                return Ok(json!({"no_upload":true,"changed":false}));
            }
            let changes = plan.changes_local();
            #[cfg(not(target_os = "android"))]
            let git_identity_changes = plan.changed_git_commit_identities()
                .map_err(|error| apply_error(error, "sync.errors.previewValidation"))?;
            #[cfg(not(target_os = "android"))]
            let git_ssh_rules_changed = changes && !switches && plan.changes_git_ssh_rules()
                .map_err(|error| apply_error(error, "sync.errors.previewValidation"))?;
            let backup = if plan.initial || plan.lineage_confirmation_required || changes || switches {
                Some(
                    sync::backup_with_retention(
                        &vault.vault_dir,
                        vault.vmk.as_ref().ok_or(AgentError::Locked)?,
                    )
                    .map_err(|e| apply_error(e, "sync.errors.backup"))?,
                )
            } else {
                None
            };
            let backup_path = backup.as_ref().map(|b| &b.path);
            let backup_usage = backup.as_ref().and_then(|b| b.usage.as_ref());
            if backup.is_some() && backup_usage.is_none_or(|u| u.cleanup_pending) {
                crate::diagnostics::warn("sync_apply", "local backup retention pending");
            }
            let (head, archive) = plan.archive()
                .map_err(|e| apply_error(e, "sync.errors.archive"))?;
            let plan = vault.sync_plan.take().ok_or(AgentError::Locked)?;
            let mut local_applied = false;
            let applied: Result<()> = (|| {
                if switches {
                    // 不覆盖活动目录；新保险库构造和验证全部成功后，仅原子切换目录指针。
                    let parent = vault
                        .vault_dir
                        .parent()
                        .ok_or_else(|| AgentError::Vault("sync.errors.configuration".into()))?;
                    let next = parent.join(format!("credpivot-sync-{}", Uuid::new_v4()));
                    // 新 VMK 已经通过 OVB 认证，恢复到空目录后再保存本机同步状态。
                    sync::restore_with_vmk(&archive, &next, &plan.target_vmk)
                        .map_err(|e| apply_error(e, "sync.errors.applyLocal"))?;
                    let next_db = VaultDatabase::open(&next, &plan.target_vmk).map_err(vault_error)?;
                    if plan.password_updated {
                        sync::copy_seen_versions(vault.db.as_ref().ok_or(AgentError::Locked)?.conn(), next_db.conn())
                            .map_err(|e| apply_error(e, "sync.errors.applyLocal"))?;
                    }
                    if let Some(selected) = &vault.ssh_signing_key_id {
                        next_db
                            .conn()
                            .execute("UPDATE ssh_keys SET is_default=1 WHERE id=?1", [selected])
                            .map_err(|_| AgentError::Vault("sync.errors.operation".into()))?;
                    }
                    sync::store_applied(next_db.conn(), &plan, &head).map_err(vault_error)?;
                    #[cfg(not(target_os = "android"))]
                    {
                        let current_db = vault.db.as_ref().ok_or(AgentError::Locked)?;
                        if current_db.vault_id() == next_db.vault_id() {
                            sync::copy_local_git_routes(current_db.conn(), next_db.conn())
                                .map_err(|error| apply_error(error, "sync.errors.applyLocal"))?;
                        } else {
                            // 另一保险库的路由仍由原库持有，后续改绑不能释放这些记录。
                            crate::git_ssh::preserve_routes_before_vault_switch(vault, &next)
                                .map_err(|_| AgentError::Vault("sync.errors.switchVault".into()))?;
                        }
                    }
                    crate::paths::persist_active_vault_dir(&next)
                        .map_err(|_| AgentError::Vault("sync.errors.switchVault".into()))?;
                    vault.db = Some(next_db);
                    vault.vault_dir = next;
                    vault.vmk = Some(Zeroizing::new(*plan.target_vmk));
                    local_applied = true;
                    // prepare 已验证将要采用的远端主密码，不能沿用旧保险库的验证时间。
                    vault.record_master_verification()?;
                } else if changes {
                    let apply = || sync::apply_plan(vault.db.as_ref().ok_or(AgentError::Locked)?.conn(), &plan, &head)
                        .map_err(|e| apply_error(e, "sync.errors.applyLocal"));
                    // 同库同步保留本机选钥记录，只有使用范围变化才使路由快照待刷新。
                    #[cfg(not(target_os = "android"))]
                    if git_ssh_rules_changed {
                        crate::git_ssh::update_remembered_routes(vault, apply)?;
                    } else {
                        apply()?;
                    }
                    #[cfg(target_os = "android")]
                    apply()?;
                    local_applied = true;
                } else {
                    sync::store_pending(vault.db.as_ref().ok_or(AgentError::Locked)?.conn(), &plan, &head)
                        .map_err(|e| apply_error(e, "sync.errors.applyLocal"))?;
                }
                if changes || switches {
                    vault.passkey_requests.clear();
                    vault.data_revision = Uuid::new_v4().to_string();
                    vault.sync_ssh_from_db()?;
                }
                if plan.no_upload {
                    sync::store_current(vault.db.as_ref().ok_or(AgentError::Locked)?.conn(), &plan)
                        .map_err(vault_error)?;
                }
                Ok(())
            })();
            if let Err(error) = applied {
                // 数据已经提交时不再尝试恢复旧会话；锁定会清空旧 SSH 密钥、验证宽限和通行密钥请求。
                // IPC 层同时清理旧填充/SSH 授权，下一次解锁从已提交的数据库重建会话。
                if local_applied {
                    vault.lock();
                    crate::diagnostics::error("sync_apply", "local data committed but session finalization failed; vault locked");
                    return Err(AgentError::Locked);
                }
                return Err(error);
            }
            #[cfg(not(target_os = "android"))]
            let git_identity_update_pending = {
                let mut pending = false;
                for (key_id, identity) in git_identity_changes {
                    pending |= crate::git_identity::refresh_binding_identity(vault, &key_id, identity.as_ref())
                        .unwrap_or(true);
                }
                pending
            };
            #[cfg(target_os = "android")]
            let git_identity_update_pending = false;
            if plan.no_upload {
                Ok(
                    json!({"no_upload":true,"changed":changes || switches,"backup_path":backup_path,"backup_usage":backup_usage,"vault_switched":switches,
                        "git_identity_update_pending":git_identity_update_pending}),
                )
            } else {
                Ok(
                    json!({"head":head,"ovb":STANDARD.encode(archive),"changed":changes || switches,"backup_path":backup_path,"backup_usage":backup_usage,"vault_switched":switches,
                        "git_identity_update_pending":git_identity_update_pending}),
                )
            }
        }
        AgentRequest::SyncPublishAuthorize { location, head, drive_upload } => {
            if !credpivot_core::sync_policy::get(&location)
                .map_err(|_| AgentError::Vault("sync.policy.invalid".into()))?.vault.upload {
                return Err(AgentError::Vault("sync.policy.disabled".into()));
            }
            let config = credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
            let conn = vault.db.as_ref().ok_or(AgentError::Locked)?.conn();
            let preserve_previous = sync::authorize_publish(conn, &config, &location, &head).map_err(vault_error)?;
            if let Some(upload) = drive_upload {
                sync::remember_drive_upload(conn, &upload).map_err(vault_error)?;
            }
            Ok(json!({"authorized":true,"preserve_previous":preserve_previous}))
        }
        AgentRequest::SyncAcknowledge { location, head } => {
            let config = credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
            sync::acknowledge(
                vault.db.as_ref().ok_or(AgentError::Locked)?.conn(),
                &config,
                &location,
                &head,
            )
            .map_err(vault_error)?;
            Ok(json!({"synced":true}))
        }
        _ => Err(AgentError::Protocol("invalid sync operation".into())),
    }
}
