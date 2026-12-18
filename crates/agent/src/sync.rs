use crate::{
    error::{AgentError, Result},
    protocol::{AgentRequest, SyncCiphertextRef, SyncConflictSide},
    vault_session::VaultSession,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use credpivot_core::{sync, VaultDatabase};
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "s3_publish_tests.rs"]
mod s3_publish_tests;
#[cfg(test)]
#[path = "s3_bootstrap_tests.rs"]
mod s3_bootstrap_tests;

fn decode_input(vault:&VaultSession, text:Option<String>, file:Option<SyncCiphertextRef>)->Result<Option<Vec<u8>>>{
    match (text,file){
        (None,Some(file))=>crate::cloud_scratch::read_sync(vault,&file).map(Some),
        (Some(text),None)=>{
            if text.len()>sync::MAX_SYNC_BYTES*4/3+8{return Err(AgentError::Vault("sync.errors.responseTooLarge".into()));}
            STANDARD.decode(text).map(Some).map_err(|_|AgentError::Vault("sync.errors.format".into()))
        },
        (None,None)=>Ok(None),
        _=>Err(AgentError::Vault("sync.errors.format".into())),
    }
}

fn make_backup(dir:&std::path::Path, vmk:&Zeroizing<[u8;32]>,
    observation:Option<&mut Option<crate::sync_backup_sample::BackupSample>>) -> Result<sync::LocalSyncBackup> {
    let saved = if let Some(out) = observation {
        let (saved, sample)=crate::sync_backup_sample::BackupSample::observe(|checkpoint|
            sync::backup_with_observer(dir,vmk,checkpoint));
        *out=Some(sample);
        saved
    } else {sync::backup_with_retention(dir,vmk)};
    saved.map_err(|e|apply_error(e,"sync.errors.backup"))
}

// A full portable archive remains mandatory when accepting a new lineage/identity or
// control plane. Only an ordinary same-vault edit may use the device's native restore history.
fn common_point(plan:&sync::Plan, switches:bool, changes:bool)->bool{
    changes && !switches && !plan.initial && !plan.lineage_confirmation_required && !plan.preserve_previous
        && !plan.password_updated && !plan.independent_password_confirmed && plan.strategy=="merge"
}
fn protect_local(
    dir:&std::path::Path,vmk:&Zeroizing<[u8;32]>,db:&VaultDatabase,
    cached:&mut Option<crate::sync_checkpoint::Point>,epoch:u64,versions:(i64,i64),
    control:&str,ordinary:bool, observation:Option<&mut Option<crate::sync_backup_sample::BackupSample>>,
) -> Result<crate::sync_backup_stage::Artifact> {
    use crate::{sync_backup_stage::Artifact,sync_checkpoint};
    if !ordinary {return make_backup(dir,vmk,observation).map(Artifact::Portable);}
    let mut get=|sample: &mut dyn FnMut()| {
        sample();
        if let Some(p)=cached.as_ref().filter(|p|p.reusable(dir,db,epoch,versions,control)){return Ok(p.clone());}
        let p=sync_checkpoint::capture(dir,vmk,db,epoch,versions,true,Some(control),sample)?.ok_or(credpivot_core::CoreError::Conflict)?;
        *cached=Some(p.clone());Ok(p)
    };
    let p=if let Some(out)=observation {
        let (p,s)=crate::sync_backup_sample::BackupSample::observe(|mut sample|get(&mut sample));
        *out=Some(s);p
    } else {get(&mut ||{})}.map_err(|e|apply_error(e,"sync.errors.backup"))?;
    Ok(Artifact::Native(p,sync_checkpoint::usage(dir,db)))
}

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

#[cfg(test)]
pub(crate) fn handle(vault: &mut VaultSession, request: AgentRequest) -> Result<Value> {
    handle_observed(vault, request, None)
}

pub(crate) fn handle_observed(vault: &mut VaultSession, request: AgentRequest,
    backup_sample: Option<&mut Option<crate::sync_backup_sample::BackupSample>>) -> Result<Value> {
    let (request, backup_only, ticket) = match request {
        AgentRequest::SyncBackupForPlan {plan_id,host_name} => (AgentRequest::SyncApply {plan_id,host_name,output_file:None},true,None),
        AgentRequest::SyncApplyPrepared {plan_id,host_name,backup_ticket,output_file} => (AgentRequest::SyncApply {plan_id,host_name,output_file},false,Some(backup_ticket)),
        other => (other,false,None),
    };
    let activate_new = matches!(&request, AgentRequest::SyncBootstrapActivate { .. });
    let empty_destination = |vault: &VaultSession| -> Result<()> {
        if vault.unlocked { return Err(AgentError::Vault("sync.bootstrap.existing".into())); }
        for file in ["vault.json","vault.db"] {
            match std::fs::symlink_metadata(vault.vault_dir.join(file)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(AgentError::Vault("sync.bootstrap.existing".into())),
            }
        }
        Ok(())
    };
    let request = match request {
        AgentRequest::SyncBootstrapCancel => { vault.bootstrap_plan = None; return Ok(json!({"cancelled":true})); },
        AgentRequest::SyncBootstrapPrepare { location, head, remote_ovb, remote_file, password } => {
            vault.bootstrap_plan = None;
            if vault.vault_exists() || vault.unlocked { return Err(AgentError::Vault("sync.bootstrap.existing".into())); }
            let password = Zeroizing::new(password);
            let bytes = decode_input(vault,(!remote_ovb.is_empty()).then_some(remote_ovb),remote_file)?
                .ok_or_else(||AgentError::Vault("sync.errors.format".into()))?;
            let plan = sync::bootstrap_prepare(&location,head,bytes,&password).map_err(vault_error)?;
            let preview = plan.preview(); vault.bootstrap_plan = Some(plan);
            return Ok(preview);
        },
        AgentRequest::SyncBootstrapApply { plan_id } | AgentRequest::SyncBootstrapActivate { plan_id } => {
            if activate_new { empty_destination(vault)?; }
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
            if activate_new {
                // Creation and activation are guarded by the same session mutex. Never switch
                // away from a newly opened or partial pre-existing vault, including on retry.
                if let Err(error) = empty_destination(vault) {
                    let _ = std::fs::remove_dir_all(&target);
                    return Err(error);
                }
                if let Err(error) = vault.open_dir(target.clone()) {
                    // The user's confirmed, verified encrypted copy is recoverable even if
                    // the active-directory pointer could not be persisted.
                    let reason=match error {AgentError::VaultDirectory(code)=>code, _=>"vault_directory_io"};
                    return Ok(json!({"bootstrap_activated":false,"target_dir":target.to_string_lossy(),"activation_error":reason}));
                }
                return Ok(json!({"bootstrap_activated":true,"target_dir":target.to_string_lossy(),
                    "vault_id":plan.preview()["vault_id"],"vault_lock_generation":crate::paths::read_vault_lock_generation()}));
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
        AgentRequest::SyncS3HistoryIntent { plan_id } => {
            let cfg=compatibility_settings(vault)?;let location=cfg.verified_object_location().ok_or_else(||AgentError::Vault("sync.errors.configuration".into()))?;
            let plan=vault.sync_plan.as_mut().filter(|p|p.id==plan_id && p.location==location)
                .ok_or_else(||AgentError::Vault("sync.errors.previewExpired".into()))?;
            let direction=credpivot_core::sync_policy::get(location).map_err(|_|AgentError::Vault("sync.policy.invalid".into()))?.vault;
            if !direction.download {return Err(AgentError::Vault("sync.policy.disabled".into()));}
            if plan.remote_head.is_none(){return Ok(json!({"required":false}));}
            if !direction.upload && plan.strategy!="merge"{return Err(AgentError::Vault("sync.policy.mergeOnly".into()));}
            if !direction.upload && !plan.download_only {plan.download_only=true;plan.s3_preflight_ready=false;}
            if !plan.s3_preflight_ready { vault.prepared_backup=None; plan.finish().map_err(vault_error)?; plan.s3_preflight_ready=true; }
            if plan.no_upload || plan.download_only {
                // A previous click must not authorize this apply; obtain a new, read-only receipt.
                vault.s3_receipt=None;
                if !plan.s3_preview_etag.as_deref().is_some_and(crate::s3_proof::strong_etag){return Err(AgentError::Vault("sync.errors.previewExpired".into()));}
                return Ok(json!({"required":true,"purpose":"current","head":plan.remote_head,"etag":plan.s3_preview_etag}));
            }
            if !plan.preserve_previous{return Ok(json!({"required":false}));}
            if !plan.s3_preview_etag.as_deref().is_some_and(crate::s3_proof::strong_etag) {
                return Err(AgentError::Vault("sync.s3.protectedHead".into()));
            }
            if let (Some(h),Some(db),Some(r))=(&plan.remote_head,&vault.db,&vault.s3_receipt) {
                if r.authorizes(crate::s3_proof::Purpose::Archive,&plan.id,&plan.location,h,plan.s3_preview_etag.as_deref(),db.vault_id()) {
                    return Ok(json!({"required":false}));
                }
            }
            Ok(json!({"required":true,"head":plan.remote_head,"etag":plan.s3_preview_etag}))
        }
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
            crate::cloud_scratch::clear_sync();
            vault.prepared_backup=None;
            vault.s3_receipt=None;
            vault.sync_plan = None;
            Ok(json!({"cancelled":true}))
        }
        AgentRequest::SyncControlAuthorize => {
            if !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            Ok(json!({"authorized":true}))
        }
        AgentRequest::SyncUnchanged { location, head, version_token, download_only } => {
            // Reject an expired session without extending it, locking it or creating a recovery point.
            let active = compatibility_settings(vault)?;
            let unchanged = active.sync_location() == Some(location.as_str()) &&
                crate::sync_idle::matches(vault, &location, &head, version_token.as_deref(), download_only);
            Ok(json!({"unchanged":unchanged}))
        }
        AgentRequest::SyncStatus => {
            if let Some(cached)=crate::sync_idle::cached_status(vault){return Ok(cached);}
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let config = credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
            let mut status = sync::status(db.conn()).map_err(vault_error)?;
            let password_status = sync::password_status(db.conn(), &config).map_err(vault_error)?;
            if let (Some(status), Some(password_status)) = (status.as_object_mut(), password_status.as_object()) {
                status.extend(password_status.clone());
            }
            crate::sync_idle::remember_status(vault, &mut status);
            Ok(status)
        }
        AgentRequest::SyncDisconnect => {
            if !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            let conn = vault.db.as_ref().ok_or(AgentError::Locked)?.conn();
            let settings = credpivot_core::read_app_settings().map_err(|_| AgentError::Vault("sync.errors.settingsRead".into()))?;
            let tx = conn.unchecked_transaction().map_err(|e| vault_error(e.into()))?;
            if let Some(location) = settings.sync_location() {
                sync::disconnect_location(&tx, location, settings.verified_object_location().is_some()).map_err(vault_error)?;
            }
            tx.commit().map_err(|e|vault_error(e.into()))?;
            vault.sync_plan = None;
            Ok(json!({"disconnected":true}))
        }
        AgentRequest::SyncRevisionCloudConfigure {settings,disconnect_location,disconnect_session,bootstrap_head,bootstrap_generation}=>{
            if !vault.authorize_sensitive_operation(){return Err(AgentError::Protocol("auth_required".into()));}
            let mut app=credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?;
            if app.webdav.is_some()||app.google_drive.is_some()||app.aws_s3.is_some()||settings.as_ref().is_some_and(|s|!s.valid())
              ||matches!((&app.revision_cloud,&settings),(Some(a),Some(b)) if a!=b){return Err(AgentError::Vault("sync.errors.configuration".into()));}
            let db=vault.db.as_ref().ok_or(AgentError::Locked)?;
            if bootstrap_head.is_some()||bootstrap_generation.is_some(){
                let h=bootstrap_head.as_ref().ok_or(AgentError::Locked)?;let next=settings.as_ref().ok_or(AgentError::Locked)?;
                if bootstrap_generation!=Some(crate::paths::read_vault_lock_generation()){return Err(AgentError::Locked);}
                let cfg=credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
                sync::verify_bootstrap_context(db.conn(),&cfg,vault.vmk.as_ref().ok_or(AgentError::Locked)?,&next.location,h).map_err(vault_error)?;
            }
            // Check in the same native request as the database transaction. A UI precheck cannot authorize a later vault.
            if (settings.is_none() && !disconnect_session.as_ref().is_some_and(|s|Some(s.vault_id)==vault.db.as_ref().map(|d|d.vault_id()) && s.generation==crate::paths::read_vault_lock_generation()))
              || (settings.is_some() && disconnect_session.is_some()) {return Err(AgentError::Locked);}
            if (settings.is_none() && (disconnect_location.is_none() || disconnect_location.as_deref()!=app.revision_cloud.as_ref().map(|c|c.location.as_str())))
                || (settings.is_some() && disconnect_location.is_some()) { return Err(AgentError::Vault("sync.errors.configuration".into())); }
            let old=std::mem::replace(&mut app.revision_cloud,settings);
            let tx = if let (None, Some(previous)) = (&app.revision_cloud, &old) {
                let tx = db.conn().unchecked_transaction().map_err(|e| vault_error(e.into()))?;
                sync::disconnect_location(&tx, &previous.location, true).map_err(vault_error)?;
                Some(tx)
            } else { None };
            credpivot_core::write_app_settings(&app).map_err(|_|AgentError::Vault("sync.errors.settingsWrite".into()))?;
            if let Some(tx)=tx {if let Err(e)=tx.commit(){app.revision_cloud=old;credpivot_core::write_app_settings(&app).map_err(|_|AgentError::Vault("sync.errors.settingsWrite".into()))?;return Err(vault_error(e.into()));}vault.sync_plan=None;}
            Ok(json!({"saved":true}))
        }
        AgentRequest::SyncAwsS3Configure { settings, disconnect_location, disconnect_session, bootstrap_head, bootstrap_generation } => {
            if !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            let mut app = credpivot_core::read_app_settings().map_err(|_| AgentError::Vault("sync.errors.settingsRead".into()))?;
            if bootstrap_head.is_some() || bootstrap_generation.is_some() {
                let h=bootstrap_head.as_ref().ok_or(AgentError::Locked)?;
                let s=settings.as_ref().ok_or(AgentError::Locked)?;
                if bootstrap_generation != Some(crate::paths::read_vault_lock_generation()) { return Err(AgentError::Locked); }
                let cfg=credpivot_core::read_vault_json(&vault.vault_dir).map_err(vault_error)?;
                sync::verify_bootstrap_context(vault.db.as_ref().ok_or(AgentError::Locked)?.conn(),&cfg,
                    vault.vmk.as_ref().ok_or(AgentError::Locked)?,&s.location,h).map_err(vault_error)?;
            }
            if app.revision_cloud.is_some() || app.webdav.is_some() || app.google_drive.is_some()
                || settings.as_ref().is_some_and(|s| !s.valid())
                || matches!((&app.aws_s3,&settings), (Some(old),Some(next)) if old.location != next.location) {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            // Check in the same native request as the database transaction. A UI precheck cannot authorize a later vault.
            if (settings.is_none() && !disconnect_session.as_ref().is_some_and(|s|Some(s.vault_id)==vault.db.as_ref().map(|d|d.vault_id()) && s.generation==crate::paths::read_vault_lock_generation()))
              || (settings.is_some() && disconnect_session.is_some()) {return Err(AgentError::Locked);}
            if (settings.is_none() && (disconnect_location.is_none() || disconnect_location.as_deref() != app.aws_s3.as_ref().map(|s|s.location.as_str())))
                || (settings.is_some() && disconnect_location.is_some()) {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            let previous = std::mem::replace(&mut app.aws_s3, settings);
            let disconnect = if let (None, Some(old)) = (&app.aws_s3, &previous) {
                let tx = vault.db.as_ref().ok_or(AgentError::Locked)?.conn().unchecked_transaction().map_err(|e| vault_error(e.into()))?;
                sync::disconnect_location(&tx, &old.location, true).map_err(vault_error)?;
                Some(tx)
            } else { None };
            credpivot_core::write_app_settings(&app).map_err(|_| AgentError::Vault("sync.errors.settingsWrite".into()))?;
            if let Some(tx) = disconnect {
                if let Err(e) = tx.commit() {
                    let rolled_back=credpivot_core::read_app_settings().and_then(|mut now|{
                        if now.sync_location().is_some() { return Err(std::io::ErrorKind::WouldBlock.into()); }
                        now.aws_s3=previous; credpivot_core::write_app_settings(&now)
                    });
                    if rolled_back.is_err() {return Err(AgentError::Vault("sync.errors.settingsWrite".into()));}
                    return Err(vault_error(e.into()));
                }
                vault.sync_plan=None;
            }
            Ok(json!({"saved":true}))
        }
        AgentRequest::SyncGoogleDriveConfigure { settings } => {
            if !vault.authorize_sensitive_operation() {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            let mut app = credpivot_core::read_app_settings()
                .map_err(|_| AgentError::Vault("sync.errors.settingsRead".into()))?;
            if app.revision_cloud.is_some() || app.webdav.is_some() || app.aws_s3.is_some() || settings.as_ref().is_some_and(|config| !config.valid())
                || matches!((&app.google_drive, &settings), (Some(old), Some(new)) if old.location != new.location)
            {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            let previous = std::mem::replace(&mut app.google_drive, settings);
            let disconnect = if let (None, Some(old)) = (&app.google_drive, &previous) {
                let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
                let tx = db.conn().unchecked_transaction().map_err(|error| vault_error(error.into()))?;
                sync::disconnect_location(&tx, &old.location, false).map_err(vault_error)?;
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
        AgentRequest::SyncCheckCompatibility { location, head, remote_ovb, remote_file, current } => {
            if compatibility_settings(vault)?.sync_location() != Some(location.as_str()) {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let vmk = vault.vmk.as_ref().ok_or(AgentError::Locked)?;
            compatibility_policy(&location)?;
            let bytes = decode_input(vault,(!remote_ovb.is_empty()).then_some(remote_ovb),remote_file)?
                .ok_or_else(||AgentError::Vault("sync.errors.format".into()))?;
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
            s3_etag,
            version_token,
            download_only,
            legacy_head,
            head,
            remote_ovb,
            remote_file,
            strategy,
            remote_password,
        } => {
            vault.sync_plan = None;
            vault.prepared_backup=None;
            vault.s3_receipt=None;
            if credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?.aws_s3.is_some_and(|s|s.location!=location) {
                return Err(AgentError::Vault("sync.errors.configuration".into()));
            }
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
            let revision_channel=credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?.revision_cloud;
            if revision_channel.as_ref().is_some_and(|c|c.location!=location){return Err(AgentError::Vault("sync.errors.configuration".into()));}
            if let Some(head) = &head {
                // 上传成功但确认响应丢失时，重读相同已签名入口后恢复本地进度。
                if strategy.is_none() {
                    if credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?
                        .verified_object_location()==Some(location.as_str()) {
                        if sync::s3_pending(db.conn(), &location).map_err(vault_error)?.is_some_and(|p|p.0==*head) {
                            return Err(AgentError::Vault("sync.s3.confirmPending".into()));
                        }
                    } else if revision_channel.is_none() { sync::acknowledge_observed(db.conn(), &config, &location, head).map_err(vault_error)?; }
                }
            }
            let bytes = decode_input(vault,remote_ovb,remote_file)?;
            let password = Zeroizing::new(remote_password);
            let idle_preview = crate::sync_idle::preview_version(vault, &location, version_token);
            let mut plan = sync::prepare_owned(
                db.conn(),
                &config,
                vault.vmk.as_ref().ok_or(AgentError::Locked)?,
                &location,
                head,
                bytes,
                strategy.as_deref(),
                &password,
            )
            .map_err(vault_error)?;
            plan.s3_preview_etag = s3_etag.filter(|e|crate::s3_proof::strong_etag(e));
            plan.download_only = download_only;
            plan.idle_preview_version = idle_preview;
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
            vault.prepared_backup=None;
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
        AgentRequest::SyncApply { plan_id, host_name, output_file } => {
            use crate::sync_backup_stage::{self as stage,Receipt};
            let split = backup_only || ticket.is_some();
            let before = split.then(||stage::stamp(vault,&plan_id,&host_name)).transpose()?;
            if !split { vault.prepared_backup=None; }
            if !backup_only {vault.verified_idle=None;}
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
            if manual && !(if backup_only {vault.sensitive_handoff_available()} else {vault.authorize_sensitive_operation()}) {
                return Err(AgentError::Protocol("auth_required".into()));
            }
            if let Some(stamp)=&before {
                let valid=vault.prepared_backup.as_ref().is_some_and(|r|
                    r.matches(stamp,ticket.as_deref()) && (!backup_only || r.still_on_disk(&vault.vault_dir)));
                if ticket.is_some() && !valid {return Err(stage::stale());}
                if backup_only && valid {return Ok(vault.prepared_backup.as_ref().ok_or_else(stage::stale)?.result());}
                if backup_only {vault.prepared_backup=None;}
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
            let cloud_conf=credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?;
            let rev_cloud=cloud_conf.revision_cloud;let aws=cloud_conf.aws_s3;
            if rev_cloud.as_ref().is_some_and(|c|c.location!=plan.location){return Err(AgentError::Vault("sync.errors.configuration".into()));}
            if aws.as_ref().is_some_and(|s|s.location!=plan.location) { return Err(AgentError::Vault("sync.errors.configuration".into())); }
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let original_versions=match before.as_ref() { Some(s)=>s.db_versions,
                None=>credpivot_core::checkpoint_versions(db.conn()).map_err(vault_error)? };
            // The first call verifies this full fingerprint. The second requires its unforgeable
            // matching native receipt and the same SQLite stamp; don't materialize the vault twice.
            let local_changed = if ticket.is_none() {
                sync::fingerprint_connection(db.conn()).map_err(|e|apply_error(e,"sync.errors.readLocal"))?
                    != plan.local_fingerprint
            } else { false };
            let current_config =
                credpivot_core::read_vault_json(&vault.vault_dir)
                    .map_err(|e| apply_error(e, "sync.errors.readLocal"))?;
            if local_changed || sync::control_hash(&current_config).map_err(vault_error)?
                    != plan.local_control_hash
            {
                crate::diagnostics::warn("sync_apply", "preview invalidated by local changes");
                return Err(AgentError::Vault("sync.errors.localChanged".into()));
            }
            if ticket.is_none() && (!plan.s3_preflight_ready || plan.download_only) {
                plan.finish().map_err(|e|apply_error(e, "sync.errors.previewValidation"))?;
            }
            // Even without an upload, applying an old preview changes the local vault or its sync baseline.
            if (aws.is_some()||rev_cloud.is_some()) && (plan.download_only||plan.no_upload) {
                if let Some(head)=&plan.remote_head {
                    let tag=plan.s3_preview_etag.as_deref().filter(|s|crate::s3_proof::strong_etag(s))
                        .ok_or_else(||AgentError::Vault("sync.errors.previewExpired".into()))?;
                    let verifies=|r:&crate::s3_proof::Receipt|r.authorizes(crate::s3_proof::Purpose::Current,
                        &plan.id,&plan.location,head,Some(tag),db.vault_id());
                    let verified=if backup_only {vault.s3_receipt.as_ref().is_some_and(verifies)}
                        else {vault.s3_receipt.take().as_ref().is_some_and(verifies)};
                    if !verified {return Err(AgentError::Vault("sync.errors.previewExpired".into()));}
                }
            }
            // The receipt is created only by the independent, session-bound Rust HTTPS reader.
            if !plan.no_upload && plan.preserve_previous && plan.remote_head.is_some() {
                if aws.is_some()||rev_cloud.is_some() {
                    let old=plan.remote_head.as_ref().ok_or(AgentError::Locked)?;
                    if !vault.s3_receipt.as_ref().is_some_and(|p|p.authorizes(crate::s3_proof::Purpose::Archive,
                        &plan.id, &plan.location, old, plan.s3_preview_etag.as_deref(), db.vault_id())) {
                        return Err(AgentError::Vault("sync.s3.protectedHead".into()));
                    }
                    plan.s3_protected_parent=Some(old.mac.clone());
                }
            }
            if (aws.is_some()||rev_cloud.is_some()) && plan.no_upload && sync::s3_pending(db.conn(),&plan.location).map_err(vault_error)?.is_some() {
                return Err(AgentError::Vault("sync.s3.confirmPending".into()));
            }
            let switches = sync::control_hash(&plan.target_config).map_err(vault_error)?
                != sync::control_hash(&current_config).map_err(vault_error)?;
            let changes = plan.changes_local();
            let idle = plan.no_upload && !changes && !switches;
            let required = !idle && (plan.initial || plan.lineage_confirmation_required || changes || switches);
            let ordinary=common_point(plan,switches,changes);
            let mut protect=|sample| protect_local(&vault.vault_dir,vault.vmk.as_ref().ok_or(AgentError::Locked)?,db,
                &mut vault.latest_checkpoint,vault.rehearsal_epoch.load(std::sync::atomic::Ordering::Acquire),
                original_versions,&plan.local_control_hash,ordinary,sample);
            if backup_only {
                let backup = if required {
                    Some(protect(backup_sample)?)
                } else {None};
                let mut stamp=before.ok_or_else(stage::stale)?;
                if let Some(v)=backup.as_ref().and_then(|b|b.native_versions()){stamp.db_versions=v;}
                if stage::stamp(vault,&plan_id,&host_name)?!=stamp {return Err(stage::stale());}
                let receipt=Receipt::new(stamp,backup);
                let response=receipt.result();
                vault.prepared_backup=Some(receipt);
                return Ok(response); // no store_current, apply, publication or ACK in this call
            }
            let from_receipt = if ticket.is_some() {
                let prepared = vault.prepared_backup.take().ok_or_else(stage::stale)?;
                if prepared.backup.is_some()!=required {return Err(stage::stale());}
                prepared.backup
            } else {None};
            let mut versions=before.as_ref().map(|stamp|stamp.db_versions);
            if idle {
                let plan = vault.sync_plan.as_ref().ok_or(AgentError::Locked)?;
                let result = if plan.idle_preview_version.is_some() {
                    crate::sync_idle::store(vault, plan, original_versions)
                } else {
                    sync::store_current_guarded(db.conn(), plan, versions).map(|()| false)
                };
                let verified = result.map_err(|e| apply_error(e, "sync.errors.applyLocal"))?;
                vault.sync_plan = None;
                return Ok(json!({"no_upload":true,"changed":false,"verified_idle":verified}));
            }
            #[cfg(not(target_os = "android"))]
            let git_identity_changes = plan.changed_git_commit_identities()
                .map_err(|error| apply_error(error, "sync.errors.previewValidation"))?;
            #[cfg(not(target_os = "android"))]
            let git_ssh_rules_changed = changes && !switches && plan.changes_git_ssh_rules()
                .map_err(|error| apply_error(error, "sync.errors.previewValidation"))?;
            let backup = if !required || ticket.is_some() {from_receipt} else {
                Some(protect(backup_sample)?)
            };
            let native_versions=backup.as_ref().and_then(|b|b.native_versions());
            if let Some(v)=native_versions {versions=Some(v);}
            let backup_path=backup.as_ref().map(|b|b.path());
            let backup_usage=backup.as_ref().and_then(|b|b.usage());
            let backup_kind=backup.as_ref().map(|b|b.kind());
            if backup.is_some() && backup_usage.is_none_or(|u| u.cleanup_pending) {
                crate::diagnostics::warn("sync_apply", "local backup retention pending");
            }
            let (head, archive) = if plan.no_upload && !switches {
                (None,Vec::new())
            } else {
                let (head,archive)=plan.archive().map_err(|e| apply_error(e,"sync.errors.archive"))?;
                (Some(head),archive)
            };
            let output_needed=!plan.no_upload;
            let source_vault=vault.vault_dir.clone();
            let archive_bytes=archive.len();
            if output_needed {
                if let Some(file)=&output_file { crate::cloud_scratch::write_sync(vault,file,&archive)?; }
            }
            // File output no longer needs its in-memory ciphertext during the local transaction.
            // Vault switches still require the archive to construct their separate recovery target.
            let archive=if output_needed && output_file.is_some() && !switches {drop(archive);Vec::new()} else {archive};
            if let Some(stamp)=&before {
                if stage::stamp(vault,&plan_id,&host_name)?!=*stamp ||
                    !stage::saved_ok(&vault.vault_dir,backup.as_ref()) {return Err(stage::stale());}
            } else if native_versions.is_some() && !stage::saved_ok(&vault.vault_dir,backup.as_ref()) {
                return Err(stage::stale());
            }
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
                    if plan.no_upload {sync::store_current(next_db.conn(),&plan)}
                    else {sync::store_applied(next_db.conn(),&plan,head.as_ref().ok_or_else(|| AgentError::Vault("sync.errors.archive".into()))?)}
                        .map_err(vault_error)?;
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
                    {
                        // Keep external SQLite writers out between the final check and active-pointer switch.
                        let _barrier=if let Some(v)=versions {Some(sync::guarded_write(
                            vault.db.as_ref().ok_or(AgentError::Locked)?.conn(),Some(v)).map_err(vault_error)?)} else {None};
                        crate::paths::persist_active_vault_dir(&next)
                            .map_err(|_| AgentError::Vault("sync.errors.switchVault".into()))?;
                    }
                    vault.db = Some(next_db);
                    vault.vault_dir = next;
                    vault.vmk = Some(Zeroizing::new(*plan.target_vmk));
                    local_applied = true;
                    // prepare 已验证将要采用的远端主密码，不能沿用旧保险库的验证时间。
                    vault.record_master_verification()?;
                } else if changes {
                    let apply = || {
                        let conn=vault.db.as_ref().ok_or(AgentError::Locked)?.conn();
                        if plan.no_upload {sync::apply_current_guarded(conn,&plan,versions)}
                        else {sync::apply_plan_guarded(conn,&plan,head.as_ref().ok_or_else(|| AgentError::Vault("sync.errors.archive".into()))?,versions)}
                            .map_err(|e| apply_error(e,"sync.errors.applyLocal"))
                    };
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
                    let conn=vault.db.as_ref().ok_or(AgentError::Locked)?.conn();
                    if plan.no_upload {sync::store_current_guarded(conn,&plan,versions)}
                    else {sync::store_pending_guarded(conn,&plan,head.as_ref().ok_or_else(|| AgentError::Vault("sync.errors.archive".into()))?,versions)}
                        .map_err(|e| apply_error(e,"sync.errors.applyLocal"))?;
                }
                if switches && output_needed {
                    if let Some(file)=&output_file { crate::cloud_scratch::rebind_sync(vault,file,&source_vault)?; }
                }
                if changes || switches {
                    vault.passkey_requests.clear();
                    vault.data_revision = Uuid::new_v4().to_string();
                    vault.sync_ssh_from_db()?;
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
                    json!({"no_upload":true,"changed":changes || switches,"backup_path":backup_path,"backup_usage":backup_usage,"backup_kind":backup_kind,"vault_switched":switches,
                        "git_identity_update_pending":git_identity_update_pending}),
                )
            } else {
                let mut result=json!({"head":head,"changed":changes || switches,"backup_path":backup_path,"backup_usage":backup_usage,"backup_kind":backup_kind,"vault_switched":switches,
                    "git_identity_update_pending":git_identity_update_pending});
                if let Some(file)=output_file { result["ovb_file"]=json!(file); result["ovb_bytes"]=json!(archive_bytes); }
                else { result["ovb"]=json!(STANDARD.encode(archive)); }
                Ok(result)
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
            let mut protected_parent=None;
            if credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?
                .verified_object_location()==Some(location.as_str()) && preserve_previous {
                let (_,base,marker)=sync::s3_pending(conn,&location).map_err(vault_error)?.ok_or(AgentError::Locked)?;
                if let Some(base)=base {
                    if marker.as_deref()!=Some(&base.mac) {return Err(AgentError::Vault("sync.s3.protectedPending".into()));}
                    protected_parent=marker;
                }
            }
            Ok(json!({"authorized":true,"preserve_previous":preserve_previous,"s3_protected_parent":protected_parent}))
        }
        AgentRequest::SyncAcknowledge { location, head } => {
            if credpivot_core::read_app_settings().map_err(|_|AgentError::Vault("sync.errors.settingsRead".into()))?
                .verified_object_location()==Some(location.as_str()) && !vault.s3_receipt.as_ref().is_some_and(|p|
                    vault.db.as_ref().is_some_and(|db|p.authorizes(crate::s3_proof::Purpose::Published,
                        &head.revision,&location,&head,None,db.vault_id()))) {
                return Err(AgentError::Vault("sync.s3.confirmPending".into()));
            }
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
