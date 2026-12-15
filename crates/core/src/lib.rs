mod atomic_config;
mod app_settings;
pub mod settings_sync;
pub mod sync_policy;
mod backup_status;
mod canonical_json;
mod cpvc1;
mod crypto;
mod error;
mod key_slot;
mod limits;
mod local_db;
mod schema;
mod bitwarden_import;
mod google_import;
mod credential_groups;
mod login_duplicates;
pub mod partitions;
mod repo;
mod repo_m2;
mod server_profiles;
mod restore_point;
mod totp;
mod ovb1;
mod password_change;
pub mod passkey;
mod recovery_key;
mod snapshot;
pub mod sync;
pub mod sync_revision;
pub mod s3_settings;
mod sync_backup_retention;
mod vault_db;
mod vault_init;
mod vault_pipeline;

#[cfg(test)]
mod sensitive_debug_tests;

pub use atomic_config::{
    read_vault_json, recover_pending_next, write_file_atomic, write_vault_json_atomic,
};
pub use app_settings::{app_data_dir, app_settings_path, backup_app_settings, effective_app_settings, read_app_settings, read_app_settings_at, write_app_settings, AppSettings, MACOS_DEBUG_BUILD};
pub use backup_status::{
    mark_local_restore_verified, mark_ovb_decrypt_verified, mark_ovb_export_verified,
    mark_recovery_key_verified, read_backup_status, BackupVerificationStatus,
};
pub use cpvc1::{parse_config, serialize_config, CpvcConfig, FORMAT_MAJOR, MAGIC};
pub use crypto::{derive_sqlcipher_key, VMK_LEN};
pub use error::{CoreError, Result};
pub use key_slot::{KeySlot, SlotType};
pub use limits::MAX_OVB_FILE_BYTES;
pub use ovb1::{build_ovb_file, decrypt_snapshot, parse_ovb_file, parse_ovb_header, parse_ovb_with_aad, read_ovb_file, read_ovb_handle, OvbHeader};
pub use password_change::change_master_password;
pub use recovery_key::{format_display, generate as generate_recovery_key, parse_display as parse_recovery_display};
pub use local_db::{open_database, sqlcipher_sidecar_paths, verify_database, verify_restore_point_database, DB_FILENAME, SQLCIPHER_M1_LABEL};
pub use schema::{initialize_schema, validate_schema_version, SCHEMA_USER_VERSION};
pub use bitwarden_import::{import_bitwarden_json, ImportReport};
pub use repo::{
    count_login_credentials, get_login_secret, insert_login_credential, list_login_by_origin,
    LoginCredentialRecord, LoginCredentialSummary,
};
pub use repo_m2::{
    ensure_default_ssh_key, insert_recovery_codes, list_logins, list_recovery_codes,
    load_default_ssh_key, security_summary, trash_item, totp_secret_for_id,
    update_login_credential, update_recovery_codes, generate_ssh_key, insert_ssh_key, insert_totp,
    insert_totp_row,     format_ssh_ed25519_openssh, list_ssh_keys, list_totp_credentials, LoginListRow, RecoveryCodeRow,
    SecuritySummary, SshKeyListRow, SshKeyRecord, TotpListRow, TotpRevealRow,
};
pub use restore_point::{
    checkpoint_versions, create_verified_point, CapturedPoint, PRE_SYNC_MARKER,
    create_restore_point, create_restore_point_for_risky_op, create_restore_point_if_due,
    list_restore_points, mark_restore_dirty, retry_restore_point_pruning, should_create_restore_point, RestorePointInfo,
    MAX_RESTORE_POINTS, RESTORE_POINTS_DIR,
};
pub use credential_groups::{
    create_credential_group, delete_credential_group, list_credential_groups,
    rename_credential_group, set_item_group, CredentialGroupRow,
};
pub use credential_groups::create_credential_group_in_partition;
#[cfg(target_os = "android")]
pub use repo_m2::save_system_login;
pub use repo_m2::{list_logins_page_in_partition, insert_login_extended_in_partition, insert_ssh_key_in_partition,
    insert_browser_totp,
    generate_ssh_key_in_partition, generate_ssh_key_with_options_in_partition, insert_totp_with_rules_in_partition, insert_recovery_codes_in_partition};
pub use server_profiles::{connection_auth, insert_server_profile_in_partition};
pub use server_profiles::{
    insert_server_profile, list_server_profiles, update_server_profile, ServerProfileRow,
};
pub use totp::{build_otpauth_uri, normalize_totp_secret_for_storage, totp_code_now};
pub use snapshot::{SNAPSHOT_FORMAT, SNAPSHOT_VERSION};
pub use vault_db::VaultDatabase;
pub use vault_init::{create_vault_config, validate_new_master_password, NewVaultMaterial};
pub use vault_pipeline::{
    bootstrap_app_vault_dir, bootstrap_vault_dir, change_master_password_in_dir, clone_vault_to_empty_dir,
    copy_vault_for_migration, ensure_empty_target, export_ovb_from_dir, recover_ovb_to_dir, recover_ovb_to_dir_checked,
    recover_restore_point_to_dir,
    seal_ovb_settings, open_ovb_settings,
    security_rebuild_in_dir, reset_recovery_key_in_dir, RecoveryUnlock,
};

mod associations;
pub use associations::replace_account_ssh_keys;
mod credential_management;
mod website_rules;
pub use website_rules::{browser_mfa_accounts, browser_mfa_allowed, browser_mfa_candidates, mfa_matches_origin, credential_matches_origin, credential_website_rules};
pub use credential_management::UriRule;
pub use credential_management::update_login_password_in_partition;
pub use credential_management::{VaultAction, manage_credentials, export_logical_json, update_login_from_browser, browser_password_check, credential_origins, browser_login_candidates, record_credential_use};
mod ssh_transfer;
pub mod ssh_git;

mod logical_transfer;
pub use logical_transfer::import_logical_json_to_dir;
