use crate::bitwarden_import::{import_bitwarden_json_in_partition, ImportReport};
use crate::error::Result;
use crate::local_db::open_database_with_id;
use crate::repo::{
    count_login_credentials, get_login_secret, insert_login_credential, list_login_by_origin,
    LoginCredentialRecord, LoginCredentialSummary,
};
use crate::backup_status::{read_backup_status, BackupVerificationStatus};
use crate::credential_groups::{
    create_credential_group, delete_credential_group, list_credential_groups, set_item_group,
    CredentialGroupRow,
};
use crate::repo_m2::{
    ensure_default_ssh_key, insert_login_extended, insert_recovery_codes, list_logins,
    list_recovery_codes, load_default_ssh_key, load_ssh_key_by_id, security_summary, trash_item,
    totp_reveal_for_id,
    totp_code_for_id, update_recovery_codes,
    generate_ssh_key,
    insert_totp_row, list_ssh_keys, list_totp_credentials, LoginListRow, RecoveryCodeRow,
    SecuritySummary, SshKeyListRow, SshKeyRecord, TotpListRow, TotpRevealRow,
};
use crate::server_profiles::{
    insert_server_profile, list_server_profiles, update_server_profile, ServerProfileRow,
};
use crate::restore_point::{
    create_restore_point_for_risky_op, create_restore_point_if_due, mark_restore_dirty,
};
use std::path::Path;
use rusqlite::Connection;
use uuid::Uuid;

/// 已解锁工作库连接（M2）。
pub struct VaultDatabase {
    conn: Connection,
    // SQLite data_version is comparable only on the same open connection.
    instance_id: Uuid,
    vault_id: Uuid,
    sync_file_id: Option<(u64, u64)>,
}

impl std::fmt::Debug for VaultDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultDatabase")
    }
}

impl VaultDatabase {
    pub fn open(vault_dir: &Path, vmk: &[u8; 32]) -> Result<Self> {
        let before = Self::file_id(vault_dir);
        let (conn, vault_id) = open_database_with_id(vault_dir, vmk)?;
        let sync_file_id = before.filter(|id| Self::file_id(vault_dir) == Some(*id));
        Ok(Self { conn, vault_id, instance_id: Uuid::new_v4(), sync_file_id })
    }

    #[cfg(unix)]
    fn file_id(vault_dir: &Path) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(vault_dir.join(crate::DB_FILENAME)).ok()?;
        metadata.is_file().then(|| (metadata.dev(), metadata.ino()))
    }

    #[cfg(not(unix))]
    fn file_id(_: &Path) -> Option<(u64, u64)> { None }

    /// Current file identity must still refer to this connection's database.
    pub fn sync_file_id(&self, vault_dir: &Path) -> Option<(u64, u64)> {
        self.sync_file_id.filter(|id| Self::file_id(vault_dir) == Some(*id))
    }

    pub fn connection_id(&self) -> Uuid { self.instance_id }

    pub fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    pub fn insert_login(&self, origin: &str, username: &str, password: &str) -> Result<LoginCredentialRecord> {
        let rec = insert_login_credential(&self.conn, origin, username, password)?;
        mark_restore_dirty(&self.conn)?;
        Ok(rec)
    }

    pub fn insert_login_full(
        &self,
        origin: &str,
        username: &str,
        password: &str,
        display_name: &str,
        connection_host: &str,
        linked_totp_id: Option<&str>,
        group_id: Option<&str>,
        website_rules: Option<&[crate::UriRule]>,
        linked_mfa_ids: Option<&[String]>,
        password_active_since_ms: Option<i64>,
    ) -> Result<LoginListRow> {
        let row = insert_login_extended(
            &self.conn,
            origin,
            username,
            password,
            display_name,
            connection_host,
            linked_totp_id,
            group_id,
            website_rules,
            linked_mfa_ids,
            password_active_since_ms,
        )?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn list_by_origin(&self, origin: &str) -> Result<Vec<LoginCredentialSummary>> {
        list_login_by_origin(&self.conn, origin)
    }

    pub fn get_login(&self, credential_id: &str) -> Result<LoginCredentialRecord> {
        get_login_secret(&self.conn, credential_id)
    }

    /// Association-table metadata only; never read the account password to choose an MFA.
    pub fn login_mfa_ids(&self, credential_id: &str) -> Result<Vec<String>> {
        let row = crate::repo_m2::get_login_row(&self.conn, credential_id)?;
        crate::associations::mfa_credential_ids(&self.conn, &row.item_id)
    }

    pub fn login_count(&self) -> Result<u64> {
        count_login_credentials(&self.conn)
    }

    pub fn list_logins(&self, query: Option<&str>, limit: u32) -> Result<Vec<LoginListRow>> {
        list_logins(&self.conn, query, limit)
    }

    pub fn list_logins_page(&self, query: Option<&str>, limit: u32, offset: u32) -> Result<Vec<LoginListRow>> {
        crate::repo_m2::list_logins_page(&self.conn, query, limit, offset)
    }

    pub fn login_summary(&self, credential_id: &str) -> Result<LoginListRow> {
        crate::repo_m2::get_login_row(&self.conn, credential_id)
    }

    pub fn update_login(
        &self,
        credential_id: &str,
        expected_revision: &str,
        origin: &str,
        username: &str,
        display_name: &str,
        connection_host: &str,
        linked_totp_id: Option<&str>,
        group_id: Option<&str>,
        new_password: Option<&str>,
        website_rules: Option<&[crate::UriRule]>,
    ) -> Result<LoginListRow> {
        self.update_login_with_mfa(credential_id,expected_revision,origin,username,display_name,connection_host,linked_totp_id,group_id,new_password,website_rules,None,None,None,None)
    }

    pub fn update_login_with_mfa(
        &self,
        credential_id: &str,
        expected_revision: &str,
        origin: &str,
        username: &str,
        display_name: &str,
        connection_host: &str,
        linked_totp_id: Option<&str>,
        group_id: Option<&str>,
        new_password: Option<&str>,
        website_rules: Option<&[crate::UriRule]>,
        linked_mfa_ids: Option<&[String]>,
        linked_ssh_key_ids: Option<&[String]>,
        linked_passkey_ids: Option<&[String]>,
        website_matching_enabled: Option<bool>,
    ) -> Result<LoginListRow> {
        let row = crate::repo_m2::update_login_with_mfa(
            &self.conn,
            credential_id,
            expected_revision,
            origin,
            username,
            display_name,
            connection_host,
            linked_totp_id,
            group_id,
            new_password,
            website_rules,
            linked_mfa_ids,
            linked_ssh_key_ids,
            linked_passkey_ids,
            website_matching_enabled,
        )?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn trash_item(&self, item_id: &str) -> Result<()> {
        trash_item(&self.conn, item_id)
    }

    pub fn security_summary(&self) -> Result<SecuritySummary> {
        security_summary(&self.conn)
    }

    pub fn import_bitwarden(
        &self,
        vault_dir: &Path,
        vmk: &[u8; 32],
        json: &str,
    ) -> Result<ImportReport> {
        self.import_bitwarden_in_partition(vault_dir, vmk, json, crate::partitions::PERSONAL)
    }

    pub fn import_bitwarden_in_partition(&self, vault_dir: &Path, vmk: &[u8; 32], json: &str, partition: &str) -> Result<ImportReport> {
        crate::partitions::require(&self.conn, partition)?;
        create_restore_point_for_risky_op(vault_dir, vmk, &self.conn)?;
        let report = import_bitwarden_json_in_partition(&self.conn, json, partition)?;
        if report.imported > 0 {
            mark_restore_dirty(&self.conn)?;
        }
        Ok(report)
    }

    pub fn list_recovery_codes(&self) -> Result<Vec<RecoveryCodeRow>> {
        list_recovery_codes(&self.conn)
    }

    pub fn add_recovery_codes(&self, service_name: &str, codes: &[String]) -> Result<RecoveryCodeRow> {
        let row = insert_recovery_codes(&self.conn, service_name, codes)?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn update_recovery_codes(
        &self,
        id: &str,
        expected_revision: &str,
        service_name: &str,
        codes: &[String],
    ) -> Result<RecoveryCodeRow> {
        let row = update_recovery_codes(&self.conn, id, expected_revision, service_name, codes)?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn backup_status(&self) -> Result<BackupVerificationStatus> {
        read_backup_status(&self.conn)
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn ensure_default_ssh(&self) -> Result<SshKeyRecord> {
        ensure_default_ssh_key(&self.conn)
    }

    pub fn default_ssh(&self) -> Result<Option<SshKeyRecord>> {
        load_default_ssh_key(&self.conn)
    }

    pub fn load_ssh_key(&self, key_id: &str) -> Result<SshKeyRecord> {
        load_ssh_key_by_id(&self.conn, key_id)
    }

    pub fn list_totp(&self) -> Result<Vec<TotpListRow>> {
        list_totp_credentials(&self.conn)
    }

    pub fn add_totp(
        &self,
        issuer: &str,
        account: &str,
        secret_base32: &str,
        group_id: Option<&str>,
    ) -> Result<TotpListRow> {
        let row = insert_totp_row(&self.conn, issuer, account, secret_base32, group_id)?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn add_totp_with_rules(&self, issuer:&str, account:&str, secret:&str, group_id:Option<&str>, rules:&[crate::UriRule]) -> Result<TotpListRow> {
        let id = crate::repo_m2::insert_totp_with_rules(&self.conn,issuer,account,secret,group_id,rules)?;
        mark_restore_dirty(&self.conn)?;
        list_totp_credentials(&self.conn)?.into_iter().find(|r|r.id==id).ok_or_else(||crate::CoreError::format("MFA 创建后未找到"))
    }

    pub fn totp_reveal(&self, totp_id: &str) -> Result<TotpRevealRow> {
        totp_reveal_for_id(&self.conn, totp_id)
    }

    pub fn list_credential_groups(&self, scope: &str) -> Result<Vec<CredentialGroupRow>> {
        list_credential_groups(&self.conn, scope)
    }

    pub fn create_credential_group(&self, scope: &str, name: &str) -> Result<CredentialGroupRow> {
        let row = create_credential_group(&self.conn, scope, name)?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn delete_credential_group(&self, id: &str) -> Result<()> {
        delete_credential_group(&self.conn, id)?;
        mark_restore_dirty(&self.conn)?;
        Ok(())
    }

    pub fn set_item_group(&self, item_id: &str, group_id: Option<&str>) -> Result<()> {
        set_item_group(&self.conn, item_id, group_id)?;
        mark_restore_dirty(&self.conn)?;
        Ok(())
    }

    pub fn list_server_profiles(&self) -> Result<Vec<ServerProfileRow>> {
        list_server_profiles(&self.conn)
    }

    pub fn create_server_profile(
        &self,
        label: &str,
        host: &str,
        port: u16,
        manual_username: &str,
        linked_login_id: Option<&str>,
        linked_totp_id: Option<&str>,
        linked_ssh_key_id: Option<&str>,
        group_id: Option<&str>,
    ) -> Result<ServerProfileRow> {
        let row = insert_server_profile(
            &self.conn,
            label,
            host,
            port,
            manual_username,
            linked_login_id,
            linked_totp_id,
            linked_ssh_key_id,
            group_id,
            None,
        )?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn update_server_profile(
        &self,
        id: &str,
        expected_revision: &str,
        label: &str,
        host: &str,
        port: u16,
        manual_username: &str,
        linked_login_id: Option<&str>,
        linked_totp_id: Option<&str>,
        linked_ssh_key_id: Option<&str>,
        group_id: Option<&str>,
        manual_secret: Option<&str>,
    ) -> Result<ServerProfileRow> {
        let row = update_server_profile(
            &self.conn,
            id,
            expected_revision,
            label,
            host,
            port,
            manual_username,
            linked_login_id,
            linked_totp_id,
            linked_ssh_key_id,
            group_id,
            manual_secret,
        )?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn list_ssh(&self) -> Result<Vec<SshKeyListRow>> {
        list_ssh_keys(&self.conn)
    }

    pub fn generate_ssh(
        &self,
        label: &str,
        set_default: bool,
        group_id: Option<&str>,
    ) -> Result<SshKeyListRow> {
        let row = generate_ssh_key(&self.conn, label, set_default, group_id)?;
        mark_restore_dirty(&self.conn)?;
        Ok(row)
    }

    pub fn totp_code(&self, totp_id: &str) -> Result<String> {
        totp_code_for_id(&self.conn, totp_id)
    }

    pub fn try_restore_point_if_due(
        &self,
        vault_dir: &Path,
        vmk: &[u8; 32],
    ) -> Result<Option<std::path::PathBuf>> {
        create_restore_point_if_due(vault_dir, vmk, &self.conn)
    }
}
