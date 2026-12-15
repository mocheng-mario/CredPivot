use credpivot_core::{
    bootstrap_vault_dir, browser_mfa_allowed, credential_matches_origin, credential_website_rules,
    insert_totp, manage_credentials, UriRule, VaultAction, VaultDatabase,
};
use serde_json::json;
use tempfile::tempdir;

fn rule(id: &str, uri: &str, mode: &str) -> UriRule {
    UriRule { id: id.into(), uri: uri.into(), match_mode: mode.into() }
}

fn save_rules(db: &VaultDatabase, credential: &str, rules: &[UriRule]) -> credpivot_core::Result<()> {
    let row = db.login_summary(credential)?;
    db.update_login(
        credential, &row.current_revision, &row.origin, &row.username, &row.display_name,
        &row.connection_host, row.linked_totp_id.as_deref(), row.group_id.as_deref(), None, Some(rules),
    )?;
    Ok(())
}

#[test]
fn explicit_empty_uri_never_rule_blocks_legacy_origin_after_reopen() {
    let dir = tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "pause-fixture").unwrap();
    let db = VaultDatabase::open(dir.path(), &*material.vmk).unwrap();
    let login = db.insert_login("https://legacy.invalid", "fixture", "fixture-password").unwrap();
    assert!(credential_matches_origin(db.conn(), &login.id, "https://legacy.invalid").unwrap());
    save_rules(&db, &login.id, &[rule("paused", "", "never")]).unwrap();
    drop(db);

    let db = VaultDatabase::open(dir.path(), &*material.vmk).unwrap();
    assert_eq!(db.login_summary(&login.id).unwrap().origin, "https://legacy.invalid");
    assert_eq!(db.get_login(&login.id).unwrap().password, "fixture-password");
    let stored = credential_website_rules(db.conn(), &login.id).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].match_mode, "never");
    assert_eq!(stored[0].uri, "");
    assert!(!credential_matches_origin(db.conn(), &login.id, "https://legacy.invalid").unwrap());
    assert!(!credential_matches_origin(db.conn(), &login.id, "https://elsewhere.invalid").unwrap());

    // 新账号也不需要伪造一个网站才能明确停用。
    let new = db.insert_login_full("", "fixture", "fixture-password", "No website", "",
        None, None, Some(&[rule("new", "", "never")]), None, None).unwrap();
    assert!(!credential_matches_origin(db.conn(), &new.id, "https://legacy.invalid").unwrap());
}

#[test]
fn paused_modes_round_trip_without_losing_rules_and_restore_one_at_a_time() {
    let dir = tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "pause-fixture").unwrap();
    let db = VaultDatabase::open(dir.path(), &*material.vmk).unwrap();
    let active = vec![
        rule("exact", "https://example.invalid/path", "exact_origin"),
        rule("wild", "https://*.wild.invalid", "wildcard"),
        rule("regex", r"^https://regex\.invalid$", "regex"),
        rule("legacy", "legacy.invalid", "bitwarden_default"),
        rule("imported", "opaque-original", "unsupported_import"),
    ];
    let targets = ["https://example.invalid", "https://sub.wild.invalid", "https://regex.invalid", "https://legacy.invalid"];
    let login = db.insert_login_full(&active[0].uri, "fixture", "fixture-password", "fixture", "",
        None, None, Some(&active), None, None).unwrap();
    let unaffected = db.insert_login("https://example.invalid", "other", "other-fixture").unwrap();
    for target in targets { assert!(credential_matches_origin(db.conn(), &login.id, target).unwrap()); }

    let mut paused = active.clone();
    for rule in paused.iter_mut().take(4) { rule.match_mode = format!("inactive_{}", rule.match_mode); }
    save_rules(&db, &login.id, &paused).unwrap();
    drop(db);
    let db = VaultDatabase::open(dir.path(), &*material.vmk).unwrap();
    let mut stored = credential_website_rules(db.conn(), &login.id).unwrap();
    assert_eq!(json!(stored), json!(paused));
    for target in targets { assert!(!credential_matches_origin(db.conn(), &login.id, target).unwrap()); }
    assert!(credential_matches_origin(db.conn(), &unaffected.id, targets[0]).unwrap());
    assert_eq!(db.get_login(&login.id).unwrap().password, "fixture-password");

    stored[2].match_mode = "regex".into();
    save_rules(&db, &login.id, &stored).unwrap();
    for (index, target) in targets.iter().enumerate() {
        assert_eq!(credential_matches_origin(db.conn(), &login.id, target).unwrap(), index == 2);
    }
    assert_eq!(json!(credential_website_rules(db.conn(), &login.id).unwrap()), json!(stored));
}

#[test]
fn invalid_original_rule_cannot_be_reactivated_or_partially_saved() {
    let dir = tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "pause-fixture").unwrap();
    let db = VaultDatabase::open(dir.path(), &*material.vmk).unwrap();
    let login = db.insert_login("https://legacy.invalid", "fixture", "fixture-password").unwrap();
    let paused = [rule("invalid", "[", "inactive_regex")];
    save_rules(&db, &login.id, &paused).unwrap();
    let revision = db.login_summary(&login.id).unwrap().current_revision;
    assert!(save_rules(&db, &login.id, &[rule("invalid", "[", "regex")]).is_err());
    assert_eq!(db.login_summary(&login.id).unwrap().current_revision, revision);
    assert_eq!(json!(credential_website_rules(db.conn(), &login.id).unwrap()), json!(paused));
    assert!(!credential_matches_origin(db.conn(), &login.id, "https://legacy.invalid").unwrap());
}

fn save_mfa_rules(db: &VaultDatabase, id: &str, rules: Vec<UriRule>) {
    let revision: String = db.conn().query_row(
        "SELECT current_revision FROM totp_credentials WHERE id=?1", [id], |row| row.get(0),
    ).unwrap();
    manage_credentials(db.conn(), VaultAction::TotpUpdate {
        id: id.into(), expected_revision: revision, issuer: "fixture".into(), account: "fixture".into(),
        secret: "JBSWY3DPEHPK3PXP".into(), website_rules: Some(rules), website_matching_enabled: None, resolve_pending_rules: false, group_id: None,
    }).unwrap();
}

#[test]
fn pausing_linked_mfa_never_turns_empty_filtered_rules_into_unrestricted_access() {
    let dir = tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "pause-fixture").unwrap();
    let db = VaultDatabase::open(dir.path(), &*material.vmk).unwrap();
    let mfa = insert_totp(db.conn(), "fixture", "fixture", "JBSWY3DPEHPK3PXP", None).unwrap();
    let other = insert_totp(db.conn(), "other", "fixture", "JBSWY3DPEHPK3PXP", None).unwrap();
    let linked = vec![mfa.clone(), other.clone()];
    let login = db.insert_login_full("https://example.invalid", "fixture", "fixture-password", "fixture", "",
        None, None, None, Some(&linked), None).unwrap();
    let allowed = |id: &str, origin: &str| browser_mfa_allowed(db.conn(), origin, Some(&login.id), id, None).unwrap();
    assert!(allowed(&mfa, "https://example.invalid"));

    for disabled in [rule("none", "", "never"), rule("specific", "https://example.invalid", "inactive_exact_origin")] {
        save_mfa_rules(&db, &mfa, vec![disabled]);
        assert!(!allowed(&mfa, "https://example.invalid"));
        assert!(!allowed(&mfa, "https://elsewhere.invalid"));
        assert!(allowed(&other, "https://example.invalid"));
        let mut remaining = db.login_mfa_ids(&login.id).unwrap();
        let mut expected = linked.clone();
        remaining.sort(); expected.sort();
        assert_eq!(remaining, expected);
        assert!(credential_matches_origin(db.conn(), &login.id, "https://example.invalid").unwrap());
    }
    save_mfa_rules(&db, &mfa, vec![rule("specific", "https://example.invalid", "exact_origin")]);
    assert!(allowed(&mfa, "https://example.invalid"));
    assert!(!allowed(&mfa, "https://elsewhere.invalid"));
}
