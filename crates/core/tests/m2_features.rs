use credpivot_core::{
    bootstrap_vault_dir, import_bitwarden_json, manage_credentials, open_database,
    update_login_credential, CoreError, VaultAction, VaultDatabase,
};
use tempfile::tempdir;

#[test]
fn revision_conflict_on_stale_update() {
    let dir = tempdir().expect("tmpdir");
    let material = bootstrap_vault_dir(dir.path(), "m2-pass").expect("bootstrap");
    let db = VaultDatabase::open(dir.path(), &*material.vmk).expect("open");
    let rec = db.insert_login("https://a.com", "u", "p1").expect("insert");
    let conn = open_database(dir.path(), &*material.vmk).expect("conn");
    let versions = || {
        manage_credentials(
            &conn,
            VaultAction::PasswordVersions {
                credential_id: rec.id.clone(),
            },
        )
        .expect("password versions")
    };
    let initial = versions();
    let updated = db
        .update_login(
            &rec.id,
            &rec.current_revision,
            "https://a.com",
            "u",
            "",
            "",
            None,
            None,
            Some("p2"),
            None,
        )
        .expect("create candidate through update");

    // 更新只创建候选；确认前仍填充旧密码，当前密码版本不变。
    let pending = db.get_login(&rec.id).expect("pending login");
    assert_eq!(pending.password, "p1");
    assert_eq!(pending.current_revision, updated.current_revision);
    assert_ne!(updated.current_revision, rec.current_revision);
    let before_conflict = versions();
    assert_eq!(
        before_conflict["current_revision"],
        updated.current_revision
    );
    assert_eq!(
        before_conflict["active_password_revision"],
        initial["active_password_revision"]
    );
    assert!(before_conflict["history"].as_array().unwrap().is_empty());
    let candidates = before_conflict["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0]["base_active_revision"],
        initial["active_password_revision"]
    );
    let candidate_id = candidates[0]["id"].as_str().unwrap().to_owned();
    let candidate = manage_credentials(
        &conn,
        VaultAction::PasswordVersionGet {
            credential_id: rec.id.clone(),
            version_id: candidate_id.clone(),
            candidate: true,
        },
    )
    .expect("read candidate");
    assert_eq!(candidate["secret"], "p2");

    // 过期更新必须失败，不能增加 p3 候选、丢失 p2 或修改版本与历史。
    let err = update_login_credential(
        &conn,
        &rec.id,
        &rec.current_revision,
        "https://a.com",
        "u",
        "",
        "",
        None,
        None,
        Some("p3"),
        None,
    )
    .expect_err("stale update must conflict");
    assert!(matches!(err, CoreError::Conflict));
    assert_eq!(versions(), before_conflict);
    assert_eq!(
        db.get_login(&rec.id).expect("after conflict").password,
        "p1"
    );

    // 确认也必须使用最新修订；过期确认不能提前启用或删除候选。
    let err = manage_credentials(
        &conn,
        VaultAction::CandidateActivate {
            credential_id: rec.id.clone(),
            expected_revision: rec.current_revision.clone(),
            candidate_id: candidate_id.clone(),
        },
    )
    .expect_err("stale confirmation must conflict");
    assert!(matches!(err, CoreError::Conflict));
    assert_eq!(versions(), before_conflict);
    assert_eq!(
        db.get_login(&rec.id)
            .expect("after stale confirmation")
            .password,
        "p1"
    );

    let result = manage_credentials(
        &conn,
        VaultAction::CandidateActivate {
            credential_id: rec.id.clone(),
            expected_revision: updated.current_revision.clone(),
            candidate_id,
        },
    )
    .expect("confirm candidate");
    assert_eq!(result["activated"], true);
    let active = db.get_login(&rec.id).expect("confirmed login");
    assert_eq!(active.password, "p2");
    assert_ne!(active.current_revision, updated.current_revision);
    let confirmed = versions();
    assert_eq!(confirmed["current_revision"], active.current_revision);
    assert_eq!(
        confirmed["active_password_revision"],
        active.current_revision
    );
    assert!(confirmed["candidates"].as_array().unwrap().is_empty());
    let history = confirmed["history"].as_array().unwrap();
    assert_eq!(history.len(), 1);
    let old_password = manage_credentials(
        &conn,
        VaultAction::PasswordVersionGet {
            credential_id: rec.id.clone(),
            version_id: history[0]["id"].as_str().unwrap().to_owned(),
            candidate: false,
        },
    )
    .expect("read retired password");
    assert_eq!(old_password["secret"], "p1");
}

#[test]
fn bitwarden_origin_strips_path() {
    let dir = tempdir().expect("tmpdir");
    let material = bootstrap_vault_dir(dir.path(), "m2-pass").expect("bootstrap");
    let conn = open_database(dir.path(), &*material.vmk).expect("open");
    let json = r#"{"items":[{"id":"bw-path","name":"Site","login":{"username":"u","password":"p","uris":[{"uri":"https://example.com/login?x=1"}]}}]}"#;
    let report = import_bitwarden_json(&conn, json).expect("import");
    assert_eq!(report.imported, 1);
    let db = VaultDatabase::open(dir.path(), &*material.vmk).expect("open");
    let list = db.list_logins(None, 50).expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].origin, "https://example.com");
}

#[test]
fn bitwarden_export_object_format() {
    let dir = tempdir().expect("tmpdir");
    let material = bootstrap_vault_dir(dir.path(), "m2-pass").expect("bootstrap");
    let conn = open_database(dir.path(), &*material.vmk).expect("open");
    let json = r#"{"encrypted":false,"items":[{"id":"bw-2","name":"Site2","login":{"username":"b","password":"c","uris":[{"uri":"https://y.com"}]}}]}"#;
    let report = import_bitwarden_json(&conn, json).expect("import");
    assert_eq!(report.imported, 1);
}

#[test]
fn bitwarden_skips_duplicate() {
    let dir = tempdir().expect("tmpdir");
    let material = bootstrap_vault_dir(dir.path(), "m2-pass").expect("bootstrap");
    let conn = open_database(dir.path(), &*material.vmk).expect("open");
    let json = r#"[
      {"id":"bw-1","name":"Site","login":{"username":"a","password":"b","uris":[{"uri":"https://x.com"}]}}
    ]"#;
    let r1 = import_bitwarden_json(&conn, json).expect("import1");
    assert_eq!(r1.imported, 1);
    let r2 = import_bitwarden_json(&conn, json).expect("import2");
    assert_eq!(r2.skipped_duplicate, 1);
    assert_eq!(r2.imported, 0);
}
