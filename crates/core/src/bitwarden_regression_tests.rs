use super::*;
use crate::{bootstrap_vault_dir, open_database, VaultDatabase};
use serde_json::json;

fn source(totp: &str) -> String {
    json!({"items":[{"id":"review-source","type":1,"name":"Synthetic","login":{
        "username":"fixture","password":"synthetic-only","totp":totp,"uris":[
            {"uri":"androidapp://example.synthetic","match":null},
            {"uri":"https://example.invalid/login","match":0},
            {"uri":"https://example.invalid/never","match":5},
            {"uri":"https://valid.invalid/path","match":1}
        ]}}]}).to_string()
}

#[test]
fn import_preserves_inactive_uris_with_and_without_valid_totp() {
    for totp in ["", "not a totp secret!", "JBSWY3DPEHPK3PXP"] {
        let dir = tempfile::tempdir().unwrap();
        let material = bootstrap_vault_dir(dir.path(), "synthetic-review-password").unwrap();
        let conn = open_database(dir.path(), &material.vmk).unwrap();
        import_bitwarden_json(&conn, &source(totp)).unwrap();
        let (item, credential): (String, String) = conn.query_row(
            "SELECT item_id,id FROM login_credentials", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        let d = details_for(&conn, &item).unwrap();
        assert_eq!(d.uris.len(), 4, "unsupported values must remain recoverable");
        assert_eq!(d.uris[0].uri, "androidapp://example.synthetic");
        crate::website_rules::validate_website_rules(&d.uris).unwrap();
        assert!(!crate::website_rules::credential_matches_origin(&conn, &credential, "https://example.invalid").unwrap());
        assert!(crate::website_rules::credential_matches_origin(&conn, &credential, "https://valid.invalid").unwrap());
        if totp == "not a totp secret!" {
            assert!(d.custom_fields.iter().any(|f| f.secret && f.value == totp));
        }
        let mut plan = crate::sync::prepare(&conn, &material.config, &material.vmk,
            &"a".repeat(64), None, None, Some("local"), "").unwrap();
        plan.finish().unwrap();
    }
}

#[test]
fn legacy_unmapped_copy_is_repaired_without_deleting_source_values() {
    let dir = tempfile::tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "synthetic-review-password").unwrap();
    let db = VaultDatabase::open(dir.path(), &material.vmk).unwrap();
    let login = db.insert_login("androidapp://example.synthetic", "fixture", "synthetic-only").unwrap();
    let conn = db.conn();
    let item: String = conn.query_row("SELECT item_id FROM login_credentials WHERE id=?1", [&login.id], |r| r.get(0)).unwrap();
    let original = json!({"uris":[{"id":"original-rule","uri":"androidapp://example.synthetic","match_mode":"exact_origin"}]}).to_string();
    conn.execute("UPDATE items SET details_json=?1 WHERE id=?2", params![original, item]).unwrap();
    assert_eq!(conn.query_row("SELECT count(*) FROM import_mappings", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    let mut plan = crate::sync::prepare(conn, &material.config, &material.vmk,
        &"a".repeat(64), None, None, Some("local"), "").unwrap();
    assert_eq!(plan.preview()["bitwarden_cleanup_count"], 1);
    let still_original: String = conn.query_row("SELECT details_json FROM items WHERE id=?1", [&item], |r| r.get(0)).unwrap();
    assert_eq!(still_original, original, "preview must not mutate the vault");
    plan.finish().unwrap();
    crate::sync::apply_document(conn, &plan.result).unwrap();
    let d = details_for(conn, &item).unwrap();
    assert_eq!(d.uris.len(), 1);
    assert_eq!(d.uris[0].id, "original-rule");
    assert_eq!(d.uris[0].uri, "androidapp://example.synthetic");
    assert!(!crate::website_rules::credential_matches_origin(conn, &login.id, "https://example.synthetic").unwrap());

    // Exercise conflict decisions as well as the no-conflict path. A remote selection must
    // remain byte-for-byte remote; choosing local again must restore the preserved repair.
    let key = plan.local.records.iter().find(|(_, r)| r.tables.get("items").into_iter().flatten()
        .any(|row| row["id"] == item)).unwrap().0.clone();
    plan.remote = plan.local.clone();
    let remote = plan.remote.records.get_mut(&key).unwrap();
    std::sync::Arc::make_mut(&mut remote.tables).get_mut("items").unwrap()[0]["details_json"] = json!(json!({"uris":[{
        "id":"remote-rule", "uri":"https://remote.example.invalid", "match_mode":"exact_origin"
    }]}).to_string());
    std::sync::Arc::make_mut(&mut remote.tables).get_mut("login_credentials").unwrap()[0]["origin"] = json!("https://remote.example.invalid");
    let remote_value = plan.remote.records[&key].clone();
    plan.conflicts = vec![key.clone()];
    plan.resolve(std::collections::BTreeMap::from([(key.clone(), "remote".into())])).unwrap();
    assert_eq!(serde_json::to_value(&plan.result.records[&key]).unwrap(), serde_json::to_value(&remote_value).unwrap());
    plan.finish().unwrap();
    // finish legitimately advances revision IDs when resolving a conflict, but not the chosen data.
    assert_eq!(plan.result.records[&key].tables["items"][0]["details_json"], remote_value.tables["items"][0]["details_json"]);
    assert_eq!(plan.result.records[&key].tables["login_credentials"][0]["origin"], remote_value.tables["login_credentials"][0]["origin"]);
    assert_eq!(plan.preview()["bitwarden_cleanup_count"], 0);
    plan.resolve(std::collections::BTreeMap::from([(key.clone(), "local".into())])).unwrap();
    plan.finish().unwrap();
    assert_eq!(plan.preview()["bitwarden_cleanup_count"], 1);
    let fixed: ItemDetails = serde_json::from_str(plan.result.records[&key].tables["items"][0]["details_json"].as_str().unwrap()).unwrap();
    assert_eq!(fixed.uris[0].uri, "androidapp://example.synthetic");
    assert!(fixed.uris[0].match_mode.starts_with("inactive_"));
    assert_eq!(serde_json::to_value(&plan.remote.records[&key]).unwrap(), serde_json::to_value(&remote_value).unwrap());
}

#[test]
fn update_keeps_all_mfa_links_and_server_selection() {
    let dir = tempfile::tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "synthetic-review-password").unwrap();
    let db = VaultDatabase::open(dir.path(), &material.vmk).unwrap();
    let conn = db.conn();
    let input = json!({"items":[{"id":"review-source","type":1,"name":"Synthetic","login":{
        "username":"fixture","password":"synthetic-only","totp":"JBSWY3DPEHPK3PXP",
        "uris":[{"uri":"https://valid.invalid","match":1}]}}]}).to_string();
    import_bitwarden_json(conn, &input).unwrap();
    let item: String = conn.query_row("SELECT item_id FROM login_credentials", [], |r| r.get(0)).unwrap();
    let mut ids = crate::associations::mfa_credential_ids(conn, &item).unwrap();
    let b = crate::repo_m2::insert_totp(conn, "Other", "fixture", "GEZDGNBVGY3TQOJQ", None).unwrap();
    ids.push(b);
    crate::associations::replace_mfas(conn, &item, &ids).unwrap();
    let login: String = conn.query_row("SELECT id FROM login_credentials", [], |r| r.get(0)).unwrap();
    let server = crate::server_profiles::insert_server_profile(conn, "Synthetic server", "ssh.example.invalid", 22,
        "", Some(&login), Some(ids[1].as_str()), None, None, None).unwrap();
    for totp in ["JBSWY3DPEHPK3PXP", "", "invalid-secret!"] {
        let mut changed: Value = serde_json::from_str(&input).unwrap();
        changed["items"][0]["login"]["totp"] = json!(totp);
        changed["items"][0]["notes"] = json!(totp);
        let changed = changed.to_string();
        let preview = preview_in_partition(conn, &changed, "", "personal", crate::partitions::PERSONAL).unwrap();
        let choices = HashMap::from([("review-source".into(), "update".into())]);
        import_with_choices_in_partition(conn, &changed, "", "personal", &choices,
            preview["preview_token"].as_str().unwrap(), crate::partitions::PERSONAL).unwrap();
        let actual = crate::associations::mfa_credential_ids(conn, &item).unwrap();
        assert_eq!(actual.len(), 2);
        assert!(ids.iter().all(|id| actual.contains(id)));
        let legacy: Option<String> = conn.query_row("SELECT linked_totp_id FROM login_credentials", [], |r| r.get(0)).unwrap();
        assert!(legacy.is_none(), "do not recreate a second source of truth");
        let current = crate::server_profiles::list_server_profiles(conn).unwrap().into_iter().find(|s|s.id == server.id).unwrap();
        assert!(!current.unavailable);
        assert_eq!(current.linked_totp_id, server.linked_totp_id);
        assert_eq!(db.login_mfa_ids(&login).unwrap(), actual);
    }
}

#[test]
fn overflow_rules_are_archived_losslessly_and_never_enable_matching() {
    let mut d = ItemDetails::default();
    for n in 0..101 { d.uris.push(UriRule {
        id: format!("id-{n}"), uri: format!("https://example.invalid/{n}"), match_mode: "bitwarden_5".into(),
    }); }
    d.uris.push(UriRule {id:"long".into(), uri: "界".repeat(30000), match_mode:"exact_origin".into()});
    let expected = serde_json::to_string(&d.uris[100..]).unwrap();
    assert_eq!(crate::website_rules::preserve_invalid_import_rules(&mut d).unwrap(), 2);
    assert_eq!(d.uris.len(), 100);
    crate::website_rules::validate_website_rules(&d.uris).unwrap();
    assert!(d.custom_fields.iter().all(|f| f.secret && f.value.len() <= 65536));
    assert_eq!(d.custom_fields.iter().map(|f|f.value.as_str()).collect::<String>(), expected);
    assert_eq!(crate::website_rules::preserve_invalid_import_rules(&mut d).unwrap(), 0);
}

#[test]
fn nullable_or_malformed_source_uris_remain_importable_without_matching() {
    let dir = tempfile::tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "synthetic-review-password").unwrap();
    let conn = open_database(dir.path(), &material.vmk).unwrap();
    let uri_sets = [json!([{ "uri": null, "match": null }]), json!([null, "raw-value", {"uri":42}]), json!({"unexpected":"raw-value"})];
    for (index, uris) in uri_sets.into_iter().enumerate() {
        let input = json!({"items":[{"id":format!("nullable-{index}"),"type":1,"name":"Synthetic",
            "login":{"username":"fixture","password":"synthetic-only","uris":uris}}]}).to_string();
        let preview = preview_in_partition(&conn, &input, "", "personal", crate::partitions::PERSONAL).unwrap();
        assert!(!preview["items"][0]["warnings"].as_array().unwrap().is_empty());
        import_bitwarden_json(&conn, &input).unwrap();
    }
    let mut stmt = conn.prepare("SELECT id,item_id,origin FROM login_credentials").unwrap();
    for row in stmt.query_map([], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).unwrap() {
        let (credential,item,origin) = row.unwrap();
        assert!(origin.is_empty());
        let d = details_for(&conn, &item).unwrap();
        assert!(d.uris.is_empty());
        assert!(d.custom_fields.iter().any(|f| f.secret && !f.value.is_empty()));
        assert!(!crate::website_rules::credential_matches_origin(&conn, &credential, "https://example.invalid").unwrap());
    }
}

#[test]
fn archived_import_values_are_stable_across_preview_and_update() {
    let mut input: Value = serde_json::from_str(&source("")).unwrap();
    input["items"][0]["login"]["uris"] = json!((0..101).map(|n|json!({"uri":format!("https://example.invalid/{n}"),"match":5})).collect::<Vec<_>>());
    let item = &input["items"][0];
    let first = details(item).unwrap().0;
    let second = details(item).unwrap().0;
    assert_eq!(serde_json::to_value(&first.custom_fields).unwrap(), serde_json::to_value(&second.custom_fields).unwrap(),
        "new random rule IDs must not manufacture custom-field changes during preview");
    let dir = tempfile::tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "synthetic-review-password").unwrap();
    let conn = open_database(dir.path(), &material.vmk).unwrap();
    import_bitwarden_json(&conn, &input.to_string()).unwrap();
    let preview = preview_in_partition(&conn, &input.to_string(), "", "personal", crate::partitions::PERSONAL).unwrap();
    assert_eq!(preview["items"][0]["state"], "unchanged");
    assert!(preview["items"][0]["changed_fields"].as_array().unwrap().is_empty());
}

#[test]
fn archival_capacity_error_does_not_mutate_input_details() {
    let mut d = ItemDetails::default();
    d.uris.push(UriRule {id:"oversized".into(),uri:"x".repeat(4097),match_mode:"exact_origin".into()});
    d.custom_fields = (0..100).map(|i|CustomField { name:format!("field-{i}"),value:"synthetic".into(),secret:true }).collect();
    let before = serde_json::to_value(&d).unwrap();
    assert!(crate::website_rules::preserve_invalid_import_rules(&mut d).is_err());
    assert_eq!(serde_json::to_value(&d).unwrap(), before);
}

#[test]
fn capacity_failure_rolls_back_the_entire_import() {
    let dir = tempfile::tempdir().unwrap();
    let material = bootstrap_vault_dir(dir.path(), "synthetic-review-password").unwrap();
    let conn = open_database(dir.path(), &material.vmk).unwrap();
    let first: Value = serde_json::from_str(&source("")).unwrap();
    let mut second = first["items"][0].clone();
    second["id"] = json!("overflow");
    second["fields"] = json!((0..100).map(|n|json!({"name":format!("f{n}"),"value":"fixture","type":0})).collect::<Vec<_>>());
    second["login"]["totp"] = json!("invalid-secret!");
    let input = json!({"items":[first["items"][0].clone(),second]}).to_string();
    assert!(import_bitwarden_json(&conn, &input).is_err());
    assert_eq!(conn.query_row("SELECT count(*) FROM items", [], |r| r.get::<_,i64>(0)).unwrap(), 0);
}
