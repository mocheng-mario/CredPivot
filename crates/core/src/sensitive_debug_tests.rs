use crate::{
    credential_management::{CustomField, ItemDetails},
    totp::{ParsedTotpInput, TotpStoredParams},
    *,
};
use std::fmt::Debug;

fn redacted(value: &impl Debug, name: &str) {
    let expected = format!("{name}([REDACTED])");
    assert_eq!(format!("{value:?}"), expected);
    assert_eq!(format!("{value:#?}"), expected);
}

#[test]
fn credential_records_never_debug_print_passwords_keys_or_codes() {
    redacted(
        &LoginCredentialRecord {
            id: "id".into(),
            item_id: "item".into(),
            origin: "origin".into(),
            username: "user".into(),
            password: "synthetic-password".into(),
            current_revision: "revision".into(),
            linked_totp_id: None,
        },
        "LoginCredentialRecord",
    );
    redacted(
        &SshKeyRecord {
            id: "id".into(),
            item_id: "item".into(),
            label: "label".into(),
            public_openssh: "public".into(),
            seed: [42; 32],
            is_default: false,
        },
        "SshKeyRecord",
    );
    redacted(
        &RecoveryCodeRow {
            id: "id".into(),
            item_id: "item".into(),
            service_name: "service".into(),
            codes: vec!["synthetic-code".into()],
            current_revision: "revision".into(),
            updated_at_ms: 0,
        },
        "RecoveryCodeRow",
    );
    redacted(
        &TotpRevealRow {
            issuer: "issuer".into(),
            account: "account".into(),
            secret_base32: "synthetic-secret".into(),
            otpauth_uri: "otpauth://totp/synthetic".into(),
            website_rules: vec![],
            website_matching_enabled: true,
            pending_website_rules: vec![],
            current_revision: "revision".into(),
        },
        "TotpRevealRow",
    );
}

#[test]
fn totp_input_and_stored_params_are_redacted() {
    redacted(
        &TotpStoredParams {
            secret_base32: "synthetic-secret".into(),
            algorithm: totp_rs::Algorithm::SHA1,
            digits: 6,
            period: 30,
        },
        "TotpStoredParams",
    );
    let input: ParsedTotpInput = crate::totp::parse_totp_input("JBSWY3DPEHPK3PXP").unwrap();
    redacted(&input, "ParsedTotpInput");
}

#[test]
fn nested_custom_fields_notes_and_actions_are_redacted_without_changing_wire_format() {
    let field = CustomField {
        name: "synthetic".into(),
        value: "synthetic-secret".into(),
        secret: true,
    };
    redacted(&field, "CustomField");
    let details = ItemDetails {
        notes: "synthetic-note".into(),
        custom_fields: vec![field],
        ..Default::default()
    };
    redacted(&details, "ItemDetails");
    let value = serde_json::to_value(details).unwrap();
    assert_eq!(value["notes"], "synthetic-note");
    assert_eq!(value["custom_fields"][0]["value"], "synthetic-secret");
    let action: VaultAction = serde_json::from_value(
        serde_json::json!({"action":"partition_create", "name":"synthetic-secret"}),
    )
    .unwrap();
    redacted(&action, "VaultAction");
    assert_eq!(
        serde_json::to_value(action).unwrap()["name"],
        "synthetic-secret"
    );
}

#[test]
fn generated_and_parsed_recovery_secrets_remain_zeroize_on_drop_types() {
    fn guarded(_: &impl zeroize::ZeroizeOnDrop) {}
    let (secret, display) = generate_recovery_key();
    let decoded = parse_recovery_display(&display).unwrap();
    guarded(&secret);
    guarded(&decoded);
    guarded(&derive_sqlcipher_key(&secret, &[1; 16]).unwrap());
    assert_eq!(secret.as_ref(), decoded.as_ref());
}
