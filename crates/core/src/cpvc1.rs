use crate::canonical_json::canonical_json_bytes;
use crate::crypto::{derive_config_mac_key, hmac_sha256, VMK_LEN};
use crate::error::{CoreError, Result};
use crate::key_slot::{KeySlot, SlotType};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const MAGIC: &str = "CPVC1";
pub const FORMAT_MAJOR: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpvcConfig {
    pub magic: String,
    pub format_major: u8,
    pub vault_id: String,
    pub control_id: String,
    pub control_revision: u64,
    pub key_slots: Vec<KeySlot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_mac: Option<String>,
}

impl CpvcConfig {
    pub fn without_mac(&self) -> Value {
        json!({
            "magic": self.magic,
            "format_major": self.format_major,
            "vault_id": self.vault_id,
            "control_id": self.control_id,
            "control_revision": self.control_revision,
            "key_slots": self.key_slots,
        })
    }

    pub fn sign(&mut self, vmk: &[u8; VMK_LEN]) -> Result<()> {
        let vault_uuid = Uuid::parse_str(&self.vault_id).map_err(|_| CoreError::format("vault_id"))?;
        let mac_key = derive_config_mac_key(vmk, vault_uuid.as_bytes())?;
        let body = self.without_mac();
        let mac = hmac_sha256(mac_key.as_ref(), &canonical_json_bytes(&body));
        self.control_mac = Some(URL_SAFE_NO_PAD.encode(mac));
        Ok(())
    }

    pub fn verify_mac(&self, vmk: &[u8; VMK_LEN]) -> Result<()> {
        let mac_b64 = self
            .control_mac
            .as_ref()
            .ok_or_else(|| CoreError::format("missing control_mac"))?;
        let got = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .map_err(|_| CoreError::format("control_mac b64"))?;
        let vault_uuid = Uuid::parse_str(&self.vault_id).map_err(|_| CoreError::format("vault_id"))?;
        let mac_key = derive_config_mac_key(vmk, vault_uuid.as_bytes())?;
        let body = self.without_mac();
        let expect = hmac_sha256(mac_key.as_ref(), &canonical_json_bytes(&body));
        if !bool::from(got.as_slice().ct_eq(&expect)) {
            return Err(CoreError::Auth);
        }
        Ok(())
    }

    pub fn unlock_master(&self, password: &str) -> Result<Zeroizing<[u8; VMK_LEN]>> {
        let slot = self
            .key_slots
            .iter()
            .find(|s| s.slot_type == SlotType::MasterPassword)
            .ok_or_else(|| CoreError::format("no master slot"))?;
        slot.unwrap_vmk(&self.vault_id, self.format_major, password.as_bytes())
    }

    pub fn unlock_recovery(&self, recovery_secret: &[u8; VMK_LEN]) -> Result<Zeroizing<[u8; VMK_LEN]>> {
        let slot = self
            .key_slots
            .iter()
            .find(|s| s.slot_type == SlotType::RecoveryKey)
            .ok_or_else(|| CoreError::format("no recovery slot"))?;
        slot.unwrap_vmk(&self.vault_id, self.format_major, recovery_secret)
    }
}

pub fn parse_config(json_str: &str) -> Result<CpvcConfig> {
    let cfg: CpvcConfig = serde_json::from_str(json_str).map_err(|e| CoreError::format(e.to_string()))?;
    if cfg.magic != MAGIC || cfg.format_major != FORMAT_MAJOR {
        return Err(CoreError::format("cpvc magic/version"));
    }
    if cfg.key_slots.len() > crate::limits::MAX_KEY_SLOTS {
        return Err(CoreError::limit("too many slots"));
    }
    Ok(cfg)
}

pub fn serialize_config(cfg: &CpvcConfig) -> Result<String> {
    serde_json::to_string_pretty(cfg).map_err(|e| CoreError::format(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_mac_rejects_tampering_at_every_position_and_bad_lengths() {
        let vmk = [0x42; VMK_LEN];
        let mut config = CpvcConfig {
            magic: MAGIC.into(), format_major: FORMAT_MAJOR,
            vault_id: Uuid::from_bytes([0x21; 16]).to_string(),
            control_id: "synthetic-control".into(), control_revision: 1,
            key_slots: vec![], control_mac: None,
        };
        config.sign(&vmk).unwrap();
        config.verify_mac(&vmk).unwrap();
        let original = URL_SAFE_NO_PAD.decode(config.control_mac.as_ref().unwrap()).unwrap();
        for index in 0..original.len() {
            let mut mac = original.clone();
            mac[index] ^= 1;
            config.control_mac = Some(URL_SAFE_NO_PAD.encode(mac));
            assert!(matches!(config.verify_mac(&vmk), Err(CoreError::Auth)));
        }
        for length in [0, 1, 31, 33, 64] {
            config.control_mac = Some(URL_SAFE_NO_PAD.encode(vec![0; length]));
            assert!(matches!(config.verify_mac(&vmk), Err(CoreError::Auth)));
        }
        config.control_mac = Some(URL_SAFE_NO_PAD.encode(original));
        assert!(config.verify_mac(&[0x43; VMK_LEN]).is_err());
        config.control_revision += 1;
        assert!(config.verify_mac(&vmk).is_err());
        config.control_mac = Some("not+base64/".into());
        assert!(config.verify_mac(&vmk).is_err());
        config.control_mac = None;
        assert!(config.verify_mac(&vmk).is_err());
    }
}
