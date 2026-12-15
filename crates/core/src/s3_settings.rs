//! This is local connection metadata, never a credential store.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Settings {
    pub channel: String,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub account_id: Option<String>,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub location: String,
}

impl S3Settings {
    pub fn official_host(&self) -> Option<String> {
        if !self.valid() {return None;}
        Some(match self.account_id.as_ref() { Some(a)=>format!("{a}.r2.cloudflarestorage.com"),None=>format!("s3.{}.amazonaws.com",self.region) })
    }
    pub fn valid(&self) -> bool {
        let parts: Vec<_> = self.region.split('-').collect();
        let invalid_aws_region = parts.len() != 3
            || !matches!(
                parts[0],
                "us" | "eu" | "ap" | "sa" | "ca" | "me" | "af" | "il" | "mx"
            )
            || parts[1].is_empty()
            || !parts[1].bytes().all(|c| c.is_ascii_lowercase())
            || !(1..=2).contains(&parts[2].len())
            || parts[2].starts_with('0')
            || !parts[2].bytes().all(|c| c.is_ascii_digit());
        let valid_channel = match self.channel.as_str() {
            "aws" => self.account_id.is_none() && !invalid_aws_region,
            "r2" => self.region == "auto" && !self.bucket.contains('.') && self.account_id.as_ref().is_some_and(|a|a.len()==32 && a.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
            _ => false,
        };
        if !valid_channel || !(3..=63).contains(&self.bucket.len())
            || !self.bucket.as_bytes()[0].is_ascii_alphanumeric()
            || !self.bucket.as_bytes()[self.bucket.len() - 1].is_ascii_alphanumeric()
            || !self
                .bucket
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
            || self.bucket.contains("..")
            || (self.bucket.split('.').count() == 4
                && self
                    .bucket
                    .split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit())))
            || self.prefix.is_empty()
            || self.prefix.len() > 720
            || self.prefix.split('/').any(|s| {
                s.is_empty()
                    || s == "."
                    || s == ".."
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            })
        {
            return false;
        }
        let scope = self.account_id.as_ref().map_or_else(|| self.region.clone(), |a| format!("{a}:{}",self.region));
        let name=format!("credpivot:s3:{}:{scope}:{}:{}",self.channel,self.bucket,self.prefix);
        self.location == hex::encode(Sha256::digest(name.as_bytes()))
    }
}

/// Device-only; provider revisions and credentials are never synchronized as preferences.
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionCloudSettings {pub channel:String,pub app:String,pub owner:String,pub location:String}
impl RevisionCloudSettings {
    pub fn valid(&self)->bool{
        fn simple(v:&str,n:usize)->bool{!v.is_empty()&&v.len()<=n&&v.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))}
        let identity=match self.channel.as_str(){
            "dropbox"=>simple(&self.app,80)&&self.owner.strip_prefix("dbid:").is_some_and(|s|simple(s,128)),
            "cloudkit"=>self.app.starts_with("iCloud.")&&simple(&self.app,180)&&simple(&self.owner,180),
            _=>false};
        identity && self.location==hex::encode(Sha256::digest(format!("credpivot:cloud:v1:{}:{}:{}",self.channel,self.app,self.owner)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn r2_targets_use_only_the_bound_account_and_an_independent_location() {
        let account="01".repeat(16);let scope=format!("credpivot:s3:r2:{account}:auto:sample-unit:test/vault");
        let mut s=S3Settings{channel:"r2".into(),account_id:Some(account.clone()),region:"auto".into(),bucket:"sample-unit".into(),prefix:"test/vault".into(),location:hex::encode(Sha256::digest(scope))};
        assert!(s.valid());assert_eq!(s.official_host(),Some(format!("{account}.r2.cloudflarestorage.com")));
        s.account_id=Some("fe".repeat(16));assert!(!s.valid());s.account_id=Some("endpoint.example".into());assert!(s.official_host().is_none());s.account_id=Some(account);s.region="us-east-1".into();assert!(!s.valid());
    }

    #[test]
    fn s3_metadata_is_device_local_and_contains_no_credentials() {
        let mut s = S3Settings {
            channel: "aws".into(),
            account_id: None,
            region: "ap-northeast-1".into(),
            bucket: "sample.unit".into(),
            prefix: "test/vault".into(),
            location: hex::encode(Sha256::digest(
                b"credpivot:s3:aws:ap-northeast-1:sample.unit:test/vault",
            )),
        };
        assert!(s.valid());
        let mut cfg = crate::AppSettings::default();
        cfg.aws_s3 = Some(s.clone());
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.sync_location(), Some(s.location.as_str()));
        assert!(crate::settings_sync::app_values(&cfg)
            .get("aws_s3")
            .is_none());
        let mut bad = serde_json::to_value(&s).unwrap();
        bad["secret_access_key"] = "fixture".into();
        assert!(serde_json::from_value::<S3Settings>(bad).is_err());
        s.prefix = "../other".into();
        assert!(!s.valid());
        assert!(serde_json::from_str::<crate::AppSettings>("{}")
            .unwrap()
            .aws_s3
            .is_none());
    }
}
