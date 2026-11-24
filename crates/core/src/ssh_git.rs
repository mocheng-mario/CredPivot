use crate::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitTarget {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub path: String,
    #[serde(default)]
    pub workspace: String,
}

pub fn split_ssh_remote(input: &str) -> Result<(String, Option<u16>, String)> {
    if let Some(raw) = input.strip_prefix("ssh://") {
        let url = url::Url::parse(input).map_err(|_| invalid())?;
        if url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
            return Err(invalid());
        }
        let endpoint = raw.split_once('/').ok_or_else(invalid)?.0;
        let host = url.host_str().ok_or_else(invalid)?;
        let endpoint = match endpoint.rsplit_once('@') {
            Some((user, _)) => format!("{user}@{host}"),
            None => host.into(),
        };
        return Ok((endpoint, url.port(), url.path().into()));
    }
    let separator = if let Some(end) = input.find(']') {
        if input.as_bytes().get(end + 1) != Some(&b':') { return Err(invalid()); }
        end + 1
    } else {
        input.find(':').ok_or_else(invalid)?
    };
    let (endpoint, path) = (&input[..separator], &input[separator + 1..]);
    if endpoint.is_empty() || endpoint.contains('/') || path.starts_with("//") {
        return Err(invalid());
    }
    Ok((endpoint.into(), None, path.into()))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GitCommitIdentity {
    // None 可以接受默认值；Some("") 是用户明确清空的值。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

impl GitCommitIdentity {
    pub fn normalized(self) -> Result<Self> {
        let name = self.name.map(|value| value.trim().to_owned());
        let email = self.email.map(|value| value.trim().to_owned());
        if name.as_deref().is_some_and(|value| !value.is_empty() && !Self::is_name(value))
            || email.as_deref().is_some_and(|value| !value.is_empty() && !Self::is_email(value))
        {
            return Err(CoreError::format("ssh.git.identity.invalid"));
        }
        Ok(Self { name, email })
    }

    pub fn from_comment(comment: &str) -> Option<Self> {
        let comment = comment.trim();
        if comment.is_empty() {
            return None;
        }
        // 导入备注只在第一次填空位：邮箱、姓名 <邮箱>，或一段普通名称。
        if Self::is_email(comment) {
            return Some(Self { name: None, email: Some(comment.into()) });
        }
        if let Some((name, email)) = comment.strip_suffix('>').and_then(|value| value.rsplit_once('<')) {
            let (name, email) = (name.trim(), email.trim());
            if Self::is_email(email) {
                return Some(Self {
                    name: Self::is_name(name).then(|| name.into()),
                    email: Some(email.into()),
                });
            }
        }
        Self::is_name(comment).then(|| Self { name: Some(comment.into()), email: None })
    }

    pub fn parts(&self) -> Option<(&str, &str)> {
        let (name, email) = (self.name.as_deref()?, self.email.as_deref()?);
        (!name.is_empty() && !email.is_empty()).then_some((name, email))
    }

    pub fn is_name(name: &str) -> bool {
        !name.is_empty() && name.len() <= 256
            && !name.chars().any(|c| c.is_control() || matches!(c, '<' | '>'))
    }

    pub fn is_email(email: &str) -> bool {
        email.len() <= 320 && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                && !email.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>'))
        })
    }
}

fn invalid() -> CoreError { CoreError::format("ssh.git.invalidRule") }

/// Git 使用范围按完整路径段匹配；不把冒号后的组织名误认为端口，也不执行输入内容。
pub fn normalize_rule(input: &str) -> Result<String> {
    let input=input.trim();
    if input.is_empty() || input.len()>4096 || input.chars().any(|c|c.is_whitespace() || c.is_control())
        || input.split('/').any(|s|s=="." || s=="..") || input.contains('\\') || input.contains('%') { return Err(invalid()); }
    let raw = if input.starts_with("ssh://") { input.to_string() } else {
        if input.contains("://") { return Err(invalid()); }
        let raw=input.rsplit_once('@').map(|(_,v)|v).unwrap_or(input);
        let slash=raw.find('/').unwrap_or(raw.len());
        let raw=if let Some(colon)=raw.find(':').filter(|n|*n<slash) {
            format!("{}/{}",&raw[..colon],&raw[colon+1..])
        } else {raw.to_string()};
        format!("ssh://{raw}")
    };
    if raw.split('/').any(|s|s=="." || s=="..") { return Err(invalid()); }
    let url=url::Url::parse(&raw).map_err(|_|invalid())?;
    if url.scheme()!="ssh" || url.password().is_some() || url.query().is_some() || url.fragment().is_some() { return Err(invalid()); }
    let host=url.host_str().ok_or_else(invalid)?.to_ascii_lowercase();
    let port=url.port().unwrap_or(22);
    if port==0 { return Err(invalid()); }
    // 限制为 Git 常见路径字符，避免把 URL 编码、shell 语法或路径跳转当成另一条规则。
    let path=url.path().trim_matches('/');
    let path=path.strip_suffix(".git").unwrap_or(path);
    if path.is_empty() || !path.bytes().all(|b|b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        || path.split('/').any(|p|p.is_empty() || p=="." || p=="..") { return Err(invalid()); }
    let path=if host=="github.com" { path.to_ascii_lowercase() } else {path.to_string()};
    // 非默认端口保留 ssh://，避免再次编辑时将 :2222 误当作 scp 的路径分隔符。
    Ok(if port==22 {format!("{host}/{path}")} else {format!("ssh://{host}:{port}/{path}")})
}

pub fn normalize_rules(rules: &[String]) -> Result<Vec<String>> {
    if rules.len()>100 { return Err(invalid()); }
    let mut seen=BTreeSet::new();
    for rule in rules { seen.insert(normalize_rule(rule)?); }
    Ok(seen.into_iter().collect())
}

fn trusted_repository_target(input: &str) -> Result<(Option<String>, String)> {
    let input = input.trim();
    let remote = normalize_rule(input)?;
    let user = if input.starts_with("ssh://") {
        url::Url::parse(input).map_err(|_| invalid())?.username().to_owned()
    } else {
        input.split_once('@').map_or("", |(user, _)| user).to_owned()
    };
    if user.is_empty() {
        if input.contains('@') { return Err(invalid()); }
        return Ok((None, remote));
    }
    if user.len() > 128
        || !user.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        return Err(invalid());
    }
    Ok((Some(user), remote))
}

/// 带 SSH 用户的完整地址保持精确匹配，不扩展为组织范围。
pub fn normalize_trusted_repository(input: &str) -> Result<String> {
    let (user, remote) = trusted_repository_target(input)?;
    let user = user.ok_or_else(invalid)?;
    Ok(format!("{user}@{remote}"))
}

pub fn normalize_trusted_repositories(values: &[String]) -> Result<Vec<String>> {
    if values.len() > 1000 { return Err(invalid()); }
    let mut seen = BTreeSet::new();
    let mut repositories = Vec::new();
    for value in values {
        let value = value.trim();
        let target = trusted_repository_target(value)?;
        if seen.insert(target.clone()) {
            repositories.push(if target.0.is_some() { value.to_owned() } else { target.1 });
        }
    }
    if repositories.len() > 100 { return Err(invalid()); }
    Ok(repositories)
}

pub fn trusted_repository_matches(value: &str, identity: &str) -> bool {
    let Ok((user, remote)) = trusted_repository_target(value) else { return false; };
    match user {
        Some(user) => identity == format!("{user}@{remote}"),
        // SSH 使用范围不含用户；首次授权仍由 Agent 按实际用户、仓库和密钥分别记录。
        None => identity.split_once('@').is_some_and(|(_, target)| match_score(&remote, target) > 0),
    }
}

impl GitTarget {
    pub fn normalized(&self) -> Result<String> {
        if self.user.is_empty() || self.user.len()>128 || !self.user.bytes().all(|b|b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || self.workspace.len()>4096 || self.workspace.chars().any(char::is_control) { return Err(invalid()); }
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        normalize_rule(&format!("ssh://{}@{}:{}/{}",self.user,host,self.port,self.path))
    }
    pub fn identity(&self) -> Result<String> { Ok(format!("{}@{}",self.user,self.normalized()?)) }
}

pub fn match_score(rule: &str, target: &str) -> usize {
    if target==rule || target.strip_prefix(rule).is_some_and(|rest|rest.starts_with('/')) {
        rule.split('/').count()
    } else {0}
}
