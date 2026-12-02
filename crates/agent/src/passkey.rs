use credpivot_core::passkey::BrowserRequest;
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use crate::BrowserSession;

pub const REQUEST_TTL: Duration = Duration::from_secs(120);
const DELIVERY_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginWarning {
    LookupFailed,
    DeclarationUnavailable,
    NotAuthorized,
}

#[derive(Debug)]
pub struct Pending {
    pub request: BrowserRequest,
    pub session: BrowserSession,
    pub outcome: Option<Value>,
    pub preferred_linked_login_id: Option<String>,
    pub suggested_mfa_id: Option<String>,
    pub origin_warning: Option<OriginWarning>,
    pub deadline: Instant,
}

impl Pending {
    pub fn is_origin_warning(&self) -> bool {
        matches!(&self.request, BrowserRequest::OriginUnverified { .. })
    }

    fn completed_credential(&self) -> bool {
        self.outcome.as_ref().is_some_and(|outcome| outcome.get("credential").is_some())
    }

    fn report_uncollected(&self) {
        if self.completed_credential() && matches!(&self.request, BrowserRequest::Authorized(request) if request.create) {
            crate::diagnostics::warn("passkey", "saved credential result not collected by browser");
        }
    }
}

#[derive(Debug, Default)]
pub struct PendingRequests(pub HashMap<String, Pending>);

impl PendingRequests {
    pub fn clear(&mut self) {
        self.retain(|_| false);
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&Pending) -> bool) {
        self.0.retain(|_, pending| {
            let keep = keep(pending);
            if !keep {
                pending.report_uncollected();
            }
            keep
        });
    }

    pub fn cancel(&mut self, id: &str) {
        if let Some(pending) = self.0.remove(id) {
            pending.report_uncollected();
        }
    }

    pub fn expire(&mut self) {
        let now = Instant::now();
        // 已落库的结果允许短暂读取，未完成的请求仍在原始期限关闭。
        self.retain(|p| p.deadline > now || (p.completed_credential() && p.deadline + DELIVERY_GRACE > now));
    }

    pub fn can_insert(&mut self, id: &str) -> bool {
        self.expire();
        !self.0.contains_key(id) && self.0.len() < 8
    }

    pub fn insert(
        &mut self,
        id: String,
        request: BrowserRequest,
        session: BrowserSession,
        preferred_linked_login_id: Option<String>,
        suggested_mfa_id: Option<String>,
        origin_warning: Option<OriginWarning>,
        deadline: Instant,
    ) {
        self.0.insert(
            id,
            Pending {
                request,
                session,
                outcome: None,
                preferred_linked_login_id,
                suggested_mfa_id,
                origin_warning,
                deadline,
            },
        );
    }
}

pub fn rejected(name: &str, message: &str) -> Value {
    json!({"state":"done","error":{"name":name,"message":message}})
}
