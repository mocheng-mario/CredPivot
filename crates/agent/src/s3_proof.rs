//! Agent-owned proof of AWS storage. The UI supplies only short-lived query signatures;
//! host, bucket, prefix, object keys, expected bytes and the one-shot authority come from Rust.
use crate::{vault_session::VaultSession, AgentResponse, IpcState};
use credpivot_core::{
    s3_settings::{S3Settings,RevisionCloudSettings},
    sync::{self, Head},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    io::Read,
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const INTEGRITY: &str = "sync.errors.integrity";
const STALE: &str = "sync.s3.changed";
const NETWORK: &str = "sync.errors.network";
const DENIED: &str = "sync.errors.forbidden";
const LOCKED: &str = "sync.errors.locked";
const LIMIT: &str = "sync.s3.size";
const HEAD_LIMIT: usize = 64 * 1024;
const GRANT_SECONDS: i64 = 90;
static WORKER: Semaphore = Semaphore::const_new(1);
type Check<T> = Result<T, &'static str>;

#[cfg(test)]
#[path = "s3_proof_tests.rs"]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Archive,
    Published,
    Current, // Read-only proof of the head already authenticated by sync_prepare.
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub purpose: Purpose,
    pub reference: String,
    pub etag: String,
    #[serde(default)] pub live: String,
    #[serde(default)] pub snapshot: String,
    #[serde(default)] pub provider: Option<String>,
    #[serde(default,rename="refresh_grant")] pub access: Option<String>,
    pub archived: Option<String>,
}
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("S3ReadProof([REDACTED])")
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        if let Some(s)=&mut self.access{s.zeroize();}
        self.live.zeroize();
        self.snapshot.zeroize();
        if let Some(s) = &mut self.archived {
            s.zeroize();
        }
    }
}

#[derive(Clone,PartialEq)]
enum Target {S3(S3Settings),Revision(RevisionCloudSettings)}
impl Target {fn location(&self)->&str{match self{Self::S3(t)=>&t.location,Self::Revision(t)=>&t.location}}}
#[path="revision_proof.rs"] mod revision;
#[cfg(target_os="macos")] pub use revision::{CloudKitReader,register_cloudkit_reader};

#[derive(Clone, PartialEq)]
struct Context {
    target: Target,
    purpose: Purpose,
    reference: String,
    head: Head,
    etag: String,
    vault: Uuid,
    generation: u64,
}
pub(crate) struct Receipt {
    ctx: Context,
    checked: Instant,
}
impl fmt::Debug for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("S3ReadReceipt([REDACTED])")
    }
}
impl Receipt {
    pub(crate) fn authorizes(
        &self,
        purpose: Purpose,
        id: &str,
        location: &str,
        head: &Head,
        etag: Option<&str>,
        vault: Uuid,
    ) -> bool {
        self.checked.elapsed() < Duration::from_secs(if purpose==Purpose::Current {5} else {45})
            && self.ctx.purpose == purpose
            && self.ctx.reference == id
            && self.ctx.head == *head
            && self.ctx.target.location() == location
            && self.ctx.vault == vault
            && self.ctx.generation == crate::paths::read_vault_lock_generation()
            && etag.is_none_or(|s| s == self.ctx.etag)
    }
}
pub(crate) fn strong_etag(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=202).contains(&b.len())
        && b.first() == Some(&b'"')
        && b.last() == Some(&b'"')
        && b[1..b.len() - 1]
            .iter()
            .all(|c| *c == 0x21 || (0x23..=0x7e).contains(c))
}
fn context(v: &VaultSession, purpose: Purpose, reference: &str, etag: &str) -> Check<Context> {
    if !v.unlocked_for_read_only_check() {
        return Err(LOCKED);
    }
    if !strong_etag(etag) || Uuid::parse_str(reference).is_err() {
        return Err(STALE);
    }
    let db = v.db.as_ref().ok_or(LOCKED)?;
    let conf=credpivot_core::read_app_settings().map_err(|_|STALE)?;
    let target=match (conf.aws_s3,conf.revision_cloud){(Some(s),None) if s.valid()=>Target::S3(s),(None,Some(s)) if s.valid()=>Target::Revision(s),_=>return Err(STALE)};
    let policy = credpivot_core::sync_policy::get(target.location()).map_err(|_|STALE)?
        .vault;
    if !policy.download || (purpose!=Purpose::Current && !policy.upload) {
        return Err("sync.policy.disabled");
    }
    let head = match purpose {
        Purpose::Current => {
            let p=v.sync_plan.as_ref().filter(|p| p.id==reference && p.location==target.location()
                && p.s3_preflight_ready && (p.download_only || p.no_upload) && p.s3_preview_etag.as_deref()==Some(etag)).ok_or(STALE)?;
            p.remote_head.clone().ok_or(STALE)?
        }
        Purpose::Archive => {
            let p = v
                .sync_plan
                .as_ref()
                .filter(|p| {
                    p.id == reference
                        && p.location == target.location()
                        && p.preserve_previous
                        && !p.download_only
                        && !p.no_upload
                        && p.s3_preview_etag.as_deref() == Some(etag)
                })
                .ok_or(STALE)?;
            // prepare has verified the head HMAC and decrypted the matching original OVB (including cross-vault merges).
            p.remote_head.clone().ok_or(INTEGRITY)?
        }
        Purpose::Published => {
            let (pending, base, marker) = sync::s3_pending(db.conn(), target.location())
                .map_err(|_| STALE)?
                .ok_or(STALE)?;
            if pending.revision != reference {
                return Err(STALE);
            }
            let cfg = credpivot_core::read_vault_json(&v.vault_dir).map_err(|_| STALE)?;
            let protected = sync::authorize_publish(db.conn(), &cfg, target.location(), &pending)
                .map_err(|_| STALE)?;
            if protected
                && base
                    .as_ref()
                    .is_some_and(|h| marker.as_deref() != Some(h.mac.as_str()))
            {
                return Err(INTEGRITY);
            }
            pending
        }
    };
    sync::validate_head(&head).map_err(|_| INTEGRITY)?;
    Ok(Context {
        target,
        purpose,
        reference: reference.into(),
        head,
        etag: etag.into(),
        vault: db.vault_id(),
        generation: crate::paths::read_vault_lock_generation(),
    })
}

// Accept no URL, arbitrary headers, S3 subresources, response overrides, alternate versions,
// or duplicate query names. AWS itself checks the SigV4 for our chosen method/host/path.
fn credential<'a>(query: &'a str, region: &str, now: i64) -> Check<&'a str> {
    if query.len() > 24576
        || !query
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.~%&=".contains(&c))
    {
        return Err(INTEGRITY);
    }
    let mut q = HashMap::new();
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').ok_or(INTEGRITY)?;
        if v.is_empty()
            || !matches!(
                k,
                "X-Amz-Algorithm"
                    | "X-Amz-Credential"
                    | "X-Amz-Date"
                    | "X-Amz-Expires"
                    | "X-Amz-SignedHeaders"
                    | "X-Amz-Security-Token"
                    | "X-Amz-Signature"
            )
            || q.insert(k, v).is_some()
        {
            return Err(INTEGRITY);
        }
    }
    let get = |k: &str| q.get(k).copied().ok_or(INTEGRITY);
    let date = get("X-Amz-Date")?;
    let scope = get("X-Amz-Credential")?;
    let sig = get("X-Amz-Signature")?;
    let ttl: i64 = get("X-Amz-Expires")?.parse().map_err(|_| INTEGRITY)?;
    if get("X-Amz-Algorithm")? != "AWS4-HMAC-SHA256"
        || get("X-Amz-SignedHeaders")? != "host"
        || !(1..=GRANT_SECONDS).contains(&ttl)
        || sig.len() != 64
        || !sig.bytes().all(|c| c.is_ascii_hexdigit())
        || date.len() != 16
    {
        return Err(INTEGRITY);
    }
    let issued = chrono::NaiveDateTime::parse_from_str(date, "%Y%m%dT%H%M%SZ")
        .map_err(|_| INTEGRITY)?
        .and_utc()
        .timestamp();
    if issued > now + 10 || issued + ttl <= now {
        return Err(STALE);
    }
    let id = scope.split_once("%2F").ok_or(INTEGRITY)?.0;
    if id.len() < 4
        || id.len() > 128
        || !id.bytes().all(|b| b.is_ascii_alphanumeric())
        || scope != format!("{id}%2F{}%2F{region}%2Fs3%2Faws4_request", &date[..8])
    {
        return Err(INTEGRITY);
    }
    Ok(scope)
}
struct Readback {
    tag: Option<String>,
    body: Vec<u8>,
    digest: String,
}
fn read_body(
    status: u16,
    tag: Option<String>,
    declared: Option<u64>,
    mut body: impl Read,
    head: bool,
    cancelled: &dyn Fn() -> bool,
) -> Check<Readback> {
    match status {
        200 => {}
        401 | 403 => return Err(DENIED),
        404 | 409 | 412 => return Err(STALE),
        _ => return Err(NETWORK),
    }
    let limit = if head {
        HEAD_LIMIT
    } else {
        sync::MAX_SYNC_BYTES
    };
    if declared.is_some_and(|n| n > limit as u64) {
        return Err(LIMIT);
    }
    let mut buf = [0u8; 32768];
    let mut total = 0usize;
    let mut digest = Sha256::new();
    let mut bytes = Vec::new();
    loop {
        if cancelled() {
            return Err(STALE);
        }
        let n = body.read(&mut buf).map_err(|_| NETWORK)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n).filter(|n| *n <= limit).ok_or(LIMIT)?;
        digest.update(&buf[..n]);
        if head {
            bytes.extend_from_slice(&buf[..n]);
        }
    }
    if total == 0 || declared.is_some_and(|n| n != total as u64) {
        return Err(INTEGRITY);
    }
    Ok(Readback {
        tag,
        body: bytes,
        digest: hex::encode(digest.finalize()),
    })
}
fn client_config(remaining: Duration) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(remaining))
        .timeout_connect(Some(Duration::from_secs(8)))
}
fn https(
    ctx: &Context,
    key: &str,
    query: &str,
    head: bool,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Check<Readback> {
    // ureq's DEBUG/TRACE wire diagnostics can contain its URI. The app does not install a log
    // facade logger; refuse signed requests if verbose external logging is enabled.
    if tracing::log::max_level() >= tracing::log::LevelFilter::Debug {
        return Err(NETWORK);
    }
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(NETWORK)?;
    let agent = client_config(remaining).build().new_agent();
    let Target::S3(t)=&ctx.target else{return Err(INTEGRITY)};
    let url = Zeroizing::new(format!(
        "https://{}/{}/{}/{}?{}",
        t.official_host().ok_or(INTEGRITY)?, t.bucket, t.prefix, key, query
    ));
    let mut response = agent
        .get(url.as_str())
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(|_| NETWORK)?;
    let tag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let declared = response
        .headers()
        .get("content-length")
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or(INTEGRITY)
        })
        .transpose()?;
    let status = response.status().as_u16();
    read_body(
        status,
        tag,
        declared,
        response.body_mut().as_reader(),
        head,
        cancelled,
    )
}
fn verify(
    ctx: &Context,
    q: &Request,
    cancelled: &dyn Fn() -> bool,
    mut get: impl FnMut(&str, &str, bool, &dyn Fn() -> bool) -> Check<Readback>,
) -> Check<()> {
    let prefix=format!("history/protected/v1/{}",ctx.head.mac);
    let (head_key,head_query,snapshot_key)=match &ctx.target {
       Target::S3(t)=>{
          if q.provider.is_some()||q.access.is_some(){return Err(INTEGRITY);}
          let now=chrono::Utc::now().timestamp();let signer=credential(&q.live,&t.region,now)?;
          if credential(&q.snapshot,&t.region,now)?!=signer{return Err(INTEGRITY);}
          match(ctx.purpose,&q.archived){
            (Purpose::Archive,Some(a)) if credential(a,&t.region,now)?==signer=>(format!("{prefix}/head.json"),a.as_str(),format!("{prefix}/snapshot.ovb")),
            (Purpose::Published|Purpose::Current,None)=>("head.json".into(),q.live.as_str(),ctx.head.snapshot.clone()),_=>return Err(INTEGRITY)}
       }
       Target::Revision(t)=>{
          revision::valid(t,q)?;
          if ctx.purpose==Purpose::Archive{(format!("{prefix}/head.json"),"",format!("{prefix}/snapshot.ovb"))}
          else{("head.json".into(),"",ctx.head.snapshot.clone())}
       }
    };
    if cancelled() {
        return Err(STALE);
    }
    let first = get(&head_key, head_query, true, cancelled)?;
    let decoded: Head = serde_json::from_slice(&first.body).map_err(|_| INTEGRITY)?;
    if decoded != ctx.head
        || (ctx.purpose != Purpose::Archive && first.tag.as_deref() != Some(&ctx.etag))
    {
        return Err(STALE);
    }
    if cancelled() {
        return Err(STALE);
    }
    let blob = get(&snapshot_key, &q.snapshot, false, cancelled)?;
    if blob.digest != ctx.head.sha256 {
        return Err(INTEGRITY);
    }
    if cancelled() {
        return Err(STALE);
    }
    let live = get("head.json", &q.live, true, cancelled)?;
    if live.tag.as_deref() != Some(&ctx.etag) || first.body != live.body || cancelled() {
        return Err(STALE);
    }
    Ok(())
}
async fn with_reader(
    state: &Arc<Mutex<IpcState>>,
    req: Request,
    run: impl FnOnce(&Context, &Request, &dyn Fn() -> bool) -> Check<()> + Send + 'static,
) -> Check<()> {
    let vault = {
        let s = state.lock().await;
        if s.shutting_down {
            return Err(LOCKED);
        }
        s.vault.clone()
    };
    let (ctx, epoch, ticket) = {
        let mut v = vault.lock().await;
        if req.purpose==Purpose::Current && v.sync_plan.as_ref().is_some_and(|p|p.id==req.reference) { v.s3_receipt=None; }
        let c = context(&v, req.purpose, &req.reference, &req.etag)?;
        (
            c,
            v.rehearsal_epoch.clone(),
            v.rehearsal_epoch.load(Ordering::Acquire),
        )
    };
    let permit = WORKER.try_acquire().map_err(|_| "sync.errors.network")?;
    let checked = ctx.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let dead = || epoch.load(Ordering::Acquire) != ticket;
        if dead() {
            return Err(LOCKED);
        }
        run(&checked, &req, &dead)
    })
    .await
    .map_err(|_| NETWORK)??;
    let st = state.lock().await;
    if st.shutting_down {
        return Err(LOCKED);
    }
    let mut v = vault.lock().await;
    if v.rehearsal_epoch.load(Ordering::Acquire) != ticket
        || context(&v, ctx.purpose, &ctx.reference, &ctx.etag)? != ctx
    {
        return Err(STALE);
    }
    v.s3_receipt = Some(Receipt {
        ctx,
        checked: Instant::now(),
    });
    Ok(())
}
pub(crate) async fn respond(state: &Arc<Mutex<IpcState>>, req: Request) -> AgentResponse {
    let current_id=(req.purpose==Purpose::Current).then(||req.reference.clone());
    let res=with_reader(state,req,|ctx,q,dead|{
        let deadline=Instant::now()+Duration::from_secs(70);
        match &ctx.target{
            Target::S3(_)=>verify(ctx,q,dead,|k,s,h,c|https(ctx,k,s,h,deadline,c)),
            Target::Revision(t)=>{revision::valid(t,q)?;let a=revision::check_owner(t,q,deadline)?;
              verify(ctx,q,dead,|k,_,h,c|revision::read(t,ctx,k,h,a.as_ref().map(|v|v.as_str()),deadline,c))}
        }
    }).await;
    match res {
        Ok(()) => AgentResponse::ok(json!({"verified":true})),
        Err(k) => {
            // An unavailable or changed remote cannot authorize a subsequent local write from this preview.
            if let Some(id)=current_id {
                let vault=state.lock().await.vault.clone();let mut v=vault.lock().await;
                if v.sync_plan.as_ref().is_some_and(|p|p.id==id) {v.sync_plan=None;v.s3_receipt=None;}
            }
            AgentResponse::err("sync_error", k)
        },
    }
}
