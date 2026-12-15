//! Independent reads for revision-based channels. A Flutter receipt, URI or body is never evidence.
use super::*;
#[cfg(target_os="macos")]
use base64::{Engine as _,engine::general_purpose::STANDARD};
type Config=credpivot_core::s3_settings::RevisionCloudSettings;

pub(super) fn valid(t:&Config,q:&Request)->Check<()>{
    if !t.valid()||q.provider.as_deref()!=Some(t.channel.as_str())||!q.live.is_empty()||!q.snapshot.is_empty()||q.archived.is_some(){return Err(INTEGRITY);}
    match t.channel.as_str(){ "dropbox" if q.access.as_ref().is_some_and(|v|token(v))=>Ok(()),
        "cloudkit" if q.access.is_none()=>Ok(()),_=>Err(INTEGRITY)}
}
fn token(v:&str)->bool{!v.is_empty()&&v.len()<=16384&&v.bytes().all(|c|(0x21..=0x7e).contains(&c))}
fn agent(deadline:Instant)->Check<ureq::Agent>{
    if tracing::log::max_level()>=tracing::log::LevelFilter::Debug{return Err(NETWORK);}
    Ok(client_config(deadline.checked_duration_since(Instant::now()).ok_or(NETWORK)?).build().new_agent())
}
pub(super) fn etag(raw:&str)->Check<String>{
    if raw.is_empty()||raw.len()>512||raw.chars().any(char::is_control){return Err(INTEGRITY);}
    Ok(format!("\"{}\"",hex::encode(Sha256::digest(raw.as_bytes()))))
}
fn auth_json(mut r:ureq::http::Response<ureq::Body>)->Check<serde_json::Value>{
    if r.status().as_u16()!=200{return Err(DENIED);}
    let mut buf=Zeroizing::new(Vec::new());r.body_mut().as_reader().take(32769).read_to_end(&mut buf).map_err(|_|NETWORK)?;
    if buf.len()>32768{return Err(LIMIT);}serde_json::from_slice(&buf).map_err(|_|INTEGRITY)
}
pub(super) fn check_owner(t:&Config,q:&Request,deadline:Instant)->Check<Option<Zeroizing<String>>> {
    if t.channel=="cloudkit"{return Ok(None);}
    // A token for another Dropbox App Folder must not prove anything, even for the same
    // account. Exchange the refresh grant for our *bound public client ID* ourselves.
    let refresh=q.access.as_deref().ok_or(DENIED)?;
    let encode=|value:&str|{let mut s=String::new();for c in value.bytes(){if c.is_ascii_alphanumeric()||b"-._~".contains(&c){s.push(c as char)}else{use std::fmt::Write;let _=write!(s,"%{c:02X}");}}s};
    let form=Zeroizing::new(format!("grant_type=refresh_token&client_id={}&refresh_token={}",encode(&t.app),encode(refresh)));
    let mut reply=auth_json(agent(deadline)?.post("https://api.dropboxapi.com/oauth2/token").header("Content-Type","application/x-www-form-urlencoded").send(form.as_bytes()).map_err(|_|NETWORK)?)?;
    if !reply.get("token_type").and_then(|v|v.as_str()).is_some_and(|v|v.eq_ignore_ascii_case("bearer")){return Err(DENIED);}
    let value=reply.get_mut("access_token").map(serde_json::Value::take).ok_or(DENIED)?;
    let serde_json::Value::String(value)=value else{return Err(DENIED)};let access=Zeroizing::new(value);
    if !token(&access){return Err(DENIED);}
    let own=auth_json(agent(deadline)?.post("https://api.dropboxapi.com/2/users/get_current_account").header("Authorization",format!("Bearer {}",access.as_str())).send_empty().map_err(|_|NETWORK)?)?;
    if own.get("account_id").and_then(|v|v.as_str())!=Some(&t.owner){return Err(DENIED);}
    Ok(Some(access))
}
pub(super) fn read(t:&Config,c:&Context,key:&str,is_head:bool,session:Option<&str>,deadline:Instant,dead:&dyn Fn()->bool)->Check<Readback>{
    if dead(){return Err(STALE);}
    if t.channel=="cloudkit"{return ck(t,c,key,is_head,deadline,dead);}
    let access=session.ok_or(DENIED)?;
    let name=format!("/cp-v1-{}{}",hex::encode(Sha256::digest(key.as_bytes())),if key.ends_with(".json"){".json"}else{".ovb"});
    let mut r=agent(deadline)?.post("https://content.dropboxapi.com/2/files/download")
      .header("Authorization",format!("Bearer {access}")).header("Dropbox-API-Arg",json!({"path":name}).to_string()).header("Accept-Encoding","identity")
      .send_empty().map_err(|_|NETWORK)?;
    let st=r.status().as_u16();if st!=200{return Err(if matches!(st,401|403){DENIED}else{STALE});}
    let hdr=r.headers().get("dropbox-api-result").and_then(|v|v.to_str().ok()).filter(|s|s.len()<=8192).ok_or(INTEGRITY)?;
    let m:serde_json::Value=serde_json::from_str(hdr).map_err(|_|INTEGRITY)?;
    if m["path_lower"].as_str()!=Some(&name){return Err(INTEGRITY);}
    let rev=m["rev"].as_str().filter(|v|(9..=128).contains(&v.len())&&v.bytes().all(|c|c.is_ascii_hexdigit())).ok_or(INTEGRITY)?;
    let size=m["size"].as_u64().ok_or(INTEGRITY)?;read_body(st,Some(etag(rev)?),Some(size),r.body_mut().as_reader(),is_head,dead)
}

#[cfg(target_os="macos")]
pub type CloudKitReader=extern "C" fn(*const u8,usize,*mut u8,usize,u32)->isize;
#[cfg(target_os="macos")]static CK:std::sync::OnceLock<CloudKitReader>=std::sync::OnceLock::new();
#[cfg(target_os="macos")]pub fn register_cloudkit_reader(r:CloudKitReader){let _=CK.set(r);}
#[cfg(target_os="macos")]
fn ck(t:&Config,c:&Context,key:&str,is_head:bool,deadline:Instant,dead:&dyn Fn()->bool)->Check<Readback>{
    let cb=CK.get().ok_or(DENIED)?;let millis=deadline.checked_duration_since(Instant::now()).ok_or(NETWORK)?.as_millis().min(20000) as u32;
    let q=serde_json::to_vec(&json!({"app":t.app,"owner":t.owner,"generation":c.generation,"key":key})).map_err(|_|INTEGRITY)?;
    let mut out=vec![0;HEAD_LIMIT*2+4096];let n=cb(q.as_ptr(),q.len(),out.as_mut_ptr(),out.len(),millis);
    if dead(){return Err(STALE);}if n<=0||n as usize>out.len(){return Err(NETWORK);}
    let v:serde_json::Value=serde_json::from_slice(&out[..n as usize]).map_err(|_|INTEGRITY)?;
    let tag=Some(etag(v["revision"].as_str().ok_or(INTEGRITY)?)?);let size=v["size"].as_u64().ok_or(INTEGRITY)?;
    let digest=v["sha256"].as_str().ok_or(INTEGRITY)?;
    if size==0||size>sync::MAX_SYNC_BYTES as u64||digest.len()!=64||!digest.bytes().all(|x|x.is_ascii_hexdigit()){return Err(INTEGRITY);}
    if is_head{
        if size>HEAD_LIMIT as u64{return Err(LIMIT);}let data=STANDARD.decode(v["body"].as_str().ok_or(INTEGRITY)?).map_err(|_|INTEGRITY)?;
        let r=read_body(200,tag,Some(size),data.as_slice(),true,dead)?;if r.digest!=digest{return Err(INTEGRITY);}Ok(r)
    }else{Ok(Readback{tag,body:vec![],digest:digest.into()})}
}
#[cfg(not(target_os="macos"))]fn ck(_:&Config,_:&Context,_:&str,_:bool,_:Instant,_:&dyn Fn()->bool)->Check<Readback>{Err(DENIED)}
