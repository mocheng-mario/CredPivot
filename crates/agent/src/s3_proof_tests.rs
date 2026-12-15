use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    io::{self, Cursor},
    path::PathBuf,
    process::Command,
};
fn signed(date: &str, region: &str) -> String {
    format!("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=FIXTURE%2F{}%2F{region}%2Fs3%2Faws4_request&X-Amz-Date={date}&X-Amz-Expires=90&X-Amz-SignedHeaders=host&X-Amz-Signature={}",&date[..8],"aa".repeat(32))
}
fn req(kind: Purpose, reference: &str, etag: &str) -> Request {
    let channel=std::env::var("CP_TEST_CLOUD_CHANNEL").unwrap_or_else(|_|"aws".into());
    if matches!(channel.as_str(),"dropbox"|"cloudkit") {return Request{purpose:kind,reference:reference.into(),etag:etag.into(),provider:Some(channel.clone()),access:(channel=="dropbox").then(||"fixture-refresh-grant".into()),live:String::new(),snapshot:String::new(),archived:None}}
    let q=signed(&chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string(),if channel=="r2"{"auto"}else{"ap-northeast-1"});
    Request {
        provider:None,access:None,
        purpose: kind,
        reference: reference.into(),
        etag: etag.into(),
        live: q.clone(),
        snapshot: q.clone(),
        archived: (kind == Purpose::Archive).then_some(q),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn local_tls_checks_public_trust_redirects_denial_and_deadline() {
    // No production host override, AWS account, real trust store, or real vault.
    // This test alone supplies its own CA to the same strict client configuration.
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Stdio};
    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let ext="[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Fixture CA\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n[server]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n";
    std::fs::write(dir.join("fixture.cnf"), ext).unwrap();
    let openssl = |args: &[&str]| {
        let out = Command::new("/usr/bin/openssl")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "synthetic certificate setup failed");
    };
    openssl(&[
        "req",
        "-new",
        "-x509",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "1",
        "-config",
        "fixture.cnf",
        "-extensions",
        "ca",
    ]);
    openssl(&[
        "req",
        "-new",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
        "-subj",
        "/CN=localhost",
        "-config",
        "fixture.cnf",
    ]);
    openssl(&[
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-set_serial",
        "2",
        "-out",
        "server.pem",
        "-days",
        "1",
        "-extfile",
        "fixture.cnf",
        "-extensions",
        "server",
    ]);
    let py = r#"import ssl,time
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  if self.path=='/slow':time.sleep(3)
  self.send_response(302 if self.path=='/redirect' else 403 if self.path=='/denied' else 200)
  if self.path=='/redirect':self.send_header('Location','/ok')
  self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'ok')
s=ThreadingHTTPServer(('127.0.0.1',0),H);c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain('server.pem','server.key');s.socket=c.wrap_socket(s.socket,server_side=True)
print(s.server_port,flush=True);s.serve_forever()
"#;
    let child = Command::new("/usr/bin/python3")
        .args(["-I", "-B", "-c", py])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server(child);
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port: u16 = line.trim().parse().unwrap();
    let url = format!("https://127.0.0.1:{port}");
    assert!(
        client_config(Duration::from_secs(2))
            .proxy(None)
            .build()
            .new_agent()
            .get(format!("{url}/ok"))
            .call()
            .is_err(),
        "production trust must reject the fixture CA"
    );
    let ca = ureq::tls::Certificate::from_pem(&std::fs::read(dir.join("ca.pem")).unwrap()).unwrap();
    let local = |duration| {
        client_config(duration)
            .proxy(None)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::new_with_certs(&[ca.clone()]))
                    .build(),
            )
            .build()
            .new_agent()
    };
    let client = local(Duration::from_secs(2));
    assert_eq!(
        client
            .get(format!("{url}/ok"))
            .call()
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .get(format!("{url}/redirect"))
            .call()
            .unwrap()
            .status()
            .as_u16(),
        302
    );
    assert_eq!(
        client
            .get(format!("{url}/denied"))
            .call()
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    let start = Instant::now();
    assert!(local(Duration::from_millis(250))
        .get(format!("{url}/slow"))
        .call()
        .is_err());
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(client
        .get(format!("http://127.0.0.1:{port}/ok"))
        .call()
        .is_err());
}

#[test]
fn grants_and_response_limits_are_closed() {
    let now = chrono::Utc::now();
    let q = signed(&now.format("%Y%m%dT%H%M%SZ").to_string(), "ap-northeast-1");
    assert!(credential(&q, "ap-northeast-1", now.timestamp()).is_ok());
    for bad in [
        format!("{q}&versionId=another"),
        format!("{q}&X-Amz-Expires=90"),
        q.replace("Expires=90", "Expires=900"),
        q.replace("Headers=host", "Headers=range"),
        format!("https://invalid.test/?{q}"),
    ] {
        assert!(credential(&bad, "ap-northeast-1", now.timestamp()).is_err());
    }
    assert!(credential(&q, "eu-west-1", now.timestamp()).is_err());
    assert!(credential(&q, "ap-northeast-1", now.timestamp() + 91).is_err());
    assert!(!format!("{:?}", req(Purpose::Published, "fixture", "\"x\"")).contains("Signature"));
    for (status, key) in [
        (403, DENIED),
        (404, STALE),
        (302, NETWORK),
        (500, NETWORK),
        (206, NETWORK),
    ] {
        assert_eq!(
            read_body(status, None, None, Cursor::new(b"x"), false, &|| false).err(),
            Some(key)
        );
    }
    struct Slow;
    impl Read for Slow {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::TimedOut.into())
        }
    }
    assert_eq!(
        read_body(200, None, None, Slow, false, &|| false).err(),
        Some(NETWORK)
    );
    assert_eq!(
        read_body(
            200,
            None,
            None,
            Cursor::new(vec![0; HEAD_LIMIT + 1]),
            true,
            &|| false
        )
        .err(),
        Some(LIMIT)
    );
    assert_eq!(
        read_body(
            200,
            None,
            Some((sync::MAX_SYNC_BYTES + 1) as u64),
            Cursor::new(b"x"),
            false,
            &|| false
        )
        .err(),
        Some(LIMIT)
    );
}

#[derive(Clone)]
struct Fake {
    live: Vec<u8>,
    archived: Vec<u8>,
    snapshot: Vec<u8>,
    tag: String,
    failure: Option<u16>,
}
impl Fake {
    fn check(&self, c: &Context, q: &Request, dead: &dyn Fn() -> bool) -> Check<()> {
        let prefix = format!("history/protected/v1/{}", c.head.mac);
        let mut calls = Vec::new();
        let outcome = verify(c, q, dead, |key, _, is_head, cancel| {
            calls.push(key.to_owned());
            let bytes = if key == "head.json" {
                &self.live
            } else if key == format!("{prefix}/head.json") {
                &self.archived
            } else if key == format!("{prefix}/snapshot.ovb") || key == c.head.snapshot {
                &self.snapshot
            } else {
                panic!("unexpected object")
            };
            read_body(
                self.failure.unwrap_or(200),
                Some(self.tag.clone()),
                Some(bytes.len() as u64),
                Cursor::new(bytes),
                is_head,
                cancel,
            )
        });
        if outcome.is_ok() {
            assert_eq!(calls.len(), 3);
            assert_eq!(calls[2], "head.json");
        }
        outcome
    }
}
fn raw(v: &mut VaultSession, r: Value) -> crate::Result<Value> {
    crate::sync::handle(v, serde_json::from_value(r).unwrap())
}

#[test]
fn archive_before_apply_and_read_only_restart_confirmation() {
    const KEY: &str = "CREDPIVOT_SYNTHETIC_HISTORY_HOME";
    if std::env::var_os(KEY).is_none() {
        for channel in ["aws","r2","dropbox","cloudkit"]{
            let t=tempfile::tempdir().unwrap();
            let status=Command::new(std::env::current_exe().unwrap()).args(["--exact","s3_proof::tests::archive_before_apply_and_read_only_restart_confirmation","--nocapture"])
              .env("CP_TEST_CLOUD_CHANNEL",channel).env(KEY,t.path()).env("HOME",t.path()).env("TMPDIR",t.path()).env("CREDPIVOT_VAULT_DIR",t.path().join("vault")).status().unwrap();
            assert!(status.success(),"channel {channel}");println!("Verified real encrypted fixture, lock and durable pending: {channel}");
        }
        return;
    }
    let home = PathBuf::from(std::env::var_os(KEY).unwrap());
    assert_eq!(std::env::var_os("HOME").unwrap(), home);
    let path = home.join("vault");
    let mut v = VaultSession::new_at(path.clone());
    let pw = "only-a-synthetic-archive-test";
    let channel=std::env::var("CP_TEST_CLOUD_CHANNEL").unwrap();
    let binding=match channel.as_str(){"r2"=>"credpivot:s3:r2:0123456789abcdef0123456789abcdef:auto:sample-unit:test/vault",
        "dropbox"=>"credpivot:cloud:v1:dropbox:fixtureappkey:dbid:fixtureowner","cloudkit"=>"credpivot:cloud:v1:cloudkit:iCloud.fixture:fixtureowner",_=>"credpivot:s3:aws:ap-northeast-1:sample.unit:test/vault"};
    let loc=hex::encode(Sha256::digest(binding));
    const RESTART: &str = "CREDPIVOT_SYNTHETIC_HISTORY_RESTART";
    if std::env::var_os(RESTART).is_some() {
        // A different OS process opens the same encrypted file. No session receipt crossed restart.
        v.unlock_password(pw).unwrap();
        assert!(v.s3_receipt.is_none());
        let state = raw(&mut v, json!({"type":"sync_status"})).unwrap();
        assert_eq!(state["pending_upload"], true);
        {
            let disconnect=if matches!(channel.as_str(),"aws"|"r2"){"sync_aws_s3_configure"}else{"sync_revision_cloud_configure"};
            let ctx=json!({"vault_id":v.db.as_ref().unwrap().vault_id(),"generation":crate::paths::read_vault_lock_generation()});
            for request in [json!({"type":"sync_disconnect"}), json!({"type":disconnect,"settings":null,"disconnect_location":loc,"disconnect_session":ctx})] {
                v.grant_sensitive_auth();
                let err = raw(&mut v, request).unwrap_err();
                assert!(matches!(err, crate::error::AgentError::Vault(ref text) if text=="sync.s3.confirmPending"));
                assert_eq!(raw(&mut v,json!({"type":"sync_status"})).unwrap(),state);
                assert_eq!(credpivot_core::read_app_settings().unwrap().verified_object_location(),Some(loc.as_str()));
            }
        }
        let auth = raw(
            &mut v,
            json!({"type":"sync_publish_authorize","location":loc,"head":state["pending_head"]}),
        )
        .unwrap();
        assert_eq!(auth["s3_protected_parent"], state["known_head"]["mac"]);
        assert!(raw(
            &mut v,
            json!({"type":"sync_acknowledge","location":loc,"head":state["pending_head"]})
        )
        .is_err());
        assert_eq!(
            raw(&mut v, json!({"type":"sync_status"})).unwrap()["pending_upload"],
            true
        );
        return;
    }
    v.create_vault(pw, None).unwrap();
    v.grant_sensitive_auth();
    let config=match channel.as_str(){
       "r2"=>json!({"region":"auto","account_id":"0123456789abcdef0123456789abcdef","channel":"r2","bucket":"sample-unit","prefix":"test/vault","location":loc}),
       "dropbox"=>json!({"channel":"dropbox","app":"fixtureappkey","owner":"dbid:fixtureowner","location":loc}),
       "cloudkit"=>json!({"channel":"cloudkit","app":"iCloud.fixture","owner":"fixtureowner","location":loc}),
       _=>json!({"region":"ap-northeast-1","channel":"aws","bucket":"sample.unit","prefix":"test/vault","location":loc})};
    let configure=if matches!(channel.as_str(),"aws"|"r2"){"sync_aws_s3_configure"}else{"sync_revision_cloud_configure"};
    raw(
        &mut v,
        json!({"type":configure,"settings":config}),
    )
    .unwrap();
    let old = raw(
        &mut v,
        json!({"type":"sync_prepare","location":loc,"strategy":"local","remote_password":""}),
    )
    .unwrap();
    let old = raw(
        &mut v,
        json!({"type":"sync_apply","host_name":"Fixture","plan_id":old["plan_id"]}),
    )
    .unwrap();
    let wire = serde_json::to_vec(&old["head"]).unwrap();
    let fixture = Fake {
        live: wire.clone(),
        archived: wire,
        snapshot: STANDARD.decode(old["ovb"].as_str().unwrap()).unwrap(),
        tag: "\"old-v\"".into(),
        failure: None,
    };
    let state = Arc::new(Mutex::new(IpcState {
        vault: Arc::new(Mutex::new(v)),
        pending_fills: Default::default(),
        pending_ssh_sessions: Default::default(),
        peer_auth: Default::default(),
        extension_gates: Default::default(),
        extension_gate_pending_session: None,
        shutting_down: false,
    }));
    let prepare = |v: &mut VaultSession| -> String {
        let p=raw(v,json!({"type":"sync_prepare","strategy":"local","remote_password":"","location":loc,"head":old["head"],"remote_ovb":old["ovb"],"s3_etag":"\"old-v\""})).unwrap();
        let id = p["plan_id"].as_str().unwrap();
        assert_eq!(
            raw(v, json!({"type":"sync_s3_history_intent","plan_id":id})).unwrap()["required"],
            true
        );
        id.to_owned()
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let vault=state.lock().await.vault.clone();
        let mut v=vault.lock().await;let id=prepare(&mut v);
        let await_before=raw(&mut v,json!({"type":"sync_status"})).unwrap();
        v.grant_sensitive_auth();
        assert!(raw(&mut v,json!({"type":"sync_apply","plan_id":id,"host_name":"Fixture","s3_proof":true})).is_err());
        assert_eq!(raw(&mut v,json!({"type":"sync_status"})).unwrap(),await_before);drop(v);
        for mode in 0..4 {let mut f=fixture.clone();match mode {0=>f.snapshot=vec![1,2,3],1=>f.archived=b"{}".to_vec(),2=>f.failure=Some(403),_=>f.tag="\"new-v\"".into()}
            let r=req(Purpose::Archive,&id,"\"old-v\"");
            assert!(with_reader(&state,r,move|c,q,d|f.check(c,q,d)).await.is_err());
            assert!(vault.lock().await.s3_receipt.is_none());
        }
        let (started,start)=tokio::sync::oneshot::channel();let (release,pause)=std::sync::mpsc::channel();
        let st=state.clone();let r=req(Purpose::Archive,&id,"\"old-v\"");let f=fixture.clone();
        let worker=tokio::spawn(async move{with_reader(&st,r,move|c,q,d|{started.send(()).unwrap();pause.recv_timeout(Duration::from_secs(8)).unwrap();f.check(c,q,d)}).await});
        start.await.unwrap();
        let result=tokio::time::timeout(Duration::from_secs(2),crate::call_in_process(&state,crate::AgentRequest::Lock)).await.expect("actual lock blocked behind network");
        assert_eq!(serde_json::to_value(result).unwrap()["type"],"ok");
        assert!(!vault.lock().await.unlocked);release.send(()).unwrap();assert!(worker.await.unwrap().is_err());
        let mut v=vault.lock().await;v.unlock_password(pw).unwrap();let id=prepare(&mut v);drop(v);
        let f=fixture.clone();with_reader(&state,req(Purpose::Archive,&id,"\"old-v\""),move|c,q,d|f.check(c,q,d)).await.unwrap();
        let mut v=vault.lock().await;v.grant_sensitive_auth();
        let new=raw(&mut v,json!({"type":"sync_apply","plan_id":id,"host_name":"Fixture"})).unwrap();
        assert_eq!(new["head"]["parent"],old["head"]["revision"]);
        let authorize=|v:&mut VaultSession|raw(v,json!({"type":"sync_publish_authorize","location":loc,"head":new["head"]})).unwrap();
        assert_eq!(authorize(&mut v)["s3_protected_parent"],old["head"]["mac"]);
        let ack=|v:&mut VaultSession|raw(v,json!({"type":"sync_acknowledge","location":loc,"head":new["head"]}));
        assert!(ack(&mut v).is_err());
        v.lock();
        let restart=Command::new(std::env::current_exe().unwrap())
            .args(["--exact","s3_proof::tests::archive_before_apply_and_read_only_restart_confirmation","--nocapture"])
            .env(RESTART,"1").status().unwrap();assert!(restart.success());
        *v=VaultSession::new_at(path.clone());v.unlock_password(pw).unwrap();assert!(v.s3_receipt.is_none());
        assert!(ack(&mut v).is_err());assert_eq!(authorize(&mut v)["s3_protected_parent"],old["head"]["mac"]);
        assert!(raw(&mut v,json!({"type":"sync_prepare","location":loc,"head":new["head"],"remote_ovb":new["ovb"],"remote_password":""})).is_err());
        assert_eq!(raw(&mut v,json!({"type":"sync_status"})).unwrap()["pending_upload"],true);drop(v);
        let id=new["head"]["revision"].as_str().unwrap();
        let fail=fixture.clone();assert!(with_reader(&state,req(Purpose::Published,id,"\"new-v\""),move|c,q,d|fail.check(c,q,d)).await.is_err());
        assert!(ack(&mut *vault.lock().await).is_err());
        let f=Fake{live:serde_json::to_vec(&new["head"]).unwrap(),archived:vec![],snapshot:STANDARD.decode(new["ovb"].as_str().unwrap()).unwrap(),tag:"\"new-v\"".into(),failure:None};
        with_reader(&state,req(Purpose::Published,id,"\"new-v\""),move|c,q,d|f.check(c,q,d)).await.unwrap();
        let mut v=vault.lock().await;ack(&mut v).unwrap();assert_eq!(raw(&mut v,json!({"type":"sync_status"})).unwrap()["pending_upload"],false);
        // A signed but older preview must not change a local vault or even advance its baseline.
        let mut policy=credpivot_core::sync_policy::get(&loc).unwrap();policy.vault.upload=false;
        credpivot_core::sync_policy::set(&loc,policy).unwrap();
        let verify_fixture=Fake{live:serde_json::to_vec(&new["head"]).unwrap(),archived:vec![],snapshot:STANDARD.decode(new["ovb"].as_str().unwrap()).unwrap(),tag:"\"new-v\"".into(),failure:None};
        let prepare_read=|v:&mut VaultSession| {
            let p=raw(v,json!({"type":"sync_prepare","strategy":"merge","location":loc,"head":new["head"],"remote_ovb":new["ovb"],"remote_password":"","s3_etag":"\"new-v\""})).unwrap();
            let id=p["plan_id"].as_str().unwrap().to_owned();let intent=raw(v,json!({"type":"sync_s3_history_intent","plan_id":id})).unwrap();
            assert_eq!(intent["purpose"],"current");assert_eq!(intent["required"],true);id
        };
        let read_apply=|v:&mut VaultSession,id:&str|raw(v,json!({"type":"sync_apply","plan_id":id,"host_name":"Fixture"}));
        let id=prepare_read(&mut v);let before=raw(&mut v,json!({"type":"sync_status"})).unwrap();assert!(read_apply(&mut v,&id).is_err());drop(v);
        for failed in [Fake{tag:"\"other-version\"".into(),..verify_fixture.clone()},Fake{failure:Some(403),..verify_fixture.clone()}]{
            assert!(with_reader(&state,req(Purpose::Current,&id,"\"new-v\""),move|c,q,d|failed.check(c,q,d)).await.is_err());
            let mut v=vault.lock().await;assert!(read_apply(&mut v,&id).is_err());assert_eq!(raw(&mut v,json!({"type":"sync_status"})).unwrap(),before);
        }
        let f=verify_fixture.clone();with_reader(&state,req(Purpose::Current,&id,"\"new-v\""),move|c,q,d|f.check(c,q,d)).await.unwrap();
        let mut v=vault.lock().await;v.lock();v.unlock_password(pw).unwrap();assert!(read_apply(&mut v,&id).is_err());
        let id=prepare_read(&mut v);drop(v);with_reader(&state,req(Purpose::Current,&id,"\"new-v\""),move|c,q,d|verify_fixture.check(c,q,d)).await.unwrap();
        let mut v=vault.lock().await;assert_eq!(read_apply(&mut v,&id).unwrap()["no_upload"],true);assert!(read_apply(&mut v,&id).is_err());
        assert_eq!(raw(&mut v,json!({"type":"sync_status"})).unwrap()["pending_upload"],false);
        // Even with upload enabled, a naturally unchanged (no-upload) merge cannot advance the baseline from an unchecked preview.
        let mut policy=credpivot_core::sync_policy::get(&loc).unwrap();policy.vault.upload=true;credpivot_core::sync_policy::set(&loc,policy).unwrap();
        let natural=prepare_read(&mut v);assert!(read_apply(&mut v,&natural).is_err());
        {
            v.grant_sensitive_auth();
            let ctx=json!({"vault_id":v.db.as_ref().unwrap().vault_id(),"generation":crate::paths::read_vault_lock_generation()});
            for bad in [json!({"vault_id":Uuid::new_v4(),"generation":ctx["generation"]}),json!({"vault_id":ctx["vault_id"],"generation":u64::MAX})] {
                assert!(raw(&mut v,json!({"type":configure,"settings":null,"disconnect_location":loc,"disconnect_session":bad})).is_err());
            }
            assert!(raw(&mut v,json!({"type":configure,"settings":null,"disconnect_location":"stale-other-target","disconnect_session":ctx})).is_err());
            assert_eq!(credpivot_core::read_app_settings().unwrap().verified_object_location(),Some(loc.as_str()));
            let reply=raw(&mut v,json!({"type":configure,"settings":null,"disconnect_location":loc,"disconnect_session":ctx})).unwrap();
            assert_eq!(reply["saved"],true);
            assert!(credpivot_core::read_app_settings().unwrap().verified_object_location().is_none());
            assert_eq!(raw(&mut v,json!({"type":"sync_status"})).unwrap()["connected"],false);
        }
    });
}
