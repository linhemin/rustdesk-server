use hbb_common::tokio::{self, net::TcpListener};
use hbbs::{
    account_db::AccountDb,
    api_server::{build_router, ApiState, NoopOnlineChecker},
    database::Database,
    sync_hub::SyncHub,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::TempDir;

async fn spawn_test_api() -> (String, AccountDb, TempDir) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("test_accounts.sqlite3");
    let db_url = db_path.to_str().unwrap().to_owned();
    std::env::set_var("ADMIN_USERNAME", "admin");
    std::env::set_var("ADMIN_PASSWORD", "testadmin123");
    let db = Database::new(&db_url).await.unwrap();
    let accounts = AccountDb::new(db).await.unwrap();
    let sync_hub = SyncHub::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let std_listener = listener.into_std().unwrap();

    let state = Arc::new(ApiState {
        accounts: accounts.clone(),
        sync_hub,
        online_checker: Arc::new(NoopOnlineChecker),
        server_key: "test-pub-key".to_owned(),
        rendezvous_port: 21116,
        api_port: addr.port(),
    });
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::Server::from_tcp(std_listener)
            .unwrap()
            .serve(app.into_make_service())
            .await;
    });

    (format!("http://{}", addr), accounts, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_account_admin_devices_ab_passwordless_and_live_sync() {
    let (base, accounts, _dir) = spawn_test_api().await;
    let client = reqwest::Client::new();

    // 1. Admin UI & public server-info
    let ui_resp = client.get(format!("{}/admin", base)).send().await.unwrap();
    assert_eq!(ui_resp.status(), 200);
    let ui_html = ui_resp.text().await.unwrap();
    assert!(ui_html.contains("RustDesk ID Server"));
    assert!(ui_html.contains("/admin/assets/admin.js"));
    assert!(!ui_html.contains("onclick="));
    for path in ["/", "/admin/"] {
        let html = client.get(format!("{}{}", base, path)).send().await.unwrap();
        assert_eq!(html.status(), 200);
        assert_eq!(html.text().await.unwrap(), ui_html);
    }
    for (path, content_type) in [
        ("/admin/assets/admin.js", "text/javascript; charset=utf-8"),
        ("/admin/assets/admin.css", "text/css; charset=utf-8"),
    ] {
        let asset = client.get(format!("{}{}", base, path)).send().await.unwrap();
        assert_eq!(asset.status(), 200);
        assert_eq!(asset.headers()["content-type"], content_type);
        assert_eq!(asset.headers()["cache-control"], "no-cache");
        assert!(!asset.text().await.unwrap().is_empty());
    }
    let missing_asset = client.get(format!("{}/admin/assets/missing.js", base)).send().await.unwrap();
    assert_eq!(missing_asset.status(), 404);

    let info: Value = client
        .get(format!("{}/api/server-info", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["require_login"], false);
    assert_eq!(info["same_account_passwordless"], true);

    // 2. Admin login & create users alice + bob
    let admin_login: Value = client
        .post(format!("{}/api/login", base))
        .json(&json!({ "username": "admin", "password": "testadmin123" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_token = admin_login["access_token"].as_str().unwrap().to_owned();
    assert_eq!(admin_login["user"]["is_admin"], true);

    let alice_created = client
        .post(format!("{}/api/admin/users", base))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "alice",
            "display_name": "Alice",
            "password": "alice-password",
            "is_admin": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(alice_created.status(), 201);

    let bob_created = client
        .post(format!("{}/api/admin/users", base))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "bob",
            "display_name": "Bob",
            "password": "bob-password",
            "is_admin": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_created.status(), 201);

    // 3. Alice logs in on Device A (100000001) and Device B (100000002); Bob logs in on Device C (200000001)
    let alice_a: Value = client
        .post(format!("{}/api/login", base))
        .json(&json!({
            "username": "alice",
            "password": "alice-password",
            "id": "100000001",
            "uuid": "uuid-a",
            "deviceInfo": { "name": "Alice-Laptop", "os": "macOS / 14.5" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token_a = alice_a["access_token"].as_str().unwrap().to_owned();

    let alice_b: Value = client
        .post(format!("{}/api/login", base))
        .json(&json!({
            "username": "alice",
            "password": "alice-password",
            "id": "100000002",
            "uuid": "uuid-b",
            "deviceInfo": { "name": "Alice-Desktop", "os": "Windows / 11" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token_b = alice_b["access_token"].as_str().unwrap().to_owned();

    let bob_c: Value = client
        .post(format!("{}/api/login", base))
        .json(&json!({
            "username": "bob",
            "password": "bob-password",
            "id": "200000001",
            "uuid": "uuid-c",
            "deviceInfo": { "name": "Bob-PC", "os": "Linux" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _token_c = bob_c["access_token"].as_str().unwrap().to_owned();

    // Device sysinfo & heartbeat
    let sys_text = client
        .post(format!("{}/api/sysinfo", base))
        .json(&json!({
            "id": "100000002",
            "uuid": "uuid-b",
            "hostname": "Alice-Desktop-Host",
            "username": "alice_win",
            "os": "Windows / 11",
            "version": "1.4.0"
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(sys_text, "SYSINFO_UPDATED");

    // 4. My Devices (/api/peers) returns Alice's devices with same_account=true
    let peers_resp: Value = client
        .get(format!("{}/api/peers?current=1&pageSize=100&accessible=&status=1", base))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(peers_resp["total"], 2);
    let peers_arr = peers_resp["data"].as_array().unwrap();
    assert!(peers_arr.iter().all(|p| p["user_name"] == "alice" && p["same_account"] == true));

    // 5. Same-account passwordless grant & single-use verify
    let grant_resp: Value = client
        .post(format!("{}/api/auth/same-account-grant", base))
        .bearer_auth(&token_a)
        .json(&json!({ "peer_id": "100000002", "my_id": "100000001" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grant_resp["allowed"], true);
    let grant_token = grant_resp["grant_token"].as_str().unwrap().to_owned();

    // First verify succeeds
    let verify_ok: Value = client
        .post(format!("{}/api/auth/same-account-verify", base))
        .bearer_auth(&token_b)
        .json(&json!({ "grant_token": grant_token, "peer_id": "100000002", "peer_uuid": "uuid-b" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_ok["valid"], true);
    assert_eq!(verify_ok["user_name"], "alice");

    // Replay verify fails
    let verify_replay = client
        .post(format!("{}/api/auth/same-account-verify", base))
        .bearer_auth(&token_b)
        .json(&json!({ "grant_token": grant_token, "peer_id": "100000002", "peer_uuid": "uuid-b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_replay.status(), 403);

    // Cross-account grant fails (Alice -> Bob's device)
    let cross_grant = client
        .post(format!("{}/api/auth/same-account-grant", base))
        .bearer_auth(&token_a)
        .json(&json!({ "peer_id": "200000001", "my_id": "100000001" }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_grant.status(), 403);

    // 6. Mandatory login policy enforcement on rendezvous access
    assert_eq!(
        accounts.check_rendezvous_access("", "100000002").await.unwrap(),
        None
    );
    let updated_settings = client
        .put(format!("{}/api/admin/settings", base))
        .bearer_auth(&admin_token)
        .json(&json!({
            "require_login": true,
            "allow_registration": false,
            "same_account_passwordless": true,
            "site_title": "Corp ID Server"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(updated_settings.status(), 200);
    assert_eq!(
        accounts.check_rendezvous_access("", "100000002").await.unwrap(),
        Some("Login required by server")
    );
    assert_eq!(
        accounts
            .check_rendezvous_access("bad-token", "100000002")
            .await
            .unwrap(),
        Some("Invalid or expired login token")
    );
    assert_eq!(
        accounts
            .check_rendezvous_access(&token_a, "100000002")
            .await
            .unwrap(),
        None
    );

    // 7. Address Book v2 & Live Remark Sync (Long-Poll + SSE while idle)
    let personal_ab: Value = client
        .post(format!("{}/api/ab/personal", base))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ab_guid = personal_ab["guid"].as_str().unwrap().to_owned();

    let add_peer = client
        .post(format!("{}/api/ab/peer/add/{}", base, ab_guid))
        .bearer_auth(&token_a)
        .json(&json!({
            "id": "100000002",
            "username": "alice_win",
            "hostname": "Alice-Desktop-Host",
            "platform": "Windows",
            "alias": "Office PC",
            "tags": ["work"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_peer.status(), 200);

    let sync_state: Value = client
        .get(format!("{}/api/sync/state", base))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let since_rev = sync_state["revision"].as_i64().unwrap();

    // Device B sits idle waiting on long-poll while Device A updates remark
    let poll_client = client.clone();
    let poll_url = format!("{}/api/sync/poll?since={}&timeout=5", base, since_rev);
    let poll_tok = token_b.clone();
    let poll_handle = tokio::spawn(async move {
        poll_client
            .get(poll_url)
            .bearer_auth(&poll_tok)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let remark_put = client
        .put(format!("{}/api/remarks/100000002", base))
        .bearer_auth(&token_a)
        .json(&json!({ "alias": "Studio Workstation", "note": "4K monitor" }))
        .send()
        .await
        .unwrap();
    assert_eq!(remark_put.status(), 200);

    let poll_res = poll_handle.await.unwrap();
    assert_eq!(poll_res["changed"], true);
    let pushed_remarks = poll_res["remarks"].as_array().unwrap();
    assert_eq!(pushed_remarks.len(), 1);
    assert_eq!(pushed_remarks[0]["peer_id"], "100000002");
    assert_eq!(pushed_remarks[0]["alias"], "Studio Workstation");
    assert_eq!(pushed_remarks[0]["note"], "4K monitor");

    // Verify synced remark is reflected in both /api/ab/peers and /api/peers
    let ab_peers: Value = client
        .post(format!("{}/api/ab/peers?current=1&pageSize=100&ab={}", base, ab_guid))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ab_peers["data"][0]["alias"], "Studio Workstation");
    assert_eq!(ab_peers["data"][0]["note"], "4K monitor");

    // 7b. SSE live stream receives remark_updated while client sits idle
    let mut sse_resp = client
        .get(format!("{}/api/sync/events?token={}", base, token_b))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), 200);
    // Read initial connected event
    let first_chunk = tokio::time::timeout(std::time::Duration::from_secs(3), sse_resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_str = String::from_utf8_lossy(&first_chunk);
    assert!(
        first_str.contains("event:connected") || first_str.contains("event: connected"),
        "got: {}",
        first_str
    );

    // Trigger remark update from Device A
    let remark_put2 = client
        .put(format!("{}/api/ab/peer/update/{}", base, ab_guid))
        .bearer_auth(&token_a)
        .json(&json!({ "id": "100000002", "alias": "Live SSE Alias" }))
        .send()
        .await
        .unwrap();
    assert_eq!(remark_put2.status(), 200);

    let live_chunk = tokio::time::timeout(std::time::Duration::from_secs(3), sse_resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let live_str = String::from_utf8_lossy(&live_chunk);
    assert!(
        (live_str.contains("event:remark_updated") || live_str.contains("event: remark_updated"))
            && live_str.contains("Live SSE Alias"),
        "expected SSE remark_updated, got: {}",
        live_str
    );

    // 8. Logout revokes token and unbinds Device B
    let logout_res = client
        .post(format!("{}/api/logout", base))
        .bearer_auth(&token_b)
        .json(&json!({ "id": "100000002", "uuid": "uuid-b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(logout_res.status(), 200);

    let after_logout = client
        .get(format!("{}/api/currentUser", base))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), 401);

    // After Device B logs out, same-account grant to Device B is refused
    let grant_after_logout = client
        .post(format!("{}/api/auth/same-account-grant", base))
        .bearer_auth(&token_a)
        .json(&json!({ "peer_id": "100000002", "my_id": "100000001" }))
        .send()
        .await
        .unwrap();
    assert_eq!(grant_after_logout.status(), 403);

    // 9. Security & bug regression checks:
    // 9a. Cross-account bind hijack refused (Bob cannot claim Alice's Device A without matching UUID)
    let hijack_login = client
        .post(format!("{}/api/login", base))
        .json(&json!({
            "username": "bob",
            "password": "bob-password",
            "id": "100000001",
            "uuid": "forged-uuid"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(hijack_login.status(), 200);
    let dev_a = accounts.get_device("100000001").await.unwrap().unwrap();
    assert_eq!(dev_a.user_name, "alice");
    assert_eq!(dev_a.uuid, "uuid-a");

    // 9b. Unauthenticated sysinfo with wrong UUID refused (403)
    let bad_sysinfo = client
        .post(format!("{}/api/sysinfo", base))
        .json(&json!({
            "id": "100000001",
            "uuid": "attacker-uuid",
            "hostname": "Spoofed"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sysinfo.status(), 403);

    // 9c. Unauthenticated audit forgery refused (401)
    let bad_audit = client
        .post(format!("{}/api/audit/conn", base))
        .json(&json!({ "id": "100000001", "action": "forged" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_audit.status(), 401);

    // 9d. Last active admin cannot be demoted
    let admin_user = accounts.get_user_by_name("admin").await.unwrap().unwrap();
    let demote_last_admin = client
        .put(format!("{}/api/admin/users/{}", base, admin_user.guid))
        .bearer_auth(&admin_token)
        .json(&json!({ "is_admin": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(demote_last_admin.status(), 400);

    // 9e. Password reset revokes existing sessions
    let alice_user = accounts.get_user_by_name("alice").await.unwrap().unwrap();
    let reset_pw = client
        .put(format!("{}/api/admin/users/{}", base, alice_user.guid))
        .bearer_auth(&admin_token)
        .json(&json!({ "password": "new-alice-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_pw.status(), 200);
    let stale_check = client
        .get(format!("{}/api/currentUser", base))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(stale_check.status(), 401);
}
