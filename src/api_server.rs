use crate::{
    account_db::{
        AbPeerRecord, AccountDb, AuthenticatedSession, DeviceRecord, ServerSettings,
        MAX_PEER_ONE_AB, SAME_ACCOUNT_GRANT_TTL_SECS,
    },
    sync_hub::{SyncEvent, SyncHub},
};
use async_trait::async_trait;
use axum::{
    extract::{Extension, Path, Query},
    http::{HeaderMap, Method, StatusCode},
    response::{
        sse::{Event as SseEvent, KeepAlive, Sse},
        Html, IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Json, Router,
};
use hbb_common::{
    futures::stream::Stream,
    log,
    tokio::{self, net::TcpListener, time::Duration},
    ResultType,
};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tower_http::cors::{Any, CorsLayer};

pub const DEFAULT_API_PORT: u16 = 21114;
const HEARTBEAT_ONLINE_WINDOW_SECS: i64 = 45;
const ADMIN_UI_HTML: &str = include_str!("../admin/dist/index.html");
const ADMIN_UI_JS: &str = include_str!("../admin/dist/assets/admin.js");
const ADMIN_UI_CSS: &str = include_str!("../admin/dist/assets/admin.css");

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[async_trait]
pub trait OnlineChecker: Send + Sync {
    async fn is_online(&self, peer_id: &str) -> bool;
    async fn online_peer_ids(&self) -> HashSet<String>;
}

#[derive(Default)]
pub struct NoopOnlineChecker;

#[async_trait]
impl OnlineChecker for NoopOnlineChecker {
    async fn is_online(&self, _peer_id: &str) -> bool {
        false
    }
    async fn online_peer_ids(&self) -> HashSet<String> {
        HashSet::new()
    }
}

pub struct ApiState {
    pub accounts: AccountDb,
    pub sync_hub: SyncHub,
    pub online_checker: Arc<dyn OnlineChecker>,
    pub server_key: String,
    pub rendezvous_port: i32,
    pub api_port: u16,
}

impl ApiState {
    async fn is_device_online(&self, dev: &DeviceRecord, online_set: Option<&HashSet<String>>) -> bool {
        if let Some(set) = online_set {
            if set.contains(&dev.peer_id) {
                return true;
            }
        } else if self.online_checker.is_online(&dev.peer_id).await {
            return true;
        }
        dev.last_heartbeat_at > 0 && now_secs() - dev.last_heartbeat_at <= HEARTBEAT_ONLINE_WINDOW_SECS
    }
}

pub fn build_router(state: Arc<ApiState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(Any);

    Router::new()
        // Admin Web UI
        .route("/", get(admin_ui_index))
        .route("/admin", get(admin_ui_index))
        .route("/admin/", get(admin_ui_index))
        .route("/admin/assets/admin.js", get(admin_ui_js))
        .route("/admin/assets/admin.css", get(admin_ui_css))
        // Public server & auth endpoints
        .route("/api/server-info", get(get_server_info))
        .route("/api/login-options", get(get_login_options))
        .route("/api/login", post(post_login))
        .route("/api/register", post(post_register))
        .route("/api/logout", post(post_logout))
        .route("/api/currentUser", post(post_current_user).get(get_current_user))
        // Same-account passwordless remote control endpoints
        .route("/api/auth/same-account-check", post(post_same_account_check))
        .route("/api/auth/same-account-grant", post(post_same_account_grant))
        .route("/api/auth/same-account-verify", post(post_same_account_verify))
        // My Devices & Accessible Users/Groups
        .route("/api/peers", get(get_peers))
        .route("/api/users", get(get_users))
        .route("/api/device-group/accessible", get(get_accessible_device_groups))
        // Device telemetry & audit
        .route("/api/sysinfo", post(post_sysinfo))
        .route("/api/sysinfo_ver", post(post_sysinfo_ver))
        .route("/api/heartbeat", post(post_heartbeat))
        .route("/api/audit/conn", post(post_audit_conn))
        .route("/api/audit/file", post(post_audit_file))
        .route("/api/audit/alarm", post(post_audit_alarm))
        // Address Book v2
        .route("/api/ab/settings", post(post_ab_settings))
        .route("/api/ab/personal", post(post_ab_personal))
        .route("/api/ab/shared/profiles", post(post_ab_shared_profiles))
        .route("/api/ab/peers", post(post_ab_peers))
        .route("/api/ab/tags/:guid", post(post_ab_tags))
        .route("/api/ab/peer/add/:guid", post(post_ab_peer_add))
        .route("/api/ab/peer/update/:guid", put(put_ab_peer_update))
        .route("/api/ab/peer/:guid", delete(delete_ab_peers))
        .route("/api/ab/tag/add/:guid", post(post_ab_tag_add))
        .route("/api/ab/tag/rename/:guid", put(put_ab_tag_rename))
        .route("/api/ab/tag/update/:guid", put(put_ab_tag_update))
        .route("/api/ab/tag/:guid", delete(delete_ab_tags))
        // Address Book legacy
        .route("/api/ab", get(get_legacy_ab).post(post_legacy_ab))
        .route("/api/ab/get", post(get_legacy_ab))
        // Live remark & account sync
        .route("/api/remarks", get(get_remarks))
        .route("/api/remarks/:peer_id", put(put_remark))
        .route("/api/sync/state", get(get_sync_state))
        .route("/api/sync/events", get(get_sync_events))
        .route("/api/sync/poll", get(get_sync_poll))
        // Admin API
        .route("/api/admin/overview", get(admin_overview))
        .route("/api/admin/settings", get(admin_get_settings).put(admin_put_settings))
        .route("/api/admin/users", get(admin_list_users).post(admin_create_user))
        .route(
            "/api/admin/users/:guid",
            put(admin_update_user).delete(admin_delete_user),
        )
        .route("/api/admin/devices", get(admin_list_devices))
        .route(
            "/api/admin/devices/:peer_id",
            put(admin_update_device).delete(admin_delete_device),
        )
        .route("/api/admin/remarks", get(admin_list_remarks).put(admin_put_remark))
        .route("/api/admin/audits", get(admin_list_audits))
        .route("/api/admin/password", post(admin_change_password))
        .layer(Extension(state))
        .layer(cors)
}

pub async fn start_api_server(
    bind_addr: Option<IpAddr>,
    api_port: u16,
    state: Arc<ApiState>,
) -> ResultType<()> {
    let ip = bind_addr.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let addr = SocketAddr::new(ip, api_port);
    let listener = TcpListener::bind(addr).await?;
    let std_listener = listener.into_std()?;
    let local_addr = std_listener.local_addr()?;
    log::info!(
        "HTTP API & Admin Panel listening on http://{}",
        local_addr
    );
    let app = build_router(state);
    axum::Server::from_tcp(std_listener)?
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn extract_bearer(headers: &HeaderMap, query_token: Option<&str>) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let tok = rest.trim();
            if !tok.is_empty() {
                return Some(tok.to_owned());
            }
        }
    }
    query_token
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
}

async fn require_auth(
    state: &ApiState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<AuthenticatedSession, Response> {
    let Some(token) = extract_bearer(headers, query_token) else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "Unauthorized"));
    };
    match state.accounts.authenticate_token(&token).await {
        Ok(Some(sess)) => Ok(sess),
        Ok(None) => Err(json_err(StatusCode::UNAUTHORIZED, "Invalid or expired token")),
        Err(e) => Err(json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

async fn require_admin(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<AuthenticatedSession, Response> {
    let sess = require_auth(state, headers, None).await?;
    if !sess.user.is_admin {
        return Err(json_err(StatusCode::FORBIDDEN, "Admin required!"));
    }
    Ok(sess)
}

fn client_ip_from_headers(headers: &HeaderMap) -> String {
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(first) = xff.split(',').next() {
            let trimmed = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
        .to_owned()
}

async fn admin_ui_index() -> Html<&'static str> {
    Html(ADMIN_UI_HTML)
}

// Keep assets in the binary, just like the old UI: no Node process or filesystem
// deployment is required. Revalidate fixed filenames after a server upgrade.
async fn admin_ui_js() -> impl IntoResponse {
    ([("content-type", "text/javascript; charset=utf-8"), ("cache-control", "no-cache")], ADMIN_UI_JS)
}

async fn admin_ui_css() -> impl IntoResponse {
    ([("content-type", "text/css; charset=utf-8"), ("cache-control", "no-cache")], ADMIN_UI_CSS)
}

async fn get_server_info(Extension(state): Extension<Arc<ApiState>>) -> Response {
    match state.accounts.get_settings().await {
        Ok(settings) => Json(json!({
            "require_login": settings.require_login,
            "allow_registration": settings.allow_registration,
            "same_account_passwordless": settings.same_account_passwordless,
            "site_title": settings.site_title,
            "api_version": 1,
            "rendezvous_port": state.rendezvous_port,
            "api_port": state.api_port,
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn get_login_options() -> Json<Value> {
    Json(json!([]))
}

#[derive(Deserialize)]
struct LoginReq {
    username: Option<String>,
    password: Option<String>,
    id: Option<String>,
    uuid: Option<String>,
    #[serde(rename = "deviceInfo")]
    device_info: Option<Value>,
}

async fn post_login(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let username = req.username.unwrap_or_default();
    let password = req.password.unwrap_or_default();
    if username.trim().is_empty() || password.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Username and password are required");
    }
    let user = match state
        .accounts
        .verify_user_credentials(&username, &password)
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => return json_err(StatusCode::UNAUTHORIZED, "Invalid username or password"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if user.status != 1 {
        return json_err(StatusCode::FORBIDDEN, "Account is disabled");
    }

    let device_id = req.id.unwrap_or_default();
    let device_uuid = req.uuid.unwrap_or_default();
    let device_info_val = req.device_info.unwrap_or_else(|| json!({}));
    let device_info_str = device_info_val.to_string();
    let token = match state
        .accounts
        .create_session(&user.guid, &device_id, &device_uuid, &device_info_str)
        .await
    {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if !device_id.trim().is_empty() {
        let dev_name = device_info_val.get("name").and_then(Value::as_str);
        let dev_os = device_info_val.get("os").and_then(Value::as_str);
        let ip = client_ip_from_headers(&headers);
        let _ = state
            .accounts
            .bind_device_to_user(
                &device_id,
                &device_uuid,
                &user,
                dev_name,
                dev_os,
                if ip.is_empty() { None } else { Some(ip.as_str()) },
            )
            .await;
        if let Ok(rev) = state.accounts.next_user_revision(&user.guid).await {
            state.sync_hub.publish_user_event(
                &user.guid,
                "devices_updated",
                rev,
                json!({ "peer_id": device_id, "action": "login" }),
            );
        }
    }

    Json(json!({
        "access_token": token,
        "type": "access_token",
        "user": user.to_client_payload(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RegisterReq {
    username: String,
    password: String,
    display_name: Option<String>,
    email: Option<String>,
    id: Option<String>,
    uuid: Option<String>,
    #[serde(rename = "deviceInfo")]
    device_info: Option<Value>,
}

async fn post_register(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterReq>,
) -> Response {
    let settings = match state.accounts.get_settings().await {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if !settings.allow_registration {
        return json_err(StatusCode::FORBIDDEN, "Registration is disabled by administrator");
    }
    let user = match state
        .accounts
        .create_user(
            &req.username,
            req.display_name.as_deref().unwrap_or(""),
            req.email.as_deref().unwrap_or(""),
            &req.password,
            false,
            "",
        )
        .await
    {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let device_id = req.id.unwrap_or_default();
    let device_uuid = req.uuid.unwrap_or_default();
    let device_info_val = req.device_info.unwrap_or_else(|| json!({}));
    let token = match state
        .accounts
        .create_session(&user.guid, &device_id, &device_uuid, &device_info_val.to_string())
        .await
    {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if !device_id.trim().is_empty() {
        let ip = client_ip_from_headers(&headers);
        let _ = state
            .accounts
            .bind_device_to_user(
                &device_id,
                &device_uuid,
                &user,
                device_info_val.get("name").and_then(Value::as_str),
                device_info_val.get("os").and_then(Value::as_str),
                if ip.is_empty() { None } else { Some(ip.as_str()) },
            )
            .await;
    }
    Json(json!({
        "access_token": token,
        "type": "access_token",
        "user": user.to_client_payload(),
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct DeviceIdentityBody {
    id: Option<String>,
    uuid: Option<String>,
}

async fn post_logout(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    body: Option<Json<DeviceIdentityBody>>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let device_id = body
        .and_then(|b| b.0.id)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| sess.device_id.clone());
    if !device_id.trim().is_empty() {
        let _ = state
            .accounts
            .unbind_device_from_user(&device_id, &sess.user.guid)
            .await;
        if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
            state.sync_hub.publish_user_event(
                &sess.user.guid,
                "devices_updated",
                rev,
                json!({ "peer_id": device_id, "action": "logout" }),
            );
        }
    }
    let _ = state.accounts.revoke_token(&sess.token).await;
    Json(json!({ "ok": true })).into_response()
}

async fn get_current_user(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(sess.user.to_client_payload()).into_response()
}

async fn post_current_user(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    body: Option<Json<DeviceIdentityBody>>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Some(Json(b)) = body {
        let id = b.id.unwrap_or_default();
        let uuid = b.uuid.unwrap_or_default();
        if !id.trim().is_empty() {
            let ip = client_ip_from_headers(&headers);
            let _ = state
                .accounts
                .bind_device_to_user(
                    &id,
                    &uuid,
                    &sess.user,
                    None,
                    None,
                    if ip.is_empty() { None } else { Some(ip.as_str()) },
                )
                .await;
        }
    }
    Json(sess.user.to_client_payload()).into_response()
}

#[derive(Deserialize)]
struct SameAccountCheckReq {
    peer_id: String,
}

async fn post_same_account_check(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<SameAccountCheckReq>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let settings = match state.accounts.get_settings().await {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    match state
        .accounts
        .check_same_account(&sess.user.guid, &req.peer_id)
        .await
    {
        Ok(allowed) => Json(json!({
            "allowed": allowed,
            "same_account_passwordless": settings.same_account_passwordless,
            "peer_id": req.peer_id,
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SameAccountGrantReq {
    peer_id: String,
    my_id: Option<String>,
}

async fn post_same_account_grant(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<SameAccountGrantReq>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let controller_id = req
        .my_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| sess.device_id.clone());
    match state
        .accounts
        .issue_same_account_grant(&sess.user, &controller_id, &req.peer_id)
        .await
    {
        Ok(Some(grant_token)) => Json(json!({
            "allowed": true,
            "grant_token": grant_token,
            "expires_in": SAME_ACCOUNT_GRANT_TTL_SECS,
            "user_name": sess.user.name,
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "allowed": false,
                "error": "Same-account passwordless control is not available for this device"
            })),
        )
            .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SameAccountVerifyReq {
    grant_token: String,
    peer_id: String,
    peer_uuid: Option<String>,
}

async fn post_same_account_verify(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<SameAccountVerifyReq>,
) -> Response {
    // Allow either authenticated device token or device uuid match against registered device record.
    let auth_sess = if let Some(tok) = extract_bearer(&headers, None) {
        state.accounts.authenticate_token(&tok).await.ok().flatten()
    } else {
        None
    };
    if auth_sess.is_none()
        && req
            .peer_uuid
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "Bearer token or peer_uuid is required to verify grant",
        );
    }
    match state
        .accounts
        .verify_and_consume_same_account_grant(
            &req.grant_token,
            &req.peer_id,
            req.peer_uuid.as_deref(),
        )
        .await
    {
        Ok(Some(verified)) => {
            if let Some(sess) = auth_sess {
                if sess.user.guid != verified.user_guid {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "valid": false, "error": "Account mismatch" })),
                    )
                        .into_response();
                }
            }
            Json(json!({
                "valid": true,
                "user_guid": verified.user_guid,
                "user_name": verified.user_name,
                "controller_id": verified.controller_id,
                "target_peer_id": verified.target_peer_id,
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "valid": false, "error": "Invalid, expired, or already used grant token" })),
        )
            .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize, Default)]
struct PeersQuery {
    current: Option<usize>,
    #[serde(rename = "pageSize")]
    page_size: Option<usize>,
    status: Option<i64>,
    id: Option<String>,
    device_name: Option<String>,
}

async fn get_peers(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Query(q): Query<PeersQuery>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let settings = state.accounts.get_settings().await.unwrap_or_default();
    let remarks = state
        .accounts
        .get_remarks_map(&sess.user.guid)
        .await
        .unwrap_or_default();
    let search = q.id.as_deref().or(q.device_name.as_deref());
    let devices = match state
        .accounts
        .list_devices(Some(&sess.user.guid), q.status, search)
        .await
    {
        Ok(list) => list,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let online_set = state.online_checker.online_peer_ids().await;
    let total = devices.len();
    let page = q.current.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(100).clamp(1, 500);
    let start = (page - 1).saturating_mul(page_size);
    let mut data = Vec::new();
    for dev in devices.into_iter().skip(start).take(page_size) {
        let online = state.is_device_online(&dev, Some(&online_set)).await;
        let rem = remarks.get(&dev.peer_id);
        let alias = rem
            .map(|r| r.alias.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| dev.alias.clone());
        let note = rem
            .map(|r| r.note.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| dev.note.clone());
        data.push(json!({
            "id": dev.peer_id,
            "info": {
                "device_name": dev.device_name,
                "username": dev.username,
                "os": dev.os,
                "cpu": dev.cpu,
                "memory": dev.memory,
                "version": dev.version,
                "ip": dev.ip,
            },
            "status": dev.status,
            "user": dev.user_guid,
            "user_name": dev.user_name,
            "device_group_name": dev.device_group_name,
            "alias": alias,
            "note": note,
            "online": online,
            "same_account": settings.same_account_passwordless && dev.user_guid == sess.user.guid,
        }));
    }
    Json(json!({
        "total": total,
        "data": data,
    }))
    .into_response()
}

async fn get_users(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    Json(json!({
        "total": 1,
        "data": [sess.user.to_client_payload()],
    }))
    .into_response()
}

async fn get_accessible_device_groups(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers, None).await {
        return resp;
    }
    Json(json!({ "total": 0, "data": [] })).into_response()
}

async fn post_sysinfo(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let id = body.get("id").and_then(Value::as_str).unwrap_or("");
    if id.trim().is_empty() {
        return (StatusCode::OK, "ID_NOT_FOUND").into_response();
    }
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or("");
    let hostname = body
        .get("hostname")
        .or_else(|| body.get("device_name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let username = body.get("username").and_then(Value::as_str).unwrap_or("");
    let os = body.get("os").and_then(Value::as_str).unwrap_or("");
    let cpu = body.get("cpu").and_then(Value::as_str).unwrap_or("");
    let memory = body.get("memory").and_then(Value::as_str).unwrap_or("");
    let version = body.get("version").and_then(Value::as_str).unwrap_or("");
    let preset_note = body
        .get("preset-note")
        .or_else(|| body.get("note"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let ip = client_ip_from_headers(&headers);
    if let Err(e) = state
        .accounts
        .upsert_device_sysinfo(
            id,
            uuid,
            hostname,
            username,
            os,
            cpu,
            memory,
            version,
            &ip,
            preset_note,
        )
        .await
    {
        log::warn!("post_sysinfo failed for {}: {}", id, e);
        let code = if e.to_string().contains("UUID mismatch") {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        return json_err(code, e.to_string());
    }
    (StatusCode::OK, "SYSINFO_UPDATED").into_response()
}

async fn post_sysinfo_ver() -> &'static str {
    "1"
}

async fn post_heartbeat(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let id = body.get("id").and_then(Value::as_str).unwrap_or("");
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or("");
    let ip = client_ip_from_headers(&headers);
    let needs_sysinfo = state
        .accounts
        .touch_device_heartbeat(id, uuid, &ip)
        .await
        .unwrap_or(false);
    if needs_sysinfo {
        Json(json!({ "sysinfo": true })).into_response()
    } else {
        Json(json!({})).into_response()
    }
}

async fn record_audit_endpoint(
    state: &ApiState,
    headers: &HeaderMap,
    kind: &str,
    body: Value,
) -> Response {
    let peer_id = body
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or("");
    let authorized = if let Some(token) = extract_bearer(headers, None) {
        state
            .accounts
            .authenticate_token(&token)
            .await
            .ok()
            .flatten()
            .is_some()
    } else {
        state
            .accounts
            .verify_device_uuid(&peer_id, uuid)
            .await
            .unwrap_or(false)
    };
    if !authorized {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    }
    let action = body
        .get("action")
        .and_then(Value::as_str)
        .or_else(|| body.get("type").and_then(Value::as_str))
        .unwrap_or(kind)
        .to_owned();
    let ip = body
        .get("ip")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| client_ip_from_headers(headers));
    let _ = state
        .accounts
        .record_audit(kind, &peer_id, &action, &ip, &body.to_string())
        .await;
    (StatusCode::OK, "").into_response()
}

async fn post_audit_conn(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    record_audit_endpoint(&state, &headers, "conn", body).await
}

async fn post_audit_file(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    record_audit_endpoint(&state, &headers, "file", body).await
}

async fn post_audit_alarm(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    record_audit_endpoint(&state, &headers, "alarm", body).await
}

// ---------------------------------------------------------------------------
// Address Book v2 & legacy
// ---------------------------------------------------------------------------

async fn post_ab_settings(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers, None).await {
        return resp;
    }
    Json(json!({ "max_peer_one_ab": MAX_PEER_ONE_AB })).into_response()
}

async fn post_ab_personal(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.ensure_personal_ab(&sess.user.guid).await {
        Ok(guid) => Json(json!({ "guid": guid })).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn post_ab_shared_profiles(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_auth(&state, &headers, None).await {
        return resp;
    }
    Json(json!({ "total": 0, "data": [] })).into_response()
}

#[derive(Deserialize, Default)]
struct AbPeersQuery {
    ab: Option<String>,
    current: Option<usize>,
    #[serde(rename = "pageSize")]
    page_size: Option<usize>,
}

async fn post_ab_peers(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Query(q): Query<AbPeersQuery>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ab_guid = match q.ab.filter(|s| !s.trim().is_empty()) {
        Some(g) => g,
        None => match state.accounts.ensure_personal_ab(&sess.user.guid).await {
            Ok(g) => g,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
    };
    match state.accounts.verify_ab_access(&ab_guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    let peers = match state.accounts.list_ab_peers(&ab_guid, &sess.user.guid).await {
        Ok(list) => list,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let total = peers.len();
    let page = q.current.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(100).clamp(1, 500);
    let start = (page - 1).saturating_mul(page_size);
    let data: Vec<Value> = peers
        .into_iter()
        .skip(start)
        .take(page_size)
        .map(|p| p.to_client_json())
        .collect();
    Json(json!({ "total": total, "data": data })).into_response()
}

async fn post_ab_tags(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.verify_ab_access(&guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    match state.accounts.list_ab_tags(&guid).await {
        Ok(tags) => Json(tags).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn json_to_ab_peer(v: &Value) -> AbPeerRecord {
    let tags = v
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let force_always_relay = match v.get("forceAlwaysRelay") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    };
    AbPeerRecord {
        id: v.get("id").and_then(Value::as_str).unwrap_or("").to_owned(),
        username: v
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        hostname: v
            .get("hostname")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        platform: v
            .get("platform")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        alias: v
            .get("alias")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        note: v
            .get("note")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        tags,
        hash: v
            .get("hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        password: v
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        force_always_relay,
        rdp_port: v
            .get("rdpPort")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        rdp_username: v
            .get("rdpUsername")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        same_server: true,
    }
}

async fn post_ab_peer_add(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.verify_ab_access(&guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    let peer = json_to_ab_peer(&body);
    match state
        .accounts
        .add_ab_peer(&guid, &sess.user.guid, &peer)
        .await
    {
        Ok(remark_opt) => {
            if let Some(rem) = remark_opt {
                state.sync_hub.publish_user_event(
                    &sess.user.guid,
                    "remark_updated",
                    rem.revision,
                    json!(rem),
                );
            } else if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
                state.sync_hub.publish_user_event(
                    &sess.user.guid,
                    "ab_updated",
                    rev,
                    json!({ "ab_guid": guid, "peer_id": peer.id, "action": "add" }),
                );
            }
            Json(json!({})).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn put_ab_peer_update(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.verify_ab_access(&guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    let peer_id = body
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    match state
        .accounts
        .update_ab_peer_fields(&guid, &sess.user.guid, &peer_id, &body)
        .await
    {
        Ok(remark_opt) => {
            if let Some(rem) = remark_opt {
                state.sync_hub.publish_user_event(
                    &sess.user.guid,
                    "remark_updated",
                    rem.revision,
                    json!(rem),
                );
            } else if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
                state.sync_hub.publish_user_event(
                    &sess.user.guid,
                    "ab_updated",
                    rev,
                    json!({ "ab_guid": guid, "peer_id": peer_id, "action": "update" }),
                );
            }
            Json(json!({})).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn delete_ab_peers(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(ids): Json<Vec<String>>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.verify_ab_access(&guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    if let Err(e) = state.accounts.delete_ab_peers(&guid, &ids).await {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
        state.sync_hub.publish_user_event(
            &sess.user.guid,
            "ab_updated",
            rev,
            json!({ "ab_guid": guid, "deleted_ids": ids }),
        );
    }
    Json(json!({})).into_response()
}

#[derive(Deserialize)]
struct TagReq {
    name: String,
    color: Option<i64>,
}

async fn post_ab_tag_add(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(req): Json<TagReq>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.verify_ab_access(&guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    if let Err(e) = state
        .accounts
        .upsert_ab_tag(&guid, &req.name, req.color.unwrap_or(0))
        .await
    {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
        state.sync_hub.publish_user_event(
            &sess.user.guid,
            "ab_updated",
            rev,
            json!({ "ab_guid": guid, "tag": req.name }),
        );
    }
    Json(json!({})).into_response()
}

#[derive(Deserialize)]
struct RenameTagReq {
    old: String,
    new: String,
}

async fn put_ab_tag_rename(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(req): Json<RenameTagReq>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.verify_ab_access(&guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    if let Err(e) = state
        .accounts
        .rename_ab_tag(&guid, &req.old, &req.new)
        .await
    {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
        state.sync_hub.publish_user_event(
            &sess.user.guid,
            "ab_updated",
            rev,
            json!({ "ab_guid": guid, "renamed_tag": [req.old, req.new] }),
        );
    }
    Json(json!({})).into_response()
}

async fn put_ab_tag_update(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(req): Json<TagReq>,
) -> Response {
    post_ab_tag_add(Extension(state), headers, Path(guid), Json(req)).await
}

async fn delete_ab_tags(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(names): Json<Vec<String>>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state.accounts.verify_ab_access(&guid, &sess.user.guid).await {
        Ok(true) => {}
        Ok(false) => return json_err(StatusCode::FORBIDDEN, "Address book access denied"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    if let Err(e) = state.accounts.delete_ab_tags(&guid, &names).await {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
        state.sync_hub.publish_user_event(
            &sess.user.guid,
            "ab_updated",
            rev,
            json!({ "ab_guid": guid, "deleted_tags": names }),
        );
    }
    Json(json!({})).into_response()
}

async fn get_legacy_ab(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ab_guid = match state.accounts.ensure_personal_ab(&sess.user.guid).await {
        Ok(g) => g,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let peers = state
        .accounts
        .list_ab_peers(&ab_guid, &sess.user.guid)
        .await
        .unwrap_or_default();
    let tags = state.accounts.list_ab_tags(&ab_guid).await.unwrap_or_default();
    let tag_names: Vec<String> = tags.iter().map(|t| t.name.clone()).collect();
    let mut tag_colors = HashMap::new();
    for t in tags {
        tag_colors.insert(t.name, t.color);
    }
    let peer_vals: Vec<Value> = peers.iter().map(AbPeerRecord::to_client_json).collect();
    let serialized = json!({
        "tags": tag_names,
        "peers": peer_vals,
        "tag_colors": json!(tag_colors).to_string(),
    });
    Json(json!({
        "data": serialized.to_string(),
        "licensed_devices": MAX_PEER_ONE_AB,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LegacyAbPushReq {
    data: String,
}

async fn post_legacy_ab(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<LegacyAbPushReq>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let ab_guid = match state.accounts.ensure_personal_ab(&sess.user.guid).await {
        Ok(g) => g,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let parsed: Value = match serde_json::from_str(&req.data) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, format!("Invalid AB data: {}", e)),
    };
    if let Some(peers_arr) = parsed.get("peers").and_then(Value::as_array) {
        for pv in peers_arr {
            let peer = json_to_ab_peer(pv);
            if !peer.id.trim().is_empty() {
                if let Ok(Some(rem)) = state
                    .accounts
                    .add_ab_peer(&ab_guid, &sess.user.guid, &peer)
                    .await
                {
                    state.sync_hub.publish_user_event(
                        &sess.user.guid,
                        "remark_updated",
                        rem.revision,
                        json!(rem),
                    );
                }
            }
        }
    }
    if let Some(tags_arr) = parsed.get("tags").and_then(Value::as_array) {
        let color_map: HashMap<String, i64> = parsed
            .get("tag_colors")
            .and_then(Value::as_str)
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        for tv in tags_arr {
            if let Some(name) = tv.as_str() {
                let color = color_map.get(name).copied().unwrap_or(0);
                let _ = state.accounts.upsert_ab_tag(&ab_guid, name, color).await;
            }
        }
    }
    if let Ok(rev) = state.accounts.next_user_revision(&sess.user.guid).await {
        state.sync_hub.publish_user_event(
            &sess.user.guid,
            "ab_updated",
            rev,
            json!({ "ab_guid": ab_guid, "action": "legacy_push" }),
        );
    }
    Json(json!({})).into_response()
}

// ---------------------------------------------------------------------------
// Live Remark & Account Sync (REST + SSE + Long-Poll)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct RemarksQuery {
    since: Option<i64>,
}

async fn get_remarks(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Query(q): Query<RemarksQuery>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let revision = state
        .accounts
        .get_user_revision(&sess.user.guid)
        .await
        .unwrap_or(0);
    match state.accounts.list_remarks(&sess.user.guid, q.since).await {
        Ok(remarks) => Json(json!({
            "revision": revision,
            "remarks": remarks,
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct PutRemarkReq {
    alias: Option<String>,
    note: Option<String>,
}

async fn put_remark(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(peer_id): Path<String>,
    Json(req): Json<PutRemarkReq>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state
        .accounts
        .upsert_remark(
            &sess.user.guid,
            &peer_id,
            req.alias.as_deref(),
            req.note.as_deref(),
        )
        .await
    {
        Ok(rem) => {
            state.sync_hub.publish_user_event(
                &sess.user.guid,
                "remark_updated",
                rem.revision,
                json!(rem),
            );
            Json(json!({
                "revision": rem.revision,
                "remark": rem,
            }))
            .into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn get_sync_state(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let revision = state
        .accounts
        .get_user_revision(&sess.user.guid)
        .await
        .unwrap_or(0);
    let settings = state.accounts.get_settings().await.unwrap_or_default();
    let remarks = state
        .accounts
        .list_remarks(&sess.user.guid, None)
        .await
        .unwrap_or_default();
    Json(json!({
        "revision": revision,
        "settings": settings,
        "remarks": remarks,
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct SyncEventsQuery {
    token: Option<String>,
}

async fn get_sync_events(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Query(q): Query<SyncEventsQuery>,
) -> Response {
    let sess = match require_auth(&state, &headers, q.token.as_deref()).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let initial_rev = state
        .accounts
        .get_user_revision(&sess.user.guid)
        .await
        .unwrap_or(0);
    let accounts = state.accounts.clone();
    let token = sess.token.clone();
    let rx = state.sync_hub.subscribe();
    let stream = async_stream_sse(accounts, token, initial_rev, rx);

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(20)).text("ping"))
        .into_response()
}

fn async_stream_sse(
    accounts: AccountDb,
    token: String,
    initial_rev: i64,
    rx: tokio::sync::broadcast::Receiver<SyncEvent>,
) -> impl Stream<Item = Result<SseEvent, Infallible>> + Send + 'static {
    let init_payload = json!({
        "event_type": "connected",
        "revision": initial_rev,
    })
    .to_string();
    let first = hbb_common::futures::stream::once(async move {
        Ok::<SseEvent, Infallible>(SseEvent::default().event("connected").data(init_payload))
    });
    let live = hbb_common::futures::stream::unfold(
        (rx, accounts, token),
        |(mut rx, accounts, token)| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let Ok(Some(cur)) = accounts.authenticate_token(&token).await else {
                            return None;
                        };
                        let visible = ev.scope == "global"
                            || cur.user.is_admin
                            || ev.user_guid.as_deref() == Some(cur.user.guid.as_str());
                        if !visible {
                            continue;
                        }
                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_owned());
                        let sse_ev = SseEvent::default().event(ev.event_type).data(data);
                        return Some((Ok(sse_ev), (rx, accounts, token)));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let Ok(Some(_)) = accounts.authenticate_token(&token).await else {
                            return None;
                        };
                        let resync = SseEvent::default()
                            .event("resync")
                            .data(json!({ "event_type": "resync" }).to_string());
                        return Some((Ok(resync), (rx, accounts, token)));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    hbb_common::futures::StreamExt::chain(first, live)
}

#[derive(Deserialize, Default)]
struct SyncPollQuery {
    since: Option<i64>,
    timeout: Option<u64>,
}

async fn get_sync_poll(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Query(q): Query<SyncPollQuery>,
) -> Response {
    let sess = match require_auth(&state, &headers, None).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let since = q.since.unwrap_or(0);
    let wait_secs = q.timeout.unwrap_or(20).clamp(1, 30);

    // Subscribe BEFORE checking DB revision to avoid missing concurrent updates.
    let mut rx = state.sync_hub.subscribe();
    let cur_rev = state
        .accounts
        .get_user_revision(&sess.user.guid)
        .await
        .unwrap_or(0);
    let mut changed = cur_rev > since;
    let mut triggered_event: Option<SyncEvent> = None;

    if !changed {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(ev)) => {
                    if ev.scope == "global"
                        || ev.user_guid.as_deref() == Some(sess.user.guid.as_str())
                    {
                        changed = true;
                        triggered_event = Some(ev);
                        break;
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    changed = true;
                    break;
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                Err(_) => break,
            }
        }
    }

    let latest_rev = state
        .accounts
        .get_user_revision(&sess.user.guid)
        .await
        .unwrap_or(cur_rev);
    let remarks = if changed {
        state
            .accounts
            .list_remarks(&sess.user.guid, Some(since))
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let settings = state.accounts.get_settings().await.unwrap_or_default();
    Json(json!({
        "revision": latest_rev,
        "changed": changed,
        "event": triggered_event,
        "remarks": remarks,
        "settings": settings,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Admin Panel APIs
// ---------------------------------------------------------------------------

async fn admin_overview(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let users = state.accounts.list_users(None).await.unwrap_or_default();
    let devices = state
        .accounts
        .list_devices(None, None, None)
        .await
        .unwrap_or_default();
    let online_set = state.online_checker.online_peer_ids().await;
    let mut online_count = 0usize;
    for d in &devices {
        if state.is_device_online(d, Some(&online_set)).await {
            online_count += 1;
        }
    }
    let sessions = state.accounts.active_session_count().await.unwrap_or(0);
    let settings = state.accounts.get_settings().await.unwrap_or_default();
    let recent_audits = state.accounts.list_audits(15).await.unwrap_or_default();

    Json(json!({
        "admin": sess.user.to_client_payload(),
        "stats": {
            "total_users": users.len(),
            "active_users": users.iter().filter(|u| u.status == 1).count(),
            "total_devices": devices.len(),
            "online_devices": online_count,
            "bound_devices": devices.iter().filter(|d| !d.user_guid.is_empty()).count(),
            "active_sessions": sessions,
        },
        "settings": settings,
        "server": {
            "rendezvous_port": state.rendezvous_port,
            "api_port": state.api_port,
            "key": state.server_key,
        },
        "recent_audits": recent_audits,
    }))
    .into_response()
}

async fn admin_get_settings(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    match state.accounts.get_settings().await {
        Ok(s) => Json(s).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn admin_put_settings(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<ServerSettings>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    if let Err(e) = state.accounts.update_settings(&req).await {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    state
        .sync_hub
        .publish_global_event("policy_updated", json!(req));
    Json(req).into_response()
}

#[derive(Deserialize, Default)]
struct AdminSearchQuery {
    q: Option<String>,
}

async fn admin_list_users(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<AdminSearchQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    let users = match state.accounts.list_users(query.q.as_deref()).await {
        Ok(list) => list,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let devices = state
        .accounts
        .list_devices(None, None, None)
        .await
        .unwrap_or_default();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for d in devices {
        if !d.user_guid.is_empty() {
            *counts.entry(d.user_guid).or_insert(0) += 1;
        }
    }
    let data: Vec<Value> = users
        .into_iter()
        .map(|u| {
            let device_count = counts.get(&u.guid).copied().unwrap_or(0);
            json!({
                "guid": u.guid,
                "name": u.name,
                "display_name": u.display_name,
                "email": u.email,
                "is_admin": u.is_admin,
                "status": u.status,
                "note": u.note,
                "device_count": device_count,
                "created_at": u.created_at,
                "updated_at": u.updated_at,
            })
        })
        .collect();
    Json(json!({ "total": data.len(), "data": data })).into_response()
}

#[derive(Deserialize)]
struct AdminCreateUserReq {
    name: String,
    password: String,
    display_name: Option<String>,
    email: Option<String>,
    is_admin: Option<bool>,
    note: Option<String>,
}

async fn admin_create_user(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<AdminCreateUserReq>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    match state
        .accounts
        .create_user(
            &req.name,
            req.display_name.as_deref().unwrap_or(""),
            req.email.as_deref().unwrap_or(""),
            &req.password,
            req.is_admin.unwrap_or(false),
            req.note.as_deref().unwrap_or(""),
        )
        .await
    {
        Ok(u) => (StatusCode::CREATED, Json(u)).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AdminUpdateUserReq {
    display_name: Option<String>,
    email: Option<String>,
    is_admin: Option<bool>,
    status: Option<i64>,
    note: Option<String>,
    password: Option<String>,
}

async fn admin_update_user(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
    Json(req): Json<AdminUpdateUserReq>,
) -> Response {
    let sess = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if sess.user.guid == guid && req.status == Some(0) {
        return json_err(StatusCode::BAD_REQUEST, "Cannot disable your own admin account");
    }
    match state
        .accounts
        .update_user(
            &guid,
            req.display_name.as_deref(),
            req.email.as_deref(),
            req.is_admin,
            req.status,
            req.note.as_deref(),
            req.password.as_deref(),
        )
        .await
    {
        Ok(u) => {
            if u.status == 0 {
                state.sync_hub.publish_user_event(
                    &u.guid,
                    "session_revoked",
                    0,
                    json!({ "reason": "disabled" }),
                );
            }
            Json(u).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn admin_delete_user(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(guid): Path<String>,
) -> Response {
    let sess = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if sess.user.guid == guid {
        return json_err(StatusCode::BAD_REQUEST, "Cannot delete your own admin account");
    }
    match state.accounts.delete_user(&guid).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn admin_list_devices(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<AdminSearchQuery>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    let devices = match state
        .accounts
        .list_devices(None, None, query.q.as_deref())
        .await
    {
        Ok(list) => list,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let online_set = state.online_checker.online_peer_ids().await;
    let mut data = Vec::with_capacity(devices.len());
    for dev in devices {
        let online = state.is_device_online(&dev, Some(&online_set)).await;
        data.push(json!({
            "peer_id": dev.peer_id,
            "uuid": dev.uuid,
            "user_guid": dev.user_guid,
            "user_name": dev.user_name,
            "device_name": dev.device_name,
            "username": dev.username,
            "os": dev.os,
            "version": dev.version,
            "ip": dev.ip,
            "device_group_name": dev.device_group_name,
            "alias": dev.alias,
            "note": dev.note,
            "status": dev.status,
            "online": online,
            "last_heartbeat_at": dev.last_heartbeat_at,
            "updated_at": dev.updated_at,
        }));
    }
    Json(json!({ "total": data.len(), "data": data })).into_response()
}

#[derive(Deserialize)]
struct AdminUpdateDeviceReq {
    user_guid: Option<String>,
    alias: Option<String>,
    note: Option<String>,
    status: Option<i64>,
    device_group_name: Option<String>,
}

async fn admin_update_device(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(peer_id): Path<String>,
    Json(req): Json<AdminUpdateDeviceReq>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    let prev_owner = state
        .accounts
        .get_device(&peer_id)
        .await
        .ok()
        .flatten()
        .map(|d| d.user_guid)
        .unwrap_or_default();
    match state
        .accounts
        .admin_update_device(
            &peer_id,
            req.user_guid.as_deref(),
            req.alias.as_deref(),
            req.note.as_deref(),
            req.status,
            req.device_group_name.as_deref(),
        )
        .await
    {
        Ok(dev) => {
            if !dev.user_guid.is_empty() {
                let rev = state
                    .accounts
                    .get_user_revision(&dev.user_guid)
                    .await
                    .unwrap_or(0);
                if req.alias.is_some() || req.note.is_some() {
                    state.sync_hub.publish_user_event(
                        &dev.user_guid,
                        "remark_updated",
                        rev,
                        json!({
                            "peer_id": dev.peer_id,
                            "alias": dev.alias,
                            "note": dev.note,
                            "revision": rev,
                            "updated_at": dev.updated_at,
                        }),
                    );
                } else {
                    state.sync_hub.publish_user_event(
                        &dev.user_guid,
                        "devices_updated",
                        rev,
                        json!({ "peer_id": dev.peer_id, "action": "admin_update" }),
                    );
                }
            }
            if !prev_owner.is_empty() && prev_owner != dev.user_guid {
                if let Ok(rev) = state.accounts.next_user_revision(&prev_owner).await {
                    state.sync_hub.publish_user_event(
                        &prev_owner,
                        "devices_updated",
                        rev,
                        json!({ "peer_id": dev.peer_id, "action": "reassigned" }),
                    );
                }
            }
            Json(dev).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn admin_delete_device(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Path(peer_id): Path<String>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    let prev_owner = state
        .accounts
        .get_device(&peer_id)
        .await
        .ok()
        .flatten()
        .map(|d| d.user_guid)
        .unwrap_or_default();
    if let Err(e) = state.accounts.delete_device(&peer_id).await {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if !prev_owner.is_empty() {
        if let Ok(rev) = state.accounts.next_user_revision(&prev_owner).await {
            state.sync_hub.publish_user_event(
                &prev_owner,
                "devices_updated",
                rev,
                json!({ "peer_id": peer_id, "action": "deleted" }),
            );
        }
    }
    Json(json!({ "ok": true })).into_response()
}

async fn admin_list_remarks(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    match state.accounts.list_all_remarks_admin().await {
        Ok(list) => {
            let data: Vec<Value> = list
                .into_iter()
                .map(|(user_guid, user_name, r)| {
                    json!({
                        "user_guid": user_guid,
                        "user_name": user_name,
                        "peer_id": r.peer_id,
                        "alias": r.alias,
                        "note": r.note,
                        "revision": r.revision,
                        "updated_at": r.updated_at,
                    })
                })
                .collect();
            Json(json!({ "total": data.len(), "data": data })).into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AdminPutRemarkReq {
    user_guid: String,
    peer_id: String,
    alias: Option<String>,
    note: Option<String>,
}

async fn admin_put_remark(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<AdminPutRemarkReq>,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    match state
        .accounts
        .upsert_remark(
            &req.user_guid,
            &req.peer_id,
            req.alias.as_deref(),
            req.note.as_deref(),
        )
        .await
    {
        Ok(rem) => {
            state.sync_hub.publish_user_event(
                &req.user_guid,
                "remark_updated",
                rem.revision,
                json!(rem),
            );
            Json(json!({ "remark": rem })).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn admin_list_audits(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_admin(&state, &headers).await {
        return resp;
    }
    match state.accounts.list_audits(100).await {
        Ok(list) => Json(json!({ "total": list.len(), "data": list })).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    old_password: String,
    new_password: String,
}

async fn admin_change_password(
    Extension(state): Extension<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    let sess = match require_admin(&state, &headers).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    match state
        .accounts
        .verify_user_credentials(&sess.user.name, &req.old_password)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => return json_err(StatusCode::BAD_REQUEST, "Current password is incorrect"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    match state
        .accounts
        .update_user(
            &sess.user.guid,
            None,
            None,
            None,
            None,
            None,
            Some(&req.new_password),
        )
        .await
    {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}
