use crate::database::Database;
use hbb_common::{anyhow::anyhow, bail, log, ResultType};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    collections::HashMap,
    ops::DerefMut,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const DEFAULT_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;
pub const SAME_ACCOUNT_GRANT_TTL_SECS: u64 = 60;
pub const MAX_PEER_ONE_AB: i64 = 1000;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_token(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    sodiumoxide::randombytes::randombytes_into(&mut buf);
    base64::encode_config(&buf, base64::URL_SAFE_NO_PAD)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSettings {
    pub require_login: bool,
    pub allow_registration: bool,
    pub same_account_passwordless: bool,
    pub site_title: String,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            require_login: false,
            allow_registration: false,
            same_account_passwordless: true,
            site_title: "RustDesk ID Server".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub guid: String,
    pub name: String,
    pub display_name: String,
    pub email: String,
    pub is_admin: bool,
    pub status: i64,
    pub note: String,
    pub avatar: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl UserRecord {
    pub fn to_client_payload(&self) -> Value {
        json!({
            "guid": self.guid,
            "name": self.name,
            "display_name": self.display_name,
            "email": self.email,
            "avatar": self.avatar,
            "note": self.note,
            "status": self.status,
            "is_admin": self.is_admin,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub token: String,
    pub user: UserRecord,
    pub device_id: String,
    pub device_uuid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub peer_id: String,
    pub uuid: String,
    pub user_guid: String,
    pub user_name: String,
    pub device_name: String,
    pub username: String,
    pub os: String,
    pub cpu: String,
    pub memory: String,
    pub version: String,
    pub ip: String,
    pub device_group_name: String,
    pub note: String,
    pub alias: String,
    pub status: i64,
    pub last_heartbeat_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbProfile {
    pub guid: String,
    pub name: String,
    pub note: String,
    pub rule: i64,
    pub owner: String,
    pub is_personal: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbPeerRecord {
    pub id: String,
    pub username: String,
    pub hostname: String,
    pub platform: String,
    pub alias: String,
    pub note: String,
    pub tags: Vec<String>,
    pub hash: String,
    pub password: String,
    pub force_always_relay: bool,
    pub rdp_port: String,
    pub rdp_username: String,
    pub same_server: bool,
}

impl AbPeerRecord {
    pub fn to_client_json(&self) -> Value {
        json!({
            "id": self.id,
            "username": self.username,
            "hostname": self.hostname,
            "platform": self.platform,
            "alias": self.alias,
            "note": self.note,
            "tags": self.tags,
            "hash": self.hash,
            "password": self.password,
            "forceAlwaysRelay": if self.force_always_relay { "true" } else { "false" },
            "rdpPort": self.rdp_port,
            "rdpUsername": self.rdp_username,
            "same_server": self.same_server,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbTagRecord {
    pub name: String,
    pub color: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemarkRecord {
    pub peer_id: String,
    pub alias: String,
    pub note: String,
    pub revision: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnAuditRecord {
    pub id: i64,
    pub kind: String,
    pub peer_id: String,
    pub action: String,
    pub ip: String,
    pub detail: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
struct PendingGrant {
    user_guid: String,
    user_name: String,
    controller_id: String,
    target_peer_id: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedGrant {
    pub user_guid: String,
    pub user_name: String,
    pub controller_id: String,
    pub target_peer_id: String,
}

#[derive(Clone)]
pub struct AccountDb {
    db: Database,
    grants: Arc<Mutex<HashMap<String, PendingGrant>>>,
}

fn config_or_env(key: &str) -> Option<String> {
    let v = crate::common::get_arg(key);
    let trimmed = v.trim();
    if !trimmed.is_empty() {
        return Some(trimmed.to_owned());
    }
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn write_initial_admin_password_file(username: &str, password: &str) -> ResultType<String> {
    use std::io::Write;
    let path = "hbbs_admin_initial_password.txt";
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    writeln!(file, "username={}\npassword={}", username, password)?;
    Ok(path.to_owned())
}

impl AccountDb {
    pub async fn new(db: Database) -> ResultType<Self> {
        let store = Self {
            db,
            grants: Arc::new(Mutex::new(HashMap::new())),
        };
        store.init_schema().await?;
        store.init_default_settings().await?;
        store.ensure_bootstrap_admin().await?;
        Ok(store)
    }

    async fn init_schema(&self) -> ResultType<()> {
        let mut conn = self.db.get_conn().await?;
        let _ = sqlx::query("PRAGMA journal_mode=WAL;")
            .execute(conn.deref_mut())
            .await;

        let statements = [
            "CREATE TABLE IF NOT EXISTS users (
                guid TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                display_name TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                is_admin INTEGER NOT NULL DEFAULT 0,
                status INTEGER NOT NULL DEFAULT 1,
                note TEXT NOT NULL DEFAULT '',
                avatar TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
            "CREATE TABLE IF NOT EXISTS user_tokens (
                token TEXT PRIMARY KEY NOT NULL,
                user_guid TEXT NOT NULL,
                device_id TEXT NOT NULL DEFAULT '',
                device_uuid TEXT NOT NULL DEFAULT '',
                device_info TEXT NOT NULL DEFAULT '{}',
                created_at INTEGER NOT NULL,
                last_used_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );",
            "CREATE INDEX IF NOT EXISTS idx_user_tokens_user ON user_tokens (user_guid);",
            "CREATE TABLE IF NOT EXISTS server_settings (
                key TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );",
            "CREATE TABLE IF NOT EXISTS device_metadata (
                peer_id TEXT PRIMARY KEY NOT NULL,
                uuid TEXT NOT NULL DEFAULT '',
                user_guid TEXT NOT NULL DEFAULT '',
                user_name TEXT NOT NULL DEFAULT '',
                device_name TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                os TEXT NOT NULL DEFAULT '',
                cpu TEXT NOT NULL DEFAULT '',
                memory TEXT NOT NULL DEFAULT '',
                version TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL DEFAULT '',
                device_group_name TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                alias TEXT NOT NULL DEFAULT '',
                status INTEGER NOT NULL DEFAULT 1,
                last_heartbeat_at INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL DEFAULT 0
            );",
            "CREATE INDEX IF NOT EXISTS idx_device_metadata_user ON device_metadata (user_guid);",
            "CREATE TABLE IF NOT EXISTS address_books (
                guid TEXT PRIMARY KEY NOT NULL,
                owner_user_guid TEXT NOT NULL,
                name TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                is_personal INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
            "CREATE INDEX IF NOT EXISTS idx_ab_owner ON address_books (owner_user_guid);",
            "CREATE TABLE IF NOT EXISTS ab_peers (
                ab_guid TEXT NOT NULL,
                peer_id TEXT NOT NULL,
                username TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL DEFAULT '',
                platform TEXT NOT NULL DEFAULT '',
                alias TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                tags TEXT NOT NULL DEFAULT '[]',
                hash TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '',
                force_always_relay INTEGER NOT NULL DEFAULT 0,
                rdp_port TEXT NOT NULL DEFAULT '',
                rdp_username TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (ab_guid, peer_id)
            );",
            "CREATE TABLE IF NOT EXISTS ab_tags (
                ab_guid TEXT NOT NULL,
                name TEXT NOT NULL,
                color INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (ab_guid, name)
            );",
            "CREATE TABLE IF NOT EXISTS account_peer_remarks (
                user_guid TEXT NOT NULL,
                peer_id TEXT NOT NULL,
                alias TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                revision INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_guid, peer_id)
            );",
            "CREATE INDEX IF NOT EXISTS idx_remarks_user_rev ON account_peer_remarks (user_guid, revision);",
            "CREATE TABLE IF NOT EXISTS user_sync_state (
                user_guid TEXT PRIMARY KEY NOT NULL,
                revision INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL DEFAULT 0
            );",
            "CREATE TABLE IF NOT EXISTS conn_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                peer_id TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );",
            "CREATE INDEX IF NOT EXISTS idx_conn_audits_created ON conn_audits (created_at DESC);",
        ];

        for stmt in statements {
            sqlx::query(stmt).execute(conn.deref_mut()).await?;
        }
        Ok(())
    }

    async fn init_default_settings(&self) -> ResultType<()> {
        let now = now_secs();
        let require_login_env = config_or_env("REQUIRE_LOGIN")
            .map(|v| matches!(v.to_ascii_uppercase().as_str(), "Y" | "1" | "TRUE"))
            .unwrap_or(false);
        let allow_reg_env = config_or_env("ALLOW_REGISTRATION")
            .map(|v| matches!(v.to_ascii_uppercase().as_str(), "Y" | "1" | "TRUE"))
            .unwrap_or(false);

        let defaults = [
            (
                "require_login",
                if require_login_env { "true" } else { "false" },
            ),
            (
                "allow_registration",
                if allow_reg_env { "true" } else { "false" },
            ),
            ("same_account_passwordless", "true"),
            ("site_title", "RustDesk ID Server"),
        ];

        let mut conn = self.db.get_conn().await?;
        for (key, value) in defaults {
            sqlx::query(
                "INSERT OR IGNORE INTO server_settings (key, value, updated_at) VALUES (?, ?, ?)",
            )
            .bind(key)
            .bind(value)
            .bind(now)
            .execute(conn.deref_mut())
            .await?;
        }
        Ok(())
    }

    async fn ensure_bootstrap_admin(&self) -> ResultType<()> {
        let count: i64 = {
            let mut conn = self.db.get_conn().await?;
            let row = sqlx::query("SELECT COUNT(*) as cnt FROM users")
                .fetch_one(conn.deref_mut())
                .await?;
            row.try_get("cnt")?
        };
        if count > 0 {
            return Ok(());
        }
        let username = config_or_env("ADMIN_USERNAME")
            .or_else(|| config_or_env("admin-username"))
            .unwrap_or_else(|| "admin".to_owned());
        let (password, generated) = match config_or_env("ADMIN_PASSWORD")
            .or_else(|| config_or_env("admin-password"))
        {
            Some(p) => (p, false),
            None => (random_token(12), true),
        };
        if generated {
            let path = write_initial_admin_password_file(&username, &password)?;
            self.create_user(&username, "Administrator", "", &password, true, "")
                .await?;
            log::info!(
                "Initialized default admin account '{}' with generated password saved to {} (chmod 0600); remove this file after signing in",
                username,
                path
            );
        } else {
            self.create_user(&username, "Administrator", "", &password, true, "")
                .await?;
            log::info!(
                "Initialized default admin account: username='{}' from ADMIN_PASSWORD",
                username
            );
        }
        Ok(())
    }

    pub async fn get_settings(&self) -> ResultType<ServerSettings> {
        let mut settings = ServerSettings::default();
        let mut conn = self.db.get_conn().await?;
        let rows = sqlx::query("SELECT key, value FROM server_settings")
            .fetch_all(conn.deref_mut())
            .await?;
        for row in rows {
            let key: String = row.try_get("key")?;
            let value: String = row.try_get("value")?;
            match key.as_str() {
                "require_login" => settings.require_login = value == "true",
                "allow_registration" => settings.allow_registration = value == "true",
                "same_account_passwordless" => {
                    settings.same_account_passwordless = value == "true"
                }
                "site_title" => {
                    if !value.trim().is_empty() {
                        settings.site_title = value;
                    }
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    pub async fn update_settings(&self, settings: &ServerSettings) -> ResultType<()> {
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        let pairs = [
            (
                "require_login",
                if settings.require_login {
                    "true"
                } else {
                    "false"
                },
            ),
            (
                "allow_registration",
                if settings.allow_registration {
                    "true"
                } else {
                    "false"
                },
            ),
            (
                "same_account_passwordless",
                if settings.same_account_passwordless {
                    "true"
                } else {
                    "false"
                },
            ),
            ("site_title", settings.site_title.trim()),
        ];
        for (k, v) in pairs {
            sqlx::query(
                "INSERT INTO server_settings (key, value, updated_at) VALUES (?, ?, ?)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            )
            .bind(k)
            .bind(v)
            .bind(now)
            .execute(conn.deref_mut())
            .await?;
        }
        Ok(())
    }

    pub async fn create_user(
        &self,
        name: &str,
        display_name: &str,
        email: &str,
        password: &str,
        is_admin: bool,
        note: &str,
    ) -> ResultType<UserRecord> {
        let name = name.trim();
        if name.len() < 2 || name.len() > 64 {
            bail!("Username must be between 2 and 64 characters");
        }
        if password.len() < 4 || password.len() > 128 {
            bail!("Password must be between 4 and 128 characters");
        }
        let hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)?;
        let guid = uuid::Uuid::new_v4().to_string();
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "INSERT INTO users (guid, name, display_name, email, password_hash, is_admin, status, note, avatar, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, 1, ?, '', ?, ?)",
        )
        .bind(&guid)
        .bind(name)
        .bind(display_name.trim())
        .bind(email.trim())
        .bind(&hash)
        .bind(if is_admin { 1i64 } else { 0i64 })
        .bind(note.trim())
        .bind(now)
        .bind(now)
        .execute(conn.deref_mut())
        .await
        .map_err(|e| anyhow!("Failed to create user '{}': {}", name, e))?;

        let user = UserRecord {
            guid: guid.clone(),
            name: name.to_owned(),
            display_name: display_name.trim().to_owned(),
            email: email.trim().to_owned(),
            is_admin,
            status: 1,
            note: note.trim().to_owned(),
            avatar: String::new(),
            created_at: now,
            updated_at: now,
        };
        drop(conn);
        let _ = self.ensure_personal_ab(&guid).await?;
        Ok(user)
    }

    fn row_to_user(row: &sqlx::sqlite::SqliteRow) -> ResultType<UserRecord> {
        Ok(UserRecord {
            guid: row.try_get("guid")?,
            name: row.try_get("name")?,
            display_name: row.try_get("display_name")?,
            email: row.try_get("email")?,
            is_admin: row.try_get::<i64, _>("is_admin")? != 0,
            status: row.try_get("status")?,
            note: row.try_get("note")?,
            avatar: row.try_get("avatar")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    pub async fn verify_user_credentials(
        &self,
        username: &str,
        password: &str,
    ) -> ResultType<Option<UserRecord>> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query(
            "SELECT guid, name, display_name, email, password_hash, is_admin, status, note, avatar, created_at, updated_at
             FROM users WHERE name = ? COLLATE NOCASE",
        )
        .bind(username.trim())
        .fetch_optional(conn.deref_mut())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let hash: String = row.try_get("password_hash")?;
        if !bcrypt::verify(password, &hash).unwrap_or(false) {
            return Ok(None);
        }
        Ok(Some(Self::row_to_user(&row)?))
    }

    pub async fn get_user_by_guid(&self, guid: &str) -> ResultType<Option<UserRecord>> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query(
            "SELECT guid, name, display_name, email, is_admin, status, note, avatar, created_at, updated_at
             FROM users WHERE guid = ?",
        )
        .bind(guid)
        .fetch_optional(conn.deref_mut())
        .await?;
        match row {
            Some(r) => Ok(Some(Self::row_to_user(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn get_user_by_name(&self, name: &str) -> ResultType<Option<UserRecord>> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query(
            "SELECT guid, name, display_name, email, is_admin, status, note, avatar, created_at, updated_at
             FROM users WHERE name = ? COLLATE NOCASE",
        )
        .bind(name.trim())
        .fetch_optional(conn.deref_mut())
        .await?;
        match row {
            Some(r) => Ok(Some(Self::row_to_user(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn list_users(&self, query: Option<&str>) -> ResultType<Vec<UserRecord>> {
        let mut conn = self.db.get_conn().await?;
        let rows = if let Some(q) = query.map(str::trim).filter(|s| !s.is_empty()) {
            let pattern = format!("%{}%", q);
            sqlx::query(
                "SELECT guid, name, display_name, email, is_admin, status, note, avatar, created_at, updated_at
                 FROM users
                 WHERE name LIKE ? OR display_name LIKE ? OR email LIKE ?
                 ORDER BY is_admin DESC, created_at ASC",
            )
            .bind(&pattern)
            .bind(&pattern)
            .bind(&pattern)
            .fetch_all(conn.deref_mut())
            .await?
        } else {
            sqlx::query(
                "SELECT guid, name, display_name, email, is_admin, status, note, avatar, created_at, updated_at
                 FROM users
                 ORDER BY is_admin DESC, created_at ASC",
            )
            .fetch_all(conn.deref_mut())
            .await?
        };
        let mut users = Vec::with_capacity(rows.len());
        for r in rows {
            users.push(Self::row_to_user(&r)?);
        }
        Ok(users)
    }

    pub async fn update_user(
        &self,
        guid: &str,
        display_name: Option<&str>,
        email: Option<&str>,
        is_admin: Option<bool>,
        status: Option<i64>,
        note: Option<&str>,
        new_password: Option<&str>,
    ) -> ResultType<UserRecord> {
        let Some(mut user) = self.get_user_by_guid(guid).await? else {
            bail!("User not found");
        };
        let was_active_admin = user.is_admin && user.status == 1;
        if let Some(v) = display_name {
            user.display_name = v.trim().to_owned();
        }
        if let Some(v) = email {
            user.email = v.trim().to_owned();
        }
        if let Some(v) = is_admin {
            user.is_admin = v;
        }
        if let Some(v) = status {
            user.status = v;
        }
        if let Some(v) = note {
            user.note = v.trim().to_owned();
        }
        let now = now_secs();
        user.updated_at = now;

        let mut conn = self.db.get_conn().await?;
        if was_active_admin && (!user.is_admin || user.status == 0) {
            let cnt: i64 = sqlx::query(
                "SELECT COUNT(*) as cnt FROM users WHERE is_admin = 1 AND status = 1",
            )
            .fetch_one(conn.deref_mut())
            .await?
            .try_get("cnt")?;
            if cnt <= 1 {
                bail!("Cannot demote or disable the last active administrator");
            }
        }
        let password_changed = new_password.filter(|p| !p.is_empty()).is_some();
        if let Some(pw) = new_password.filter(|p| !p.is_empty()) {
            if pw.len() < 4 || pw.len() > 128 {
                bail!("Password must be between 4 and 128 characters");
            }
            let hash = bcrypt::hash(pw, bcrypt::DEFAULT_COST)?;
            sqlx::query(
                "UPDATE users SET display_name=?, email=?, is_admin=?, status=?, note=?, password_hash=?, updated_at=? WHERE guid=?",
            )
            .bind(&user.display_name)
            .bind(&user.email)
            .bind(if user.is_admin { 1i64 } else { 0i64 })
            .bind(user.status)
            .bind(&user.note)
            .bind(&hash)
            .bind(now)
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        } else {
            sqlx::query(
                "UPDATE users SET display_name=?, email=?, is_admin=?, status=?, note=?, updated_at=? WHERE guid=?",
            )
            .bind(&user.display_name)
            .bind(&user.email)
            .bind(if user.is_admin { 1i64 } else { 0i64 })
            .bind(user.status)
            .bind(&user.note)
            .bind(now)
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        }
        if user.status == 0 || password_changed {
            sqlx::query("DELETE FROM user_tokens WHERE user_guid = ?")
                .bind(guid)
                .execute(conn.deref_mut())
                .await?;
        }
        Ok(user)
    }

    pub async fn delete_user(&self, guid: &str) -> ResultType<()> {
        let mut conn = self.db.get_conn().await?;
        if let Some(row) = sqlx::query("SELECT is_admin, status FROM users WHERE guid = ?")
            .bind(guid)
            .fetch_optional(conn.deref_mut())
            .await?
        {
            let is_admin: i64 = row.try_get("is_admin")?;
            let status: i64 = row.try_get("status")?;
            if is_admin != 0 && status == 1 {
                let cnt: i64 = sqlx::query(
                    "SELECT COUNT(*) as cnt FROM users WHERE is_admin = 1 AND status = 1",
                )
                .fetch_one(conn.deref_mut())
                .await?
                .try_get("cnt")?;
                if cnt <= 1 {
                    bail!("Cannot delete the last active administrator");
                }
            }
        }
        sqlx::query("DELETE FROM user_tokens WHERE user_guid = ?")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        sqlx::query("UPDATE device_metadata SET user_guid='', user_name='' WHERE user_guid = ?")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        sqlx::query("DELETE FROM account_peer_remarks WHERE user_guid = ?")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        sqlx::query("DELETE FROM user_sync_state WHERE user_guid = ?")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        sqlx::query("DELETE FROM ab_peers WHERE ab_guid IN (SELECT guid FROM address_books WHERE owner_user_guid = ?)")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        sqlx::query("DELETE FROM ab_tags WHERE ab_guid IN (SELECT guid FROM address_books WHERE owner_user_guid = ?)")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        sqlx::query("DELETE FROM address_books WHERE owner_user_guid = ?")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        sqlx::query("DELETE FROM users WHERE guid = ?")
            .bind(guid)
            .execute(conn.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn create_session(
        &self,
        user_guid: &str,
        device_id: &str,
        device_uuid: &str,
        device_info: &str,
    ) -> ResultType<String> {
        let token = random_token(32);
        let now = now_secs();
        let expires_at = now + DEFAULT_TOKEN_TTL_SECS;
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "INSERT INTO user_tokens (token, user_guid, device_id, device_uuid, device_info, created_at, last_used_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&token)
        .bind(user_guid)
        .bind(device_id)
        .bind(device_uuid)
        .bind(device_info)
        .bind(now)
        .bind(now)
        .bind(expires_at)
        .execute(conn.deref_mut())
        .await?;
        Ok(token)
    }

    pub async fn authenticate_token(&self, token: &str) -> ResultType<Option<AuthenticatedSession>> {
        let token = token.trim();
        if token.is_empty() {
            return Ok(None);
        }
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query(
            "SELECT t.token, t.device_id, t.device_uuid, t.expires_at,
                    u.guid, u.name, u.display_name, u.email, u.is_admin, u.status, u.note, u.avatar, u.created_at, u.updated_at
             FROM user_tokens t
             INNER JOIN users u ON u.guid = t.user_guid
             WHERE t.token = ?",
        )
        .bind(token)
        .fetch_optional(conn.deref_mut())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let expires_at: i64 = row.try_get("expires_at")?;
        if expires_at < now {
            let _ = sqlx::query("DELETE FROM user_tokens WHERE token = ?")
                .bind(token)
                .execute(conn.deref_mut())
                .await;
            return Ok(None);
        }
        let user = Self::row_to_user(&row)?;
        if user.status != 1 {
            return Ok(None);
        }
        let device_id: String = row.try_get("device_id")?;
        let device_uuid: String = row.try_get("device_uuid")?;
        let _ = sqlx::query("UPDATE user_tokens SET last_used_at = ? WHERE token = ?")
            .bind(now)
            .bind(token)
            .execute(conn.deref_mut())
            .await;
        Ok(Some(AuthenticatedSession {
            token: token.to_owned(),
            user,
            device_id,
            device_uuid,
        }))
    }

    pub async fn revoke_token(&self, token: &str) -> ResultType<()> {
        let mut conn = self.db.get_conn().await?;
        sqlx::query("DELETE FROM user_tokens WHERE token = ?")
            .bind(token)
            .execute(conn.deref_mut())
            .await?;
        Ok(())
    }

    pub async fn active_session_count(&self) -> ResultType<i64> {
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query("SELECT COUNT(*) as cnt FROM user_tokens WHERE expires_at >= ?")
            .bind(now)
            .fetch_one(conn.deref_mut())
            .await?;
        Ok(row.try_get("cnt")?)
    }

    pub async fn bind_device_to_user(
        &self,
        peer_id: &str,
        uuid: &str,
        user: &UserRecord,
        device_name: Option<&str>,
        os: Option<&str>,
        ip: Option<&str>,
    ) -> ResultType<()> {
        let peer_id = peer_id.trim();
        let uuid = uuid.trim();
        if peer_id.is_empty() {
            return Ok(());
        }
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        if let Some(existing) = sqlx::query(
            "SELECT user_guid, uuid FROM device_metadata WHERE peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(conn.deref_mut())
        .await?
        {
            let existing_owner: String = existing.try_get("user_guid")?;
            let existing_uuid: String = existing.try_get("uuid")?;
            if !existing_owner.is_empty() && existing_owner != user.guid {
                // Prevent a member from hijacking another account's device unless
                // they prove possession of the device's recorded UUID.
                if existing_uuid.is_empty() || uuid.is_empty() || existing_uuid != uuid {
                    log::warn!(
                        "Refused cross-account device bind for peer {} by user {}: UUID proof mismatch",
                        peer_id,
                        user.name
                    );
                    return Ok(());
                }
            }
        }
        sqlx::query(
            "INSERT INTO device_metadata (peer_id, uuid, user_guid, user_name, device_name, os, ip, status, last_heartbeat_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                uuid = CASE WHEN device_metadata.uuid = '' AND excluded.uuid != '' THEN excluded.uuid ELSE device_metadata.uuid END,
                user_guid = excluded.user_guid,
                user_name = excluded.user_name,
                device_name = CASE WHEN excluded.device_name != '' THEN excluded.device_name ELSE device_metadata.device_name END,
                os = CASE WHEN excluded.os != '' THEN excluded.os ELSE device_metadata.os END,
                ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE device_metadata.ip END,
                last_heartbeat_at = excluded.last_heartbeat_at,
                updated_at = excluded.updated_at",
        )
        .bind(peer_id)
        .bind(uuid)
        .bind(&user.guid)
        .bind(&user.name)
        .bind(device_name.unwrap_or("").trim())
        .bind(os.unwrap_or("").trim())
        .bind(ip.unwrap_or("").trim())
        .bind(now)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn unbind_device_from_user(&self, peer_id: &str, user_guid: &str) -> ResultType<()> {
        let peer_id = peer_id.trim();
        if peer_id.is_empty() {
            return Ok(());
        }
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "UPDATE device_metadata SET user_guid='', user_name='', updated_at=? WHERE peer_id=? AND user_guid=?",
        )
        .bind(now)
        .bind(peer_id)
        .bind(user_guid)
        .execute(conn.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn upsert_device_sysinfo(
        &self,
        peer_id: &str,
        uuid: &str,
        device_name: &str,
        username: &str,
        os: &str,
        cpu: &str,
        memory: &str,
        version: &str,
        ip: &str,
        preset_note: &str,
    ) -> ResultType<()> {
        let peer_id = peer_id.trim();
        let uuid = uuid.trim();
        if peer_id.is_empty() {
            return Ok(());
        }
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        if let Some(existing) = sqlx::query(
            "SELECT user_guid, uuid FROM device_metadata WHERE peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(conn.deref_mut())
        .await?
        {
            let existing_owner: String = existing.try_get("user_guid")?;
            let stored_uuid: String = existing.try_get("uuid")?;
            if !existing_owner.is_empty()
                && !stored_uuid.is_empty()
                && (uuid.is_empty() || stored_uuid != uuid)
            {
                bail!("Device UUID mismatch");
            }
        }
        sqlx::query(
            "INSERT INTO device_metadata (peer_id, uuid, device_name, username, os, cpu, memory, version, ip, note, status, last_heartbeat_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                uuid = CASE
                    WHEN device_metadata.user_guid = '' AND excluded.uuid != '' THEN excluded.uuid
                    WHEN device_metadata.uuid = '' AND excluded.uuid != '' THEN excluded.uuid
                    ELSE device_metadata.uuid
                END,
                device_name = CASE WHEN excluded.device_name != '' THEN excluded.device_name ELSE device_metadata.device_name END,
                username = CASE WHEN excluded.username != '' THEN excluded.username ELSE device_metadata.username END,
                os = CASE WHEN excluded.os != '' THEN excluded.os ELSE device_metadata.os END,
                cpu = CASE WHEN excluded.cpu != '' THEN excluded.cpu ELSE device_metadata.cpu END,
                memory = CASE WHEN excluded.memory != '' THEN excluded.memory ELSE device_metadata.memory END,
                version = CASE WHEN excluded.version != '' THEN excluded.version ELSE device_metadata.version END,
                ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE device_metadata.ip END,
                note = CASE WHEN device_metadata.note = '' AND excluded.note != '' THEN excluded.note ELSE device_metadata.note END,
                last_heartbeat_at = excluded.last_heartbeat_at,
                updated_at = excluded.updated_at",
        )
        .bind(peer_id)
        .bind(uuid)
        .bind(device_name.trim())
        .bind(username.trim())
        .bind(os.trim())
        .bind(cpu.trim())
        .bind(memory.trim())
        .bind(version.trim())
        .bind(ip.trim())
        .bind(preset_note.trim())
        .bind(now)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn verify_device_uuid(&self, peer_id: &str, uuid: &str) -> ResultType<bool> {
        let peer_id = peer_id.trim();
        let uuid = uuid.trim();
        if peer_id.is_empty() || uuid.is_empty() {
            return Ok(false);
        }
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query("SELECT uuid FROM device_metadata WHERE peer_id = ?")
            .bind(peer_id)
            .fetch_optional(conn.deref_mut())
            .await?;
        Ok(row
            .and_then(|r| r.try_get::<String, _>("uuid").ok())
            .is_some_and(|stored| !stored.is_empty() && stored == uuid))
    }

    pub async fn touch_device_heartbeat(
        &self,
        peer_id: &str,
        uuid: &str,
        ip: &str,
    ) -> ResultType<bool> {
        let peer_id = peer_id.trim();
        let uuid = uuid.trim();
        if peer_id.is_empty() {
            return Ok(false);
        }
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        let existing = sqlx::query(
            "SELECT user_guid, uuid, device_name, os FROM device_metadata WHERE peer_id = ?",
        )
        .bind(peer_id)
        .fetch_optional(conn.deref_mut())
        .await?;
        let needs_sysinfo = match existing {
            Some(row) => {
                let existing_owner: String = row.try_get("user_guid")?;
                let stored_uuid: String = row.try_get("uuid")?;
                if !existing_owner.is_empty()
                    && !stored_uuid.is_empty()
                    && (uuid.is_empty() || stored_uuid != uuid)
                {
                    return Ok(false);
                }
                let dname: String = row.try_get("device_name")?;
                let os: String = row.try_get("os")?;
                sqlx::query(
                    "UPDATE device_metadata SET
                        uuid = CASE
                            WHEN user_guid = '' AND ? != '' THEN ?
                            WHEN uuid = '' AND ? != '' THEN ?
                            ELSE uuid
                        END,
                        ip = CASE WHEN ? != '' THEN ? ELSE ip END,
                        last_heartbeat_at = ?,
                        updated_at = ?
                     WHERE peer_id = ?",
                )
                .bind(uuid)
                .bind(uuid)
                .bind(uuid)
                .bind(uuid)
                .bind(ip.trim())
                .bind(ip.trim())
                .bind(now)
                .bind(now)
                .bind(peer_id)
                .execute(conn.deref_mut())
                .await?;
                dname.is_empty() && os.is_empty()
            }
            None => {
                sqlx::query(
                    "INSERT INTO device_metadata (peer_id, uuid, ip, status, last_heartbeat_at, updated_at)
                     VALUES (?, ?, ?, 1, ?, ?)",
                )
                .bind(peer_id)
                .bind(uuid.trim())
                .bind(ip.trim())
                .bind(now)
                .bind(now)
                .execute(conn.deref_mut())
                .await?;
                true
            }
        };
        Ok(needs_sysinfo)
    }

    fn row_to_device(row: &sqlx::sqlite::SqliteRow) -> ResultType<DeviceRecord> {
        Ok(DeviceRecord {
            peer_id: row.try_get("peer_id")?,
            uuid: row.try_get("uuid")?,
            user_guid: row.try_get("user_guid")?,
            user_name: row.try_get("user_name")?,
            device_name: row.try_get("device_name")?,
            username: row.try_get("username")?,
            os: row.try_get("os")?,
            cpu: row.try_get("cpu")?,
            memory: row.try_get("memory")?,
            version: row.try_get("version")?,
            ip: row.try_get("ip")?,
            device_group_name: row.try_get("device_group_name")?,
            note: row.try_get("note")?,
            alias: row.try_get("alias")?,
            status: row.try_get("status")?,
            last_heartbeat_at: row.try_get("last_heartbeat_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    pub async fn get_device(&self, peer_id: &str) -> ResultType<Option<DeviceRecord>> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query(
            "SELECT peer_id, uuid, user_guid, user_name, device_name, username, os, cpu, memory, version, ip, device_group_name, note, alias, status, last_heartbeat_at, updated_at
             FROM device_metadata WHERE peer_id = ?",
        )
        .bind(peer_id.trim())
        .fetch_optional(conn.deref_mut())
        .await?;
        match row {
            Some(r) => Ok(Some(Self::row_to_device(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn is_device_disabled(&self, peer_id: &str) -> ResultType<bool> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query("SELECT status FROM device_metadata WHERE peer_id = ?")
            .bind(peer_id.trim())
            .fetch_optional(conn.deref_mut())
            .await?;
        Ok(row
            .and_then(|r| r.try_get::<i64, _>("status").ok())
            .is_some_and(|s| s == 0))
    }

    pub async fn list_devices(
        &self,
        owner_user_guid: Option<&str>,
        status_filter: Option<i64>,
        search: Option<&str>,
    ) -> ResultType<Vec<DeviceRecord>> {
        let mut conn = self.db.get_conn().await?;
        let rows = sqlx::query(
            "SELECT peer_id, uuid, user_guid, user_name, device_name, username, os, cpu, memory, version, ip, device_group_name, note, alias, status, last_heartbeat_at, updated_at
             FROM device_metadata
             ORDER BY updated_at DESC",
        )
        .fetch_all(conn.deref_mut())
        .await?;
        let needle = search
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let mut out = Vec::new();
        for row in rows {
            let dev = Self::row_to_device(&row)?;
            if let Some(uid) = owner_user_guid {
                if dev.user_guid != uid {
                    continue;
                }
            }
            if let Some(st) = status_filter {
                if dev.status != st {
                    continue;
                }
            }
            if let Some(ref q) = needle {
                let matched = dev.peer_id.to_ascii_lowercase().contains(q)
                    || dev.device_name.to_ascii_lowercase().contains(q)
                    || dev.username.to_ascii_lowercase().contains(q)
                    || dev.user_name.to_ascii_lowercase().contains(q)
                    || dev.alias.to_ascii_lowercase().contains(q)
                    || dev.note.to_ascii_lowercase().contains(q);
                if !matched {
                    continue;
                }
            }
            out.push(dev);
        }
        if owner_user_guid.is_none() {
            // Also include peers registered via rendezvous that have not yet posted HTTP metadata,
            // so administrators can inspect, bind, or disable them from the Admin Panel.
            let peer_rows = sqlx::query(
                "SELECT id, info FROM peer WHERE id NOT IN (SELECT peer_id FROM device_metadata)",
            )
            .fetch_all(conn.deref_mut())
            .await
            .unwrap_or_default();
            for row in peer_rows {
                let id: String = row.try_get("id").unwrap_or_default();
                if id.is_empty() {
                    continue;
                }
                let info_str: String = row.try_get("info").unwrap_or_default();
                let ip = serde_json::from_str::<serde_json::Value>(&info_str)
                    .ok()
                    .and_then(|v| v.get("ip").and_then(|x| x.as_str()).map(|s| s.to_owned()))
                    .unwrap_or_default();
                let dev = DeviceRecord {
                    peer_id: id,
                    uuid: String::new(),
                    user_guid: String::new(),
                    user_name: String::new(),
                    device_name: String::new(),
                    username: String::new(),
                    os: String::new(),
                    cpu: String::new(),
                    memory: String::new(),
                    version: String::new(),
                    ip,
                    device_group_name: String::new(),
                    note: String::new(),
                    alias: String::new(),
                    status: 1,
                    last_heartbeat_at: 0,
                    updated_at: 0,
                };
                if let Some(st) = status_filter {
                    if dev.status != st {
                        continue;
                    }
                }
                if let Some(ref q) = needle {
                    let matched = dev.peer_id.to_ascii_lowercase().contains(q)
                        || dev.ip.to_ascii_lowercase().contains(q);
                    if !matched {
                        continue;
                    }
                }
                out.push(dev);
            }
        }
        Ok(out)
    }

    pub async fn admin_update_device(
        &self,
        peer_id: &str,
        owner_user_guid: Option<&str>,
        alias: Option<&str>,
        note: Option<&str>,
        status: Option<i64>,
        device_group_name: Option<&str>,
    ) -> ResultType<DeviceRecord> {
        let peer_id = peer_id.trim();
        let mut dev = match self.get_device(peer_id).await? {
            Some(d) => d,
            None => {
                // Allow managing rendezvous-only peers present in the `peer` table.
                let mut conn = self.db.get_conn().await?;
                let peer_row = sqlx::query("SELECT info FROM peer WHERE id = ?")
                    .bind(peer_id)
                    .fetch_optional(conn.deref_mut())
                    .await?;
                let Some(row) = peer_row else {
                    bail!("Device not found");
                };
                let info_str: String = row.try_get("info").unwrap_or_default();
                let ip = serde_json::from_str::<serde_json::Value>(&info_str)
                    .ok()
                    .and_then(|v| v.get("ip").and_then(|x| x.as_str()).map(|s| s.to_owned()))
                    .unwrap_or_default();
                DeviceRecord {
                    peer_id: peer_id.to_owned(),
                    uuid: String::new(),
                    user_guid: String::new(),
                    user_name: String::new(),
                    device_name: String::new(),
                    username: String::new(),
                    os: String::new(),
                    cpu: String::new(),
                    memory: String::new(),
                    version: String::new(),
                    ip,
                    device_group_name: String::new(),
                    note: String::new(),
                    alias: String::new(),
                    status: 1,
                    last_heartbeat_at: 0,
                    updated_at: 0,
                }
            }
        };
        if let Some(uid) = owner_user_guid {
            if uid.trim().is_empty() {
                dev.user_guid.clear();
                dev.user_name.clear();
            } else {
                let Some(u) = self.get_user_by_guid(uid.trim()).await? else {
                    bail!("Target user not found");
                };
                dev.user_guid = u.guid;
                dev.user_name = u.name;
            }
        }
        if let Some(v) = alias {
            dev.alias = v.trim().to_owned();
        }
        if let Some(v) = note {
            dev.note = v.trim().to_owned();
        }
        if let Some(v) = status {
            dev.status = v;
        }
        if let Some(v) = device_group_name {
            dev.device_group_name = v.trim().to_owned();
        }
        let now = now_secs();
        dev.updated_at = now;
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "INSERT INTO device_metadata (peer_id, user_guid, user_name, ip, alias, note, status, device_group_name, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(peer_id) DO UPDATE SET
                user_guid = excluded.user_guid,
                user_name = excluded.user_name,
                alias = excluded.alias,
                note = excluded.note,
                status = excluded.status,
                device_group_name = excluded.device_group_name,
                updated_at = excluded.updated_at",
        )
        .bind(peer_id)
        .bind(&dev.user_guid)
        .bind(&dev.user_name)
        .bind(&dev.ip)
        .bind(&dev.alias)
        .bind(&dev.note)
        .bind(dev.status)
        .bind(&dev.device_group_name)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        drop(conn);

        if !dev.user_guid.is_empty() && (alias.is_some() || note.is_some()) {
            let _ = self
                .upsert_remark(&dev.user_guid, peer_id, alias, note)
                .await?;
        }
        Ok(dev)
    }

    pub async fn delete_device(&self, peer_id: &str) -> ResultType<()> {
        let peer_id = peer_id.trim();
        let mut conn = self.db.get_conn().await?;
        sqlx::query("DELETE FROM device_metadata WHERE peer_id = ?")
            .bind(peer_id)
            .execute(conn.deref_mut())
            .await?;
        let _ = sqlx::query("DELETE FROM peer WHERE id = ?")
            .bind(peer_id)
            .execute(conn.deref_mut())
            .await;
        Ok(())
    }

    pub async fn ensure_personal_ab(&self, user_guid: &str) -> ResultType<String> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query(
            "SELECT guid FROM address_books WHERE owner_user_guid = ? AND is_personal = 1 LIMIT 1",
        )
        .bind(user_guid)
        .fetch_optional(conn.deref_mut())
        .await?;
        if let Some(r) = row {
            return Ok(r.try_get("guid")?);
        }
        let guid = uuid::Uuid::new_v4().to_string();
        let now = now_secs();
        sqlx::query(
            "INSERT INTO address_books (guid, owner_user_guid, name, note, is_personal, created_at, updated_at)
             VALUES (?, ?, 'Personal', '', 1, ?, ?)",
        )
        .bind(&guid)
        .bind(user_guid)
        .bind(now)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        Ok(guid)
    }

    pub async fn verify_ab_access(&self, ab_guid: &str, user_guid: &str) -> ResultType<bool> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query("SELECT owner_user_guid FROM address_books WHERE guid = ?")
            .bind(ab_guid)
            .fetch_optional(conn.deref_mut())
            .await?;
        Ok(row
            .and_then(|r| r.try_get::<String, _>("owner_user_guid").ok())
            .is_some_and(|owner| owner == user_guid))
    }

    pub async fn list_ab_peers(
        &self,
        ab_guid: &str,
        user_guid: &str,
    ) -> ResultType<Vec<AbPeerRecord>> {
        let remarks = self.get_remarks_map(user_guid).await?;
        let mut conn = self.db.get_conn().await?;
        let rows = sqlx::query(
            "SELECT peer_id, username, hostname, platform, alias, note, tags, hash, password, force_always_relay, rdp_port, rdp_username
             FROM ab_peers WHERE ab_guid = ? ORDER BY updated_at DESC",
        )
        .bind(ab_guid)
        .fetch_all(conn.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.try_get("peer_id")?;
            let tags_raw: String = row.try_get("tags")?;
            let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
            let mut alias: String = row.try_get("alias")?;
            let mut note: String = row.try_get("note")?;
            if let Some(rem) = remarks.get(&id) {
                if !rem.alias.is_empty() || alias.is_empty() {
                    alias = rem.alias.clone();
                }
                if !rem.note.is_empty() || note.is_empty() {
                    note = rem.note.clone();
                }
            }
            out.push(AbPeerRecord {
                id,
                username: row.try_get("username")?,
                hostname: row.try_get("hostname")?,
                platform: row.try_get("platform")?,
                alias,
                note,
                tags,
                hash: row.try_get("hash")?,
                password: row.try_get("password")?,
                force_always_relay: row.try_get::<i64, _>("force_always_relay")? != 0,
                rdp_port: row.try_get("rdp_port")?,
                rdp_username: row.try_get("rdp_username")?,
                same_server: true,
            });
        }
        Ok(out)
    }

    pub async fn add_ab_peer(
        &self,
        ab_guid: &str,
        user_guid: &str,
        peer: &AbPeerRecord,
    ) -> ResultType<Option<RemarkRecord>> {
        let peer_id = peer.id.trim();
        if peer_id.is_empty() {
            bail!("Peer id is required");
        }
        let now = now_secs();
        let tags_json = serde_json::to_string(&peer.tags).unwrap_or_else(|_| "[]".to_owned());
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "INSERT INTO ab_peers (ab_guid, peer_id, username, hostname, platform, alias, note, tags, hash, password, force_always_relay, rdp_port, rdp_username, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(ab_guid, peer_id) DO UPDATE SET
                username = CASE WHEN excluded.username != '' THEN excluded.username ELSE ab_peers.username END,
                hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE ab_peers.hostname END,
                platform = CASE WHEN excluded.platform != '' THEN excluded.platform ELSE ab_peers.platform END,
                alias = CASE WHEN excluded.alias != '' THEN excluded.alias ELSE ab_peers.alias END,
                note = CASE WHEN excluded.note != '' THEN excluded.note ELSE ab_peers.note END,
                tags = excluded.tags,
                hash = CASE WHEN excluded.hash != '' THEN excluded.hash ELSE ab_peers.hash END,
                password = CASE WHEN excluded.password != '' THEN excluded.password ELSE ab_peers.password END,
                force_always_relay = excluded.force_always_relay,
                rdp_port = excluded.rdp_port,
                rdp_username = excluded.rdp_username,
                updated_at = excluded.updated_at",
        )
        .bind(ab_guid)
        .bind(peer_id)
        .bind(&peer.username)
        .bind(&peer.hostname)
        .bind(&peer.platform)
        .bind(&peer.alias)
        .bind(&peer.note)
        .bind(&tags_json)
        .bind(&peer.hash)
        .bind(&peer.password)
        .bind(if peer.force_always_relay { 1i64 } else { 0i64 })
        .bind(&peer.rdp_port)
        .bind(&peer.rdp_username)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        drop(conn);

        if !peer.alias.is_empty() || !peer.note.is_empty() {
            let rem = self
                .upsert_remark(
                    user_guid,
                    peer_id,
                    if peer.alias.is_empty() {
                        None
                    } else {
                        Some(peer.alias.as_str())
                    },
                    if peer.note.is_empty() {
                        None
                    } else {
                        Some(peer.note.as_str())
                    },
                )
                .await?;
            return Ok(Some(rem));
        }
        Ok(None)
    }

    pub async fn update_ab_peer_fields(
        &self,
        ab_guid: &str,
        user_guid: &str,
        peer_id: &str,
        patch: &Value,
    ) -> ResultType<Option<RemarkRecord>> {
        let peer_id = peer_id.trim();
        if peer_id.is_empty() {
            bail!("Peer id is required");
        }
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        let existing = sqlx::query(
            "SELECT username, hostname, platform, alias, note, tags, hash, password, force_always_relay, rdp_port, rdp_username
             FROM ab_peers WHERE ab_guid = ? AND peer_id = ?",
        )
        .bind(ab_guid)
        .bind(peer_id)
        .fetch_optional(conn.deref_mut())
        .await?;

        let (
            mut username,
            mut hostname,
            mut platform,
            mut alias,
            mut note,
            mut tags_json,
            mut hash,
            mut password,
            mut force_always_relay,
            mut rdp_port,
            mut rdp_username,
        ) = match existing {
            Some(row) => (
                row.try_get::<String, _>("username")?,
                row.try_get::<String, _>("hostname")?,
                row.try_get::<String, _>("platform")?,
                row.try_get::<String, _>("alias")?,
                row.try_get::<String, _>("note")?,
                row.try_get::<String, _>("tags")?,
                row.try_get::<String, _>("hash")?,
                row.try_get::<String, _>("password")?,
                row.try_get::<i64, _>("force_always_relay")?,
                row.try_get::<String, _>("rdp_port")?,
                row.try_get::<String, _>("rdp_username")?,
            ),
            None => (
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                "[]".to_owned(),
                String::new(),
                String::new(),
                0i64,
                String::new(),
                String::new(),
            ),
        };

        let mut alias_changed = None;
        let mut note_changed = None;

        if let Some(v) = patch.get("username").and_then(Value::as_str) {
            username = v.to_owned();
        }
        if let Some(v) = patch.get("hostname").and_then(Value::as_str) {
            hostname = v.to_owned();
        }
        if let Some(v) = patch.get("platform").and_then(Value::as_str) {
            platform = v.to_owned();
        }
        if let Some(v) = patch.get("alias").and_then(Value::as_str) {
            alias = v.to_owned();
            alias_changed = Some(alias.clone());
        }
        if let Some(v) = patch.get("note").and_then(Value::as_str) {
            note = v.to_owned();
            note_changed = Some(note.clone());
        }
        if let Some(v) = patch.get("tags").and_then(Value::as_array) {
            let list: Vec<String> = v
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect();
            tags_json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_owned());
        }
        if let Some(v) = patch.get("hash").and_then(Value::as_str) {
            hash = v.to_owned();
        }
        if let Some(v) = patch.get("password").and_then(Value::as_str) {
            password = v.to_owned();
        }
        if let Some(v) = patch.get("forceAlwaysRelay") {
            force_always_relay = match v {
                Value::Bool(b) => i64::from(*b),
                Value::String(s) => i64::from(s == "true"),
                _ => force_always_relay,
            };
        }
        if let Some(v) = patch.get("rdpPort").and_then(Value::as_str) {
            rdp_port = v.to_owned();
        }
        if let Some(v) = patch.get("rdpUsername").and_then(Value::as_str) {
            rdp_username = v.to_owned();
        }

        sqlx::query(
            "INSERT INTO ab_peers (ab_guid, peer_id, username, hostname, platform, alias, note, tags, hash, password, force_always_relay, rdp_port, rdp_username, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(ab_guid, peer_id) DO UPDATE SET
                username=excluded.username,
                hostname=excluded.hostname,
                platform=excluded.platform,
                alias=excluded.alias,
                note=excluded.note,
                tags=excluded.tags,
                hash=excluded.hash,
                password=excluded.password,
                force_always_relay=excluded.force_always_relay,
                rdp_port=excluded.rdp_port,
                rdp_username=excluded.rdp_username,
                updated_at=excluded.updated_at",
        )
        .bind(ab_guid)
        .bind(peer_id)
        .bind(&username)
        .bind(&hostname)
        .bind(&platform)
        .bind(&alias)
        .bind(&note)
        .bind(&tags_json)
        .bind(&hash)
        .bind(&password)
        .bind(force_always_relay)
        .bind(&rdp_port)
        .bind(&rdp_username)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        drop(conn);

        if alias_changed.is_some() || note_changed.is_some() {
            let rem = self
                .upsert_remark(
                    user_guid,
                    peer_id,
                    alias_changed.as_deref(),
                    note_changed.as_deref(),
                )
                .await?;
            return Ok(Some(rem));
        }
        Ok(None)
    }

    pub async fn delete_ab_peers(&self, ab_guid: &str, ids: &[String]) -> ResultType<()> {
        let mut conn = self.db.get_conn().await?;
        for id in ids {
            sqlx::query("DELETE FROM ab_peers WHERE ab_guid = ? AND peer_id = ?")
                .bind(ab_guid)
                .bind(id.trim())
                .execute(conn.deref_mut())
                .await?;
        }
        Ok(())
    }

    pub async fn list_ab_tags(&self, ab_guid: &str) -> ResultType<Vec<AbTagRecord>> {
        let mut conn = self.db.get_conn().await?;
        let rows = sqlx::query("SELECT name, color FROM ab_tags WHERE ab_guid = ? ORDER BY name ASC")
            .bind(ab_guid)
            .fetch_all(conn.deref_mut())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AbTagRecord {
                name: row.try_get("name")?,
                color: row.try_get("color")?,
            });
        }
        Ok(out)
    }

    pub async fn upsert_ab_tag(&self, ab_guid: &str, name: &str, color: i64) -> ResultType<()> {
        let name = name.trim();
        if name.is_empty() {
            bail!("Tag name is required");
        }
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "INSERT INTO ab_tags (ab_guid, name, color) VALUES (?, ?, ?)
             ON CONFLICT(ab_guid, name) DO UPDATE SET color = excluded.color",
        )
        .bind(ab_guid)
        .bind(name)
        .bind(color)
        .execute(conn.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn rename_ab_tag(&self, ab_guid: &str, old_name: &str, new_name: &str) -> ResultType<()> {
        let new_name = new_name.trim();
        if new_name.is_empty() {
            bail!("New tag name is required");
        }
        let mut conn = self.db.get_conn().await?;
        sqlx::query("UPDATE ab_tags SET name = ? WHERE ab_guid = ? AND name = ?")
            .bind(new_name)
            .bind(ab_guid)
            .bind(old_name)
            .execute(conn.deref_mut())
            .await?;
        let rows = sqlx::query("SELECT peer_id, tags FROM ab_peers WHERE ab_guid = ?")
            .bind(ab_guid)
            .fetch_all(conn.deref_mut())
            .await?;
        for row in rows {
            let peer_id: String = row.try_get("peer_id")?;
            let tags_raw: String = row.try_get("tags")?;
            let mut tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
            let mut changed = false;
            for t in &mut tags {
                if t == old_name {
                    *t = new_name.to_owned();
                    changed = true;
                }
            }
            if changed {
                let updated = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_owned());
                sqlx::query("UPDATE ab_peers SET tags = ? WHERE ab_guid = ? AND peer_id = ?")
                    .bind(&updated)
                    .bind(ab_guid)
                    .bind(&peer_id)
                    .execute(conn.deref_mut())
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_ab_tags(&self, ab_guid: &str, names: &[String]) -> ResultType<()> {
        let mut conn = self.db.get_conn().await?;
        for name in names {
            sqlx::query("DELETE FROM ab_tags WHERE ab_guid = ? AND name = ?")
                .bind(ab_guid)
                .bind(name)
                .execute(conn.deref_mut())
                .await?;
        }
        let rows = sqlx::query("SELECT peer_id, tags FROM ab_peers WHERE ab_guid = ?")
            .bind(ab_guid)
            .fetch_all(conn.deref_mut())
            .await?;
        for row in rows {
            let peer_id: String = row.try_get("peer_id")?;
            let tags_raw: String = row.try_get("tags")?;
            let mut tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
            let orig_len = tags.len();
            tags.retain(|t| !names.iter().any(|n| n == t));
            if tags.len() != orig_len {
                let updated = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_owned());
                sqlx::query("UPDATE ab_peers SET tags = ? WHERE ab_guid = ? AND peer_id = ?")
                    .bind(&updated)
                    .bind(ab_guid)
                    .bind(&peer_id)
                    .execute(conn.deref_mut())
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn next_user_revision(&self, user_guid: &str) -> ResultType<i64> {
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "INSERT INTO user_sync_state (user_guid, revision, updated_at) VALUES (?, 1, ?)
             ON CONFLICT(user_guid) DO UPDATE SET revision = user_sync_state.revision + 1, updated_at = excluded.updated_at",
        )
        .bind(user_guid)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        let row = sqlx::query("SELECT revision FROM user_sync_state WHERE user_guid = ?")
            .bind(user_guid)
            .fetch_one(conn.deref_mut())
            .await?;
        Ok(row.try_get("revision")?)
    }

    pub async fn get_user_revision(&self, user_guid: &str) -> ResultType<i64> {
        let mut conn = self.db.get_conn().await?;
        let row = sqlx::query("SELECT revision FROM user_sync_state WHERE user_guid = ?")
            .bind(user_guid)
            .fetch_optional(conn.deref_mut())
            .await?;
        Ok(row
            .and_then(|r| r.try_get::<i64, _>("revision").ok())
            .unwrap_or(0))
    }

    pub async fn upsert_remark(
        &self,
        user_guid: &str,
        peer_id: &str,
        alias: Option<&str>,
        note: Option<&str>,
    ) -> ResultType<RemarkRecord> {
        let peer_id = peer_id.trim();
        if peer_id.is_empty() {
            bail!("Peer id is required");
        }
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        let mut tx = sqlx::Connection::begin(conn.deref_mut()).await?;
        sqlx::query(
            "INSERT INTO user_sync_state (user_guid, revision, updated_at)
             VALUES (?, 1, ?)
             ON CONFLICT(user_guid) DO UPDATE SET
                revision = user_sync_state.revision + 1,
                updated_at = excluded.updated_at",
        )
        .bind(user_guid)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let rev: i64 = sqlx::query("SELECT revision FROM user_sync_state WHERE user_guid = ?")
            .bind(user_guid)
            .fetch_one(&mut *tx)
            .await?
            .try_get("revision")?;

        let existing = sqlx::query(
            "SELECT alias, note FROM account_peer_remarks WHERE user_guid = ? AND peer_id = ?",
        )
        .bind(user_guid)
        .bind(peer_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (mut cur_alias, mut cur_note) = match existing {
            Some(r) => (
                r.try_get::<String, _>("alias")?,
                r.try_get::<String, _>("note")?,
            ),
            None => {
                let dev_row = sqlx::query(
                    "SELECT alias, note FROM device_metadata WHERE peer_id = ? AND user_guid = ?",
                )
                .bind(peer_id)
                .bind(user_guid)
                .fetch_optional(&mut *tx)
                .await?;
                match dev_row {
                    Some(d) => (
                        d.try_get::<String, _>("alias")?,
                        d.try_get::<String, _>("note")?,
                    ),
                    None => (String::new(), String::new()),
                }
            }
        };
        if let Some(a) = alias {
            cur_alias = a.trim().to_owned();
        }
        if let Some(n) = note {
            cur_note = n.trim().to_owned();
        }
        sqlx::query(
            "INSERT INTO account_peer_remarks (user_guid, peer_id, alias, note, revision, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(user_guid, peer_id) DO UPDATE SET
                alias = excluded.alias,
                note = excluded.note,
                revision = excluded.revision,
                updated_at = excluded.updated_at",
        )
        .bind(user_guid)
        .bind(peer_id)
        .bind(&cur_alias)
        .bind(&cur_note)
        .bind(rev)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE ab_peers SET alias = ?, note = ?, updated_at = ?
             WHERE peer_id = ? AND ab_guid IN (SELECT guid FROM address_books WHERE owner_user_guid = ? AND is_personal = 1)",
        )
        .bind(&cur_alias)
        .bind(&cur_note)
        .bind(now)
        .bind(peer_id)
        .bind(user_guid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE device_metadata SET alias = ?, note = ?, updated_at = ?
             WHERE peer_id = ? AND user_guid = ?",
        )
        .bind(&cur_alias)
        .bind(&cur_note)
        .bind(now)
        .bind(peer_id)
        .bind(user_guid)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(RemarkRecord {
            peer_id: peer_id.to_owned(),
            alias: cur_alias,
            note: cur_note,
            revision: rev,
            updated_at: now,
        })
    }

    pub async fn list_remarks(
        &self,
        user_guid: &str,
        since_rev: Option<i64>,
    ) -> ResultType<Vec<RemarkRecord>> {
        let mut conn = self.db.get_conn().await?;
        let rows = if let Some(since) = since_rev {
            sqlx::query(
                "SELECT peer_id, alias, note, revision, updated_at
                 FROM account_peer_remarks
                 WHERE user_guid = ? AND revision > ?
                 ORDER BY revision ASC",
            )
            .bind(user_guid)
            .bind(since)
            .fetch_all(conn.deref_mut())
            .await?
        } else {
            sqlx::query(
                "SELECT peer_id, alias, note, revision, updated_at
                 FROM account_peer_remarks
                 WHERE user_guid = ?
                 ORDER BY updated_at DESC",
            )
            .bind(user_guid)
            .fetch_all(conn.deref_mut())
            .await?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(RemarkRecord {
                peer_id: r.try_get("peer_id")?,
                alias: r.try_get("alias")?,
                note: r.try_get("note")?,
                revision: r.try_get("revision")?,
                updated_at: r.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    pub async fn get_remarks_map(&self, user_guid: &str) -> ResultType<HashMap<String, RemarkRecord>> {
        let list = self.list_remarks(user_guid, None).await?;
        Ok(list.into_iter().map(|r| (r.peer_id.clone(), r)).collect())
    }

    pub async fn list_all_remarks_admin(&self) -> ResultType<Vec<(String, String, RemarkRecord)>> {
        let mut conn = self.db.get_conn().await?;
        let rows = sqlx::query(
            "SELECT r.user_guid, u.name as user_name, r.peer_id, r.alias, r.note, r.revision, r.updated_at
             FROM account_peer_remarks r
             LEFT JOIN users u ON u.guid = r.user_guid
             ORDER BY r.updated_at DESC
             LIMIT 500",
        )
        .fetch_all(conn.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let user_guid: String = r.try_get("user_guid")?;
            let user_name: String = r.try_get::<Option<String>, _>("user_name")?.unwrap_or_default();
            out.push((
                user_guid,
                user_name,
                RemarkRecord {
                    peer_id: r.try_get("peer_id")?,
                    alias: r.try_get("alias")?,
                    note: r.try_get("note")?,
                    revision: r.try_get("revision")?,
                    updated_at: r.try_get("updated_at")?,
                },
            ));
        }
        Ok(out)
    }

    pub async fn record_audit(
        &self,
        kind: &str,
        peer_id: &str,
        action: &str,
        ip: &str,
        detail: &str,
    ) -> ResultType<()> {
        let now = now_secs();
        let mut conn = self.db.get_conn().await?;
        sqlx::query(
            "INSERT INTO conn_audits (kind, peer_id, action, ip, detail, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(kind)
        .bind(peer_id)
        .bind(action)
        .bind(ip)
        .bind(detail)
        .bind(now)
        .execute(conn.deref_mut())
        .await?;
        // Keep audit table bounded to latest 5000 entries.
        let _ = sqlx::query(
            "DELETE FROM conn_audits WHERE id NOT IN (SELECT id FROM conn_audits ORDER BY id DESC LIMIT 5000)",
        )
        .execute(conn.deref_mut())
        .await;
        Ok(())
    }

    pub async fn list_audits(&self, limit: i64) -> ResultType<Vec<ConnAuditRecord>> {
        let limit = limit.clamp(1, 500);
        let mut conn = self.db.get_conn().await?;
        let rows = sqlx::query(
            "SELECT id, kind, peer_id, action, ip, detail, created_at
             FROM conn_audits ORDER BY id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(conn.deref_mut())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(ConnAuditRecord {
                id: r.try_get("id")?,
                kind: r.try_get("kind")?,
                peer_id: r.try_get("peer_id")?,
                action: r.try_get("action")?,
                ip: r.try_get("ip")?,
                detail: r.try_get("detail")?,
                created_at: r.try_get("created_at")?,
            });
        }
        Ok(out)
    }

    /// Checks whether `target_peer_id` is currently owned by `user_guid` and enabled,
    /// and if `same_account_passwordless` is enabled, issues a short-lived single-use grant token.
    pub async fn issue_same_account_grant(
        &self,
        user: &UserRecord,
        controller_id: &str,
        target_peer_id: &str,
    ) -> ResultType<Option<String>> {
        let settings = self.get_settings().await?;
        if !settings.same_account_passwordless {
            return Ok(None);
        }
        let target_peer_id = target_peer_id.trim();
        let Some(target) = self.get_device(target_peer_id).await? else {
            return Ok(None);
        };
        if target.status != 1 || target.user_guid != user.guid {
            return Ok(None);
        }
        let token = random_token(32);
        let expires_at = Instant::now() + Duration::from_secs(SAME_ACCOUNT_GRANT_TTL_SECS);
        let mut guard = self.grants.lock().unwrap();
        let now = Instant::now();
        guard.retain(|_, v| v.expires_at > now);
        guard.insert(
            token.clone(),
            PendingGrant {
                user_guid: user.guid.clone(),
                user_name: user.name.clone(),
                controller_id: controller_id.trim().to_owned(),
                target_peer_id: target_peer_id.to_owned(),
                expires_at,
            },
        );
        Ok(Some(token))
    }

    pub async fn verify_and_consume_same_account_grant(
        &self,
        grant_token: &str,
        target_peer_id: &str,
        target_peer_uuid: Option<&str>,
    ) -> ResultType<Option<VerifiedGrant>> {
        let settings = self.get_settings().await?;
        if !settings.same_account_passwordless {
            return Ok(None);
        }
        let entry = {
            let mut guard = self.grants.lock().unwrap();
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
            guard.remove(grant_token.trim())
        };
        let Some(grant) = entry else {
            return Ok(None);
        };
        if grant.target_peer_id != target_peer_id.trim() {
            return Ok(None);
        }
        let Some(dev) = self.get_device(target_peer_id.trim()).await? else {
            return Ok(None);
        };
        if dev.status != 1 || dev.user_guid != grant.user_guid {
            return Ok(None);
        }
        if let Some(uuid) = target_peer_uuid.map(str::trim).filter(|u| !u.is_empty()) {
            if !dev.uuid.is_empty() && dev.uuid != uuid {
                return Ok(None);
            }
        }
        let Some(user) = self.get_user_by_guid(&grant.user_guid).await? else {
            return Ok(None);
        };
        if user.status != 1 {
            return Ok(None);
        }
        Ok(Some(VerifiedGrant {
            user_guid: grant.user_guid,
            user_name: grant.user_name,
            controller_id: grant.controller_id,
            target_peer_id: grant.target_peer_id,
        }))
    }

    pub async fn check_same_account(
        &self,
        user_guid: &str,
        target_peer_id: &str,
    ) -> ResultType<bool> {
        let settings = self.get_settings().await?;
        if !settings.same_account_passwordless {
            return Ok(false);
        }
        let Some(dev) = self.get_device(target_peer_id.trim()).await? else {
            return Ok(false);
        };
        Ok(dev.status == 1 && dev.user_guid == user_guid)
    }

    /// Evaluates whether a rendezvous connection (PunchHoleRequest / RequestRelay) is permitted
    /// under current server settings (`require_login`) and device/account status.
    /// Returns `Ok(None)` when allowed, or `Ok(Some(reason))` when refused.
    pub async fn check_rendezvous_access(
        &self,
        token: &str,
        target_peer_id: &str,
    ) -> ResultType<Option<&'static str>> {
        if self.is_device_disabled(target_peer_id).await? {
            return Ok(Some("Device is disabled by administrator"));
        }
        let settings = self.get_settings().await?;
        if !settings.require_login {
            return Ok(None);
        }
        if token.trim().is_empty() {
            return Ok(Some("Login required by server"));
        }
        match self.authenticate_token(token).await? {
            Some(_) => Ok(None),
            None => Ok(Some("Invalid or expired login token")),
        }
    }
}
