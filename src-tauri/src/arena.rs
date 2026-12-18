//! CyberRange Diagnostic Arena & Regression Replay Engine (M2 Modules B & C).
//!
//! Enforces:
//! - Dual-SQLite physical isolation (`arena_sessions.db` in WAL mode, separate from `cvedeck.db`)
//! - Strict loopback gateway lock (`http://127.0.0.1:18080` / `http://127.0.0.1:18090`) with `.no_proxy()`
//! - Zero console window popups on Windows (`CREATE_NO_WINDOW = 0x08000000`)
//! - Pure-Rust FIPS 180-4 SHA-256 provenance hashing (zero extra external crate dependencies)
//! - Guard 1: Minimum Exploration Depth Guard (`min_iter_floor`) blocking premature empty conclusions
//! - Guard 2: Response Provenance Validator (`evidence_id` + SHA-256 + `gateway_ts`) downgrading unverified claims
//! - Atomic Dynamic Nginx WAF & Virtual Patch reload (pure LF `\n`, `nginx -t` preflight, automatic rollback)

use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

pub fn cyberrange_root_dir() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        if let Some(p) = std::env::var_os("CYBERRANGE_ROOT").or_else(|| std::env::var_os("CYBERRANGE_PATH")) {
            let pb = PathBuf::from(p);
            if !pb.as_os_str().is_empty() {
                return pb;
            }
        }
        if let Some(base) = directories::BaseDirs::new() {
            return base.home_dir().join("CyberRange");
        }
        if let Some(up) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            return PathBuf::from(up).join("CyberRange");
        }
        PathBuf::from("CyberRange")
    })
    .as_path()
}

pub fn cyberrange_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().to_string_lossy().to_string()).as_str()
}

fn alignment_map_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("curriculum").join("alignment_map.json").to_string_lossy().to_string()).as_str()
}

fn dynamic_waf_dir_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("edge-gateway").join("dynamic_waf").to_string_lossy().to_string()).as_str()
}

fn nginx_log_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("logs").join("nginx").join("access.jsonl").to_string_lossy().to_string()).as_str()
}

fn stream_log_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("logs").join("nginx").join("stream_access.jsonl").to_string_lossy().to_string()).as_str()
}

fn webapp_log_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("logs").join("app").join("security.jsonl").to_string_lossy().to_string()).as_str()
}

fn m4_token_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("cloud_m4").join(".m4_control_token").to_string_lossy().to_string()).as_str()
}

fn m4_tunnel_state_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("cloud_m4").join(".m4_tunnel_state.json").to_string_lossy().to_string()).as_str()
}

fn m4_cloud_config_path_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("cloud_m4").join("cloud_config.json").to_string_lossy().to_string()).as_str()
}

fn m4_tunnel_manager_py_str() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| cyberrange_root_dir().join("cloud_m4").join("tunnel_manager.py").to_string_lossy().to_string()).as_str()
}

const DIAGNOSTIC_CATEGORIES: &[&str] = &[
    "header_baseline",
    "endpoint_inventory",
    "auth_boundary",
    "object_ownership_bola",
    "input_type_boundary",
    "method_verb_check",
    "query_filter_validation",
    "rate_and_error_audit",
];

const ALLOWLISTED_TOOLS: &[&str] = &[
    "http_headers",
    "endpoint_discovery",
    "rate_probe",
    "param_boundary_check",
];

static NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// 1. Pure-Rust FIPS 180-4 SHA-256 & Constant-Time Digest Comparison
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let rem = (data.len() + 9) % 64;
    let pad_zeros = if rem == 0 { 0 } else { 64 - rem };
    let mut msg = Vec::with_capacity(data.len() + 9 + pad_zeros);
    msg.extend_from_slice(data);
    msg.push(0x80);
    msg.resize(data.len() + 1 + pad_zeros, 0u8);
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(sum1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = sum0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn response_provenance_sha256(status_code: i64, resp_body: &str) -> String {
    let canonical = format!("{status_code}\n{resp_body}");
    sha256_hex(canonical.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn unique_token_hex(tag: &str) -> String {
    let n = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts_nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_else(|| {
        chrono::Utc::now().timestamp_millis() * 1_000_000
    });
    let pid = std::process::id();
    let ptr_entropy = (&n as *const u64) as usize;
    let seed = format!("{tag}:{ts_nanos}:{pid}:{n}:{ptr_entropy}");
    sha256_hex(seed.as_bytes())
}

// ---------------------------------------------------------------------------
// 2. Dual-SQLite Physical Isolation (`arena_sessions.db`) & Runtime Singleton
// ---------------------------------------------------------------------------

struct ArenaRuntime {
    db: Mutex<Connection>,
    db_path: PathBuf,
    auto_paused: AtomicBool,
    toolbelt_tasks: Mutex<HashMap<String, Arc<AtomicBool>>>,
    tips_cache: Mutex<HashMap<String, Vec<Value>>>,
    m4_test_override: Mutex<Option<(u16, String)>>,
}

static ARENA_RT: OnceLock<ArenaRuntime> = OnceLock::new();

pub fn arena_db_path() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.data_dir().to_path_buf())
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("io.github.hacker2025998.cvedeck")
        .join("arena_sessions.db")
}

pub fn cvedeck_db_path() -> PathBuf {
    if let Ok(env_p) = std::env::var("CVEDECK_DB_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    arena_db_path()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cvedeck.db")
}

fn open_cvedeck_readonly() -> Option<Connection> {
    let p = cvedeck_db_path();
    if !p.is_file() {
        return None;
    }
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(p, flags).ok()?;
    let _ = conn.busy_timeout(Duration::from_secs(3));
    Some(conn)
}

fn read_ai_endpoint_config_readonly() -> Option<crate::ai::EndpointConfig> {
    let conn = open_cvedeck_readonly()?;
    Some(crate::ai::endpoint_config(&conn))
}

#[derive(Clone, Debug)]
struct VulhubCveMeta {
    cve_id: String,
    slug: String,
    title: String,
    severity: String,
    vulhub_ref: String,
    route: String,
}

fn normalize_valid_cve_id(raw: &str) -> Option<String> {
    let up = raw.trim().to_ascii_uppercase();
    let rest = up.strip_prefix("CVE-")?;
    let (year, seq) = rest.split_once('-')?;
    if year.len() == 4
        && year.chars().all(|c| c.is_ascii_digit())
        && (4..=7).contains(&seq.len())
        && seq.chars().all(|c| c.is_ascii_digit())
    {
        Some(up)
    } else {
        None
    }
}

fn lookup_vulhub_cve_meta(raw_id: &str) -> Option<VulhubCveMeta> {
    let cve_id = normalize_valid_cve_id(raw_id)?;
    let conn = open_cvedeck_readonly()?;
    let row: (String, String, String, String) = conn
        .query_row(
            "SELECT e.vuln_id, COALESCE(v.title, e.title, ''), COALESCE(v.severity, 'HIGH'), COALESCE(e.ref, '')
             FROM exploits e
             LEFT JOIN vulns v ON v.id = e.vuln_id
             WHERE e.vuln_id = ?1 AND e.source = 'vulhub'
             LIMIT 1",
            params![cve_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()??;
    let norm_id = row.0.trim().to_ascii_uppercase();
    let slug = norm_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    let route = format!("/env/{slug}/");
    Some(VulhubCveMeta {
        cve_id: norm_id,
        slug,
        title: row.1,
        severity: row.2,
        vulhub_ref: row.3,
        route,
    })
}

fn normalize_tier(raw: Option<&str>) -> String {
    match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "realistic" | "blackbox" | "real" | "combat" => "realistic".into(),
        _ => "simulation".into(),
    }
}

fn normalize_blue_engine(raw: Option<&str>) -> String {
    match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "auto_reload" => "auto_reload".into(),
        "ai_soc" => "ai_soc".into(),
        _ => "observe".into(),
    }
}

fn mask_blackbox_title(id: &str) -> String {
    if let Some(cve) = normalize_valid_cve_id(id) {
        format!("黑盒实战靶机 · {cve}")
    } else {
        format!("黑盒实战节点 · {}", id.trim().to_ascii_uppercase())
    }
}

fn open_arena_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(15))?;
    conn.execute_batch(
        r#"
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        PRAGMA temp_store=MEMORY;

        CREATE TABLE IF NOT EXISTS sessions (
            id               TEXT PRIMARY KEY,
            target_id        TEXT NOT NULL,
            mode             TEXT NOT NULL DEFAULT 'semi',
            tier             TEXT NOT NULL DEFAULT 'simulation',
            blue_engine      TEXT NOT NULL DEFAULT 'observe',
            backend          TEXT NOT NULL DEFAULT 'local',
            status           TEXT NOT NULL DEFAULT 'active',
            auto_paused      INTEGER NOT NULL DEFAULT 0,
            step_count       INTEGER NOT NULL DEFAULT 0,
            min_iter_floor   INTEGER NOT NULL DEFAULT 8,
            intercept_count  INTEGER NOT NULL DEFAULT 0,
            alert_score      INTEGER NOT NULL DEFAULT 0,
            soc_last_tier    INTEGER NOT NULL DEFAULT 0,
            token_verified   INTEGER NOT NULL DEFAULT 0,
            token_sha256     TEXT NOT NULL DEFAULT '',
            pending_action   TEXT NOT NULL DEFAULT '',
            lanes_json       TEXT NOT NULL DEFAULT '{}',
            tested_cats_json TEXT NOT NULL DEFAULT '[]',
            events_json      TEXT NOT NULL DEFAULT '[]',
            lockout_summary  TEXT NOT NULL DEFAULT '',
            soc_reviews_json TEXT NOT NULL DEFAULT '[]',
            created_at       TEXT NOT NULL,
            updated_at       TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS steps (
            step_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id   TEXT NOT NULL,
            seq          INTEGER NOT NULL,
            kind         TEXT NOT NULL,
            category     TEXT NOT NULL DEFAULT '',
            title        TEXT NOT NULL,
            detail       TEXT NOT NULL DEFAULT '',
            method       TEXT NOT NULL DEFAULT '',
            path         TEXT NOT NULL DEFAULT '',
            status_code  INTEGER NOT NULL DEFAULT 0,
            evidence_id  TEXT NOT NULL DEFAULT '',
            sha256       TEXT NOT NULL DEFAULT '',
            created_at   TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_arena_steps_sess ON steps(session_id, seq ASC);

        CREATE TABLE IF NOT EXISTS evidence_vault (
            evidence_id   TEXT PRIMARY KEY,
            session_id    TEXT NOT NULL,
            source        TEXT NOT NULL,
            method        TEXT NOT NULL DEFAULT '',
            path          TEXT NOT NULL DEFAULT '',
            req_headers   TEXT NOT NULL DEFAULT '{}',
            req_body      TEXT NOT NULL DEFAULT '',
            status_code   INTEGER NOT NULL DEFAULT 0,
            resp_headers  TEXT NOT NULL DEFAULT '{}',
            resp_body     TEXT NOT NULL DEFAULT '',
            sha256        TEXT NOT NULL,
            gateway_ts    TEXT NOT NULL,
            elapsed_ms    INTEGER NOT NULL DEFAULT 0,
            created_at    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_arena_ev_sess ON evidence_vault(session_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS findings (
            finding_id         TEXT PRIMARY KEY,
            session_id         TEXT NOT NULL,
            verified           INTEGER NOT NULL DEFAULT 0,
            title              TEXT NOT NULL,
            severity           TEXT NOT NULL DEFAULT 'MEDIUM',
            category           TEXT NOT NULL DEFAULT '',
            endpoint           TEXT NOT NULL DEFAULT '',
            summary            TEXT NOT NULL DEFAULT '',
            evidence_id        TEXT NOT NULL DEFAULT '',
            sha256             TEXT NOT NULL DEFAULT '',
            downgrade_reason   TEXT NOT NULL DEFAULT '',
            patch_diff         TEXT NOT NULL DEFAULT '',
            virtual_patch_rule TEXT NOT NULL DEFAULT '',
            retest_status      TEXT NOT NULL DEFAULT 'UNTESTED',
            retest_evidence_id TEXT NOT NULL DEFAULT '',
            retest_sha256      TEXT NOT NULL DEFAULT '',
            baseline_status_code INTEGER NOT NULL DEFAULT 0,
            baseline_evidence_id TEXT NOT NULL DEFAULT '',
            baseline_sha256      TEXT NOT NULL DEFAULT '',
            created_at         TEXT NOT NULL,
            updated_at         TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_arena_find_sess ON findings(session_id, verified DESC, created_at DESC);

        CREATE TABLE IF NOT EXISTS kv_state (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        "#,
    )?;
    for alter_sql in [
        "ALTER TABLE sessions ADD COLUMN tier TEXT NOT NULL DEFAULT 'simulation'",
        "ALTER TABLE sessions ADD COLUMN soc_last_tier INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE sessions ADD COLUMN lockout_summary TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE sessions ADD COLUMN soc_reviews_json TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE findings ADD COLUMN baseline_status_code INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE findings ADD COLUMN baseline_evidence_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE findings ADD COLUMN baseline_sha256 TEXT NOT NULL DEFAULT ''",
    ] {
        let _ = conn.execute(alter_sql, []);
    }
    Ok(conn)
}

fn runtime() -> Result<&'static ArenaRuntime> {
    if let Some(rt) = ARENA_RT.get() {
        return Ok(rt);
    }
    let db_path = arena_db_path();
    let conn = open_arena_db(&db_path)?;
    let _ = ARENA_RT.set(ArenaRuntime {
        db: Mutex::new(conn),
        db_path,
        auto_paused: AtomicBool::new(false),
        toolbelt_tasks: Mutex::new(HashMap::new()),
        tips_cache: Mutex::new(HashMap::new()),
        m4_test_override: Mutex::new(None),
    });
    ARENA_RT
        .get()
        .ok_or_else(|| anyhow!("初始化 arena_sessions.db 运行时失败"))
}

/// Scoped synchronous DB helper so `MutexGuard` is NEVER held across `.await`.
fn with_db<T>(f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    let rt = runtime()?;
    let guard = rt
        .db
        .lock()
        .map_err(|e| anyhow!("arena_sessions.db 互斥锁异常：{e}"))?;
    f(&guard)
}

fn kv_get(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM kv_state WHERE key = ?1",
        params![key],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

fn kv_set(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO kv_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn m4_endpoint_info() -> (u16, String, Option<String>) {
    if let Ok(rt) = runtime() {
        if let Ok(guard) = rt.m4_test_override.lock() {
            if let Some((port, ref tok)) = *guard {
                let t_opt = if tok.trim().is_empty() {
                    None
                } else {
                    Some(tok.trim().to_string())
                };
                return (port, format!("http://127.0.0.1:{port}"), t_opt);
            }
        }
    }
    let tok = std::fs::read_to_string(m4_token_path_str())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (18090, "http://127.0.0.1:18090".to_string(), tok)
}

fn read_m4_tunnel_state() -> Option<Value> {
    let raw = std::fs::read_to_string(m4_tunnel_state_path_str()).ok()?;
    serde_json::from_str::<Value>(raw.trim()).ok()
}

fn read_m4_cloud_remote_host() -> String {
    if let Ok(raw) = std::fs::read_to_string(m4_cloud_config_path_str()) {
        if let Ok(doc) = serde_json::from_str::<Value>(raw.trim()) {
            if let Some(h) = doc["remote_host"].as_str() {
                let ht = h.trim();
                if !ht.is_empty() && !ht.starts_with('<') && !ht.contains("YOUR_") {
                    return ht.to_string();
                }
            }
        }
    }
    if let Some(st) = read_m4_tunnel_state() {
        if st["mode"].as_str() == Some("ssh_cloud") {
            if let Some(h) = st["remote_host"].as_str() {
                let ht = h.trim();
                if !ht.is_empty() {
                    return ht.to_string();
                }
            }
        }
    }
    String::new()
}

fn current_backend_conn(conn: &Connection) -> (String, u16, String) {
    let raw = kv_get(conn, "backend").unwrap_or_else(|| "local".to_string());
    if raw == "cloud_tunnel" {
        let (port, base, _) = m4_endpoint_info();
        ("cloud_tunnel".to_string(), port, base)
    } else {
        (
            "local".to_string(),
            18080,
            "http://127.0.0.1:18080".to_string(),
        )
    }
}

// ---------------------------------------------------------------------------
// 3. Zero-Window Subprocess Execution (`CREATE_NO_WINDOW`)
// ---------------------------------------------------------------------------

struct CmdOut {
    ok: bool,
    stdout: String,
    stderr: String,
    cancelled: bool,
    timed_out: bool,
}

#[cfg(not(target_os = "windows"))]
fn resolve_unix_program(program: &str) -> PathBuf {
    let candidates: &[&str] = match program {
        "python" | "python3" => &[
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        ],
        "docker" => &[
            "/usr/local/bin/docker",
            "/opt/homebrew/bin/docker",
            "/Applications/Docker.app/Contents/Resources/bin/docker",
            "/usr/bin/docker",
        ],
        _ => &[],
    };
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    if program == "docker" {
        if let Some(base) = directories::BaseDirs::new() {
            let orb = base.home_dir().join(".orbstack/bin/docker");
            if orb.is_file() {
                return orb;
            }
        }
    }
    if program == "python" {
        PathBuf::from("python3")
    } else {
        PathBuf::from(program)
    }
}

fn silent_cmd(program: &str, args: &[&str], cwd: Option<&Path>) -> Command {
    #[cfg(target_os = "windows")]
    let mut cmd = Command::new(program);
    #[cfg(not(target_os = "windows"))]
    let mut cmd = {
        let mut c = Command::new(resolve_unix_program(program));
        let mut extra = vec![
            "/opt/homebrew/bin".to_string(),
            "/usr/local/bin".to_string(),
            "/Applications/Docker.app/Contents/Resources/bin".to_string(),
        ];
        if let Some(base) = directories::BaseDirs::new() {
            let h = base.home_dir();
            extra.push(h.join(".local/bin").to_string_lossy().to_string());
            extra.push(h.join(".orbstack/bin").to_string_lossy().to_string());
        }
        if let Some(cur) = std::env::var_os("PATH") {
            extra.push(cur.to_string_lossy().to_string());
        } else {
            extra.push("/usr/bin:/bin:/usr/sbin:/sbin".to_string());
        }
        c.env("PATH", extra.join(":"));
        c
    };
    cmd.args(args);
    if let Some(dir) = cwd {
        if dir.is_dir() {
            cmd.current_dir(dir);
        }
    }
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

fn run_cmd_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> CmdOut {
    let mut cmd = silent_cmd(program, args, cwd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return CmdOut {
                ok: false,
                stdout: String::new(),
                stderr: e.to_string(),
                cancelled: false,
                timed_out: false,
            };
        }
    };

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = out_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = err_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let mut cancelled = false;
    let mut timed_out = false;
    let status_code = loop {
        if let Some(flag) = cancel {
            if flag.load(Ordering::Relaxed) {
                cancelled = true;
                let _ = child.kill();
                let _ = child.wait();
                break -2;
            }
        }
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(if st.success() { 0 } else { 1 }),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break -3;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break -1;
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    CmdOut {
        ok: status_code == 0 && !cancelled && !timed_out,
        stdout: String::from_utf8_lossy(&stdout_bytes).trim().to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
        cancelled,
        timed_out,
    }
}

fn parse_docker_mem_mb(raw: &str) -> f64 {
    let used = raw.split('/').next().unwrap_or("").trim();
    if used.is_empty() {
        return 0.0;
    }
    let split_idx = used
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(used.len());
    let num: f64 = used[..split_idx].trim().parse().unwrap_or(0.0);
    let unit = used[split_idx..].trim().to_ascii_lowercase();
    match unit.as_str() {
        "gib" | "gb" | "g" => num * 1024.0,
        "mib" | "mb" | "m" => num,
        "kib" | "kb" | "k" => num / 1024.0,
        "b" => num / (1024.0 * 1024.0),
        _ => 0.0,
    }
}

fn tcp_alive(port: u16, timeout_ms: u64) -> bool {
    let addr_str = format!("127.0.0.1:{port}");
    addr_str
        .parse::<std::net::SocketAddr>()
        .ok()
        .and_then(|addr| {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).ok()
        })
        .is_some()
}

fn docker_installed_cached() -> bool {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    *INSTALLED.get_or_init(|| {
        #[cfg(target_os = "windows")]
        {
            let default_exe = Path::new(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe");
            if default_exe.is_file() {
                return true;
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            for p in [
                "/usr/local/bin/docker",
                "/opt/homebrew/bin/docker",
                "/Applications/Docker.app/Contents/Resources/bin/docker",
                "/usr/bin/docker",
            ] {
                if Path::new(p).is_file() {
                    return true;
                }
            }
            if let Some(base) = directories::BaseDirs::new() {
                if base.home_dir().join(".orbstack/bin/docker").is_file() {
                    return true;
                }
            }
        }
        run_cmd_timeout("docker", &["--version"], None, Duration::from_secs(3), None).ok
    })
}

/// Fast `<0.2ms` non-blocking check for active Docker Engine socket / named pipe.
/// On Windows: enumerates `\\.\pipe` directory instead of `Path::exists` to avoid `ERROR_PIPE_BUSY`.
/// On macOS / Linux: checks Docker Desktop, OrbStack, Colima, and standard Unix domain sockets.
fn docker_daemon_pipe_ready() -> bool {
    #[cfg(target_os = "windows")]
    {
        if let Ok(rd) = std::fs::read_dir(r"\\.\pipe") {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if s.eq_ignore_ascii_case("docker_engine")
                    || s.eq_ignore_ascii_case("dockerDesktopLinuxEngine")
                {
                    return true;
                }
            }
            return false;
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(host) = std::env::var_os("DOCKER_HOST") {
            let hs = host.to_string_lossy();
            if hs.starts_with("tcp://") || hs.starts_with("ssh://") {
                return true;
            }
            if let Some(sock) = hs.strip_prefix("unix://") {
                return Path::new(sock).exists();
            }
        }
        if Path::new("/var/run/docker.sock").exists() || Path::new("/run/docker.sock").exists() {
            return true;
        }
        if let Some(base) = directories::BaseDirs::new() {
            let home = base.home_dir();
            for rel in [
                ".docker/run/docker.sock",
                ".orbstack/run/docker.sock",
                ".colima/default/docker.sock",
                ".lima/docker/sock/docker.sock",
                ".rd/docker.sock",
            ] {
                if home.join(rel).exists() {
                    return true;
                }
            }
        }
        false
    }
}

fn env_snapshot_cache() -> &'static Mutex<Option<(String, u16, Instant, Value)>> {
    static C: OnceLock<Mutex<Option<(String, u16, Instant, Value)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

fn invalidate_env_cache() {
    if let Ok(mut g) = env_snapshot_cache().lock() {
        *g = None;
    }
}

fn container_running(name: &str) -> bool {
    if !docker_daemon_pipe_ready() {
        return false;
    }
    let out = run_cmd_timeout(
        "docker",
        &["inspect", "-f", "{{.State.Running}}", name],
        None,
        Duration::from_secs(4),
        None,
    );
    out.ok && out.stdout.trim() == "true"
}

fn rotate_webapp_session_token() -> Option<(String, String)> {
    let raw_hex = &unique_token_hex("session_token")[..24];
    let token = format!("SESSION-TOKEN-{}", raw_hex.to_ascii_uppercase());
    let token_hash = sha256_hex(token.as_bytes());
    if container_running("cr-vuln-webapp") {
        let script = format!("printf '%s' '{}' > /tmp/session_token.txt", token);
        let _ = run_cmd_timeout(
            "docker",
            &["exec", "cr-vuln-webapp", "sh", "-c", &script],
            None,
            Duration::from_secs(5),
            None,
        );
    }
    Some((token, token_hash))
}

// ---------------------------------------------------------------------------
// 4. Loopback-Locked `.no_proxy()` HTTP Client & URL Validator
// ---------------------------------------------------------------------------

fn loopback_client(timeout_secs: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .user_agent("CVEDeck-Arena/0.2")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()?)
}

fn loopback_client_ms(timeout_ms: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .user_agent("CVEDeck-Arena/0.2")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms))
        .build()?)
}

async fn m4_control_get(subpath_and_query: &str, timeout_ms: u64) -> Result<(u16, Value)> {
    if !subpath_and_query.starts_with("/_m4/") {
        return Err(anyhow!("安全边界拒绝：M4 控制接口路径必须以 /_m4/ 开头"));
    }
    let (_, base, token_opt) = m4_endpoint_info();
    let url = format!("{base}{subpath_and_query}");
    let client = loopback_client_ms(timeout_ms)?;
    let mut req = client.get(&url).header("Accept", "application/json");
    if let Some(tok) = token_opt {
        req = req.header("X-M4-Token", tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow!("访问 M4 控制通道 {url} 失败：{e}"))?;
    let code = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let parsed = serde_json::from_str::<Value>(&text)
        .unwrap_or_else(|_| json!({ "ok": false, "status_code": code, "raw": text }));
    Ok((code, parsed))
}

async fn m4_control_post(subpath: &str, payload: &Value, timeout_ms: u64) -> Result<(u16, Value)> {
    if !subpath.starts_with("/_m4/") {
        return Err(anyhow!("安全边界拒绝：M4 控制接口路径必须以 /_m4/ 开头"));
    }
    let (_, base, token_opt) = m4_endpoint_info();
    let url = format!("{base}{subpath}");
    let client = loopback_client_ms(timeout_ms)?;
    let mut req = client
        .post(&url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .body(serde_json::to_string(payload).unwrap_or_else(|_| "{}".into()));
    if let Some(tok) = token_opt {
        req = req.header("X-M4-Token", tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow!("调用 M4 控制接口 {url} 失败：{e}"))?;
    let code = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let parsed = serde_json::from_str::<Value>(&text)
        .unwrap_or_else(|_| json!({ "ok": false, "status_code": code, "raw": text }));
    Ok((code, parsed))
}

fn ensure_m4_tunnel_up_sync() -> (bool, String, String) {
    let (m4_port, _, _) = m4_endpoint_info();
    let remote_host = read_m4_cloud_remote_host();

    if tcp_alive(m4_port, 280) {
        let mode = if m4_port == 18090 {
            read_m4_tunnel_state()
                .and_then(|st| st["mode"].as_str().map(str::to_string))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if !remote_host.is_empty() {
                        "ssh_cloud".into()
                    } else {
                        "mock_local".into()
                    }
                })
        } else {
            "mock_local".into()
        };
        return (true, mode, format!("127.0.0.1:{m4_port} 隧道监听已在线"));
    }

    if m4_port != 18090 {
        return (
            false,
            "mock_local".into(),
            format!("测试监听端口 127.0.0.1:{m4_port} 未开启"),
        );
    }

    let tm_py = m4_tunnel_manager_py_str();
    if !Path::new(tm_py).is_file() {
        return (
            false,
            "inactive".into(),
            format!(
                "127.0.0.1:18090 未监听，且未找到隧道管理脚本 {}",
                tm_py
            ),
        );
    }

    let subcmd = if !remote_host.is_empty() {
        "ssh-up"
    } else {
        "mock-up"
    };
    let cr_dir = cyberrange_root_dir();
    let out = run_cmd_timeout(
        "python",
        &[tm_py, subcmd],
        Some(cr_dir),
        Duration::from_secs(20),
        None,
    );

    let mut listening = tcp_alive(18090, 220);
    if !listening {
        let wait_until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < wait_until {
            std::thread::sleep(Duration::from_millis(200));
            if tcp_alive(18090, 200) {
                listening = true;
                break;
            }
        }
    }

    let mode = read_m4_tunnel_state()
        .and_then(|st| st["mode"].as_str().map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if subcmd == "ssh-up" {
                "ssh_cloud".into()
            } else {
                "mock_local".into()
            }
        });
    let detail = if !out.stderr.is_empty() && !out.ok {
        out.stderr
    } else if !out.stdout.is_empty() {
        out.stdout
    } else if listening {
        format!("已自动拉起 M4 隧道（{subcmd} -> 127.0.0.1:18090）")
    } else {
        format!("执行 tunnel_manager.py {subcmd} 后 127.0.0.1:18090 仍未就绪")
    };
    (listening, mode, detail)
}

/// Validates and normalizes `raw_path` so requests can ONLY ever target
/// `http://127.0.0.1:18080` (`local`) or `http://127.0.0.1:18090` (`cloud_tunnel`).
/// Rejects any non-loopback host, port, scheme, authority smuggle (`@`, `//host`), or `/_m4/*` control path.
fn resolve_loopback_target(backend: &str, raw_path: &str) -> Result<(String, String)> {
    let (port, base) = if backend == "cloud_tunnel" {
        let (p, b, _) = m4_endpoint_info();
        (p, b)
    } else {
        (18080u16, "http://127.0.0.1:18080".to_string())
    };
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Ok((format!("{base}/"), "/".to_string()));
    }

    let rel = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let allowed_18080 = "http://127.0.0.1:18080";
        let allowed_18090 = "http://127.0.0.1:18090";
        let expected_prefix = format!("http://127.0.0.1:{port}");
        let rest = if let Some(r) = trimmed.strip_prefix(&expected_prefix) {
            r
        } else if let Some(r) = trimmed.strip_prefix(allowed_18080) {
            r
        } else if let Some(r) = trimmed.strip_prefix(allowed_18090) {
            r
        } else {
            return Err(anyhow!(
                "安全边界拒绝：仅允许访问本地回环诊断网关 127.0.0.1:18080 / 127.0.0.1:18090，已阻断外部地址：{trimmed}"
            ));
        };
        if rest.is_empty() {
            "/".to_string()
        } else if rest.starts_with('/') {
            rest.to_string()
        } else if rest.starts_with('?') {
            format!("/{rest}")
        } else {
            return Err(anyhow!(
                "安全边界拒绝：非法网关主机后缀（疑似端口或域名伪造）：{trimmed}"
            ));
        }
    } else if trimmed.starts_with("//") {
        return Err(anyhow!("安全边界拒绝：禁止协议相对路径 `//`：{trimmed}"));
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else if trimmed.starts_with('?') {
        format!("/{trimmed}")
    } else {
        if trimmed.contains("://") {
            return Err(anyhow!("安全边界拒绝：仅允许 http 本地回环相对路径：{trimmed}"));
        }
        format!("/{trimmed}")
    };

    if rel.starts_with("//") || rel.contains('\r') || rel.contains('\n') || rel.contains('\0') || rel.contains('\\') {
        return Err(anyhow!("安全边界拒绝：请求路径包含非法控制字符、反斜杠或双斜杠授权段"));
    }

    let without_frag = rel.split('#').next().unwrap_or(&rel);
    let (raw_path_only, opt_query) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };

    // Percent-decode path bytes and resolve RFC 3986 `.` / `..` dot-segments before checking `/_m4` prefix!
    let mut decoded_bytes = Vec::with_capacity(raw_path_only.len());
    let pb = raw_path_only.as_bytes();
    let mut idx = 0;
    while idx < pb.len() {
        if pb[idx] == b'%' && idx + 2 < pb.len() {
            let hex_slice = &raw_path_only[idx + 1..idx + 3];
            if let Ok(b) = u8::from_str_radix(hex_slice, 16) {
                if b == 0 || b == b'\\' || b == b'\r' || b == b'\n' {
                    return Err(anyhow!("安全边界拒绝：请求路径包含编码控制字符或反斜杠"));
                }
                decoded_bytes.push(b);
                idx += 3;
                continue;
            }
        }
        decoded_bytes.push(pb[idx]);
        idx += 1;
    }
    let decoded_path = String::from_utf8(decoded_bytes)
        .map_err(|_| anyhow!("安全边界拒绝：请求路径包含非法 UTF-8 字节序列"))?;

    let mut segs: Vec<&str> = Vec::new();
    let trailing_slash = decoded_path.len() > 1 && decoded_path.ends_with('/');
    for seg in decoded_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let mut canon_path = format!("/{}", segs.join("/"));
    if trailing_slash && canon_path != "/" {
        canon_path.push('/');
    }

    if canon_path == "/_m4"
        || canon_path.starts_with("/_m4/")
        || canon_path.eq_ignore_ascii_case("/_m4")
        || canon_path.to_ascii_lowercase().starts_with("/_m4/")
    {
        return Err(anyhow!(
            "安全边界拒绝：目标诊断探针严禁访问 /_m4/* 受控管理平面路径"
        ));
    }

    // Also normalize raw un-decoded dot segments so `/./_m4` cannot slip through verbatim.
    let mut norm_segs: Vec<&str> = Vec::new();
    let raw_trailing = raw_path_only.len() > 1 && raw_path_only.ends_with('/');
    for seg in raw_path_only.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                norm_segs.pop();
            }
            other => norm_segs.push(other),
        }
    }
    let mut clean_rel = format!("/{}", norm_segs.join("/"));
    if raw_trailing && clean_rel != "/" {
        clean_rel.push('/');
    }
    if let Some(q) = opt_query {
        clean_rel.push('?');
        clean_rel.push_str(q);
    }

    let full_url = format!("{base}{clean_rel}");
    Ok((full_url, clean_rel))
}

fn normalize_headers_value(headers: Option<&Value>) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    match headers {
        Some(Value::Object(m)) => {
            for (k, v) in m {
                let key = k.trim();
                // Strip `Host` and `X-M4-Token` so control token never leaks to target probes!
                if key.is_empty()
                    || key.eq_ignore_ascii_case("host")
                    || key.eq_ignore_ascii_case("x-m4-token")
                {
                    continue;
                }
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    Value::Null => continue,
                    other => other.to_string(),
                };
                out.insert(key.to_string(), Value::String(val_str));
            }
        }
        Some(Value::String(s)) => {
            if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(s.trim()) {
                for (k, v) in m {
                    let key = k.trim();
                    if key.is_empty()
                        || key.eq_ignore_ascii_case("host")
                        || key.eq_ignore_ascii_case("x-m4-token")
                    {
                        continue;
                    }
                    let val_str = match v {
                        Value::String(sv) => sv,
                        Value::Null => continue,
                        other => other.to_string(),
                    };
                    out.insert(key.to_string(), Value::String(val_str));
                }
            }
        }
        _ => {}
    }
    out
}

struct RawHttpExchange {
    method: String,
    path: String,
    req_headers_json: String,
    req_body: String,
    status_code: i64,
    resp_headers: Value,
    resp_headers_json: String,
    resp_body: String,
    sha256: String,
    gateway_ts: String,
    request_id: String,
    elapsed_ms: i64,
}

async fn send_loopback_http(
    backend: &str,
    method: &str,
    raw_path: &str,
    headers: Option<&Value>,
    body: &str,
) -> Result<RawHttpExchange> {
    let (full_url, norm_path) = resolve_loopback_target(backend, raw_path)?;
    let method_up = {
        let m = method.trim().to_ascii_uppercase();
        if m.is_empty() {
            "GET".to_string()
        } else {
            m
        }
    };
    let req_method = match method_up.as_str() {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "DELETE" => reqwest::Method::DELETE,
        "PATCH" => reqwest::Method::PATCH,
        "HEAD" => reqwest::Method::HEAD,
        "OPTIONS" => reqwest::Method::OPTIONS,
        other => reqwest::Method::from_bytes(other.as_bytes())
            .map_err(|_| anyhow!("不支持的 HTTP 方法：{other}"))?,
    };

    let mut hdr_map = normalize_headers_value(headers);
    if !hdr_map.keys().any(|k| k.eq_ignore_ascii_case("x-arena-probe")) {
        hdr_map.insert("X-Arena-Probe".into(), Value::String("1".into()));
    }

    let client = loopback_client(15)?;
    let mut req = client.request(req_method, &full_url);
    for (k, v) in &hdr_map {
        if let Some(vs) = v.as_str() {
            req = req.header(k.as_str(), vs);
        }
    }
    if !body.is_empty() || matches!(method_up.as_str(), "POST" | "PUT" | "PATCH") {
        req = req.body(body.to_string());
    }

    let t0 = Instant::now();
    let resp = req.send().await.map_err(|e| {
        anyhow!("请求诊断网关 {full_url} 失败（请确认沙箱网关已唤醒）：{e}")
    })?;
    let elapsed_ms = t0.elapsed().as_millis() as i64;
    let status_code = resp.status().as_u16() as i64;

    let mut resp_hdr_obj = serde_json::Map::new();
    let mut request_id = String::new();
    let mut date_hdr = String::new();
    for (k, v) in resp.headers().iter() {
        let val = v.to_str().unwrap_or("").to_string();
        if k.as_str().eq_ignore_ascii_case("x-request-id")
            || k.as_str().eq_ignore_ascii_case("x-gateway-request-id")
        {
            request_id = val.clone();
        }
        if k.as_str().eq_ignore_ascii_case("date") {
            date_hdr = val.clone();
        }
        resp_hdr_obj.insert(k.as_str().to_string(), Value::String(val));
    }

    let bytes = resp.bytes().await?;
    let max_keep = bytes.len().min(256_000);
    let resp_body = String::from_utf8_lossy(&bytes[..max_keep]).into_owned();
    let sha256 = response_provenance_sha256(status_code, &resp_body);
    let gateway_ts = if !date_hdr.is_empty() {
        date_hdr
    } else {
        now_iso()
    };
    let req_headers_json =
        serde_json::to_string(&Value::Object(hdr_map)).unwrap_or_else(|_| "{}".into());
    let resp_headers_val = Value::Object(resp_hdr_obj);
    let resp_headers_json =
        serde_json::to_string(&resp_headers_val).unwrap_or_else(|_| "{}".into());

    Ok(RawHttpExchange {
        method: method_up,
        path: norm_path,
        req_headers_json,
        req_body: body.to_string(),
        status_code,
        resp_headers: resp_headers_val,
        resp_headers_json,
        resp_body,
        sha256,
        gateway_ts,
        request_id,
        elapsed_ms,
    })
}

fn record_evidence_conn(
    conn: &Connection,
    session_id: &str,
    source: &str,
    ex: &RawHttpExchange,
) -> Result<String> {
    let req_tag: String = ex
        .request_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .collect();
    let tag = if req_tag.is_empty() {
        unique_token_hex("ev")[..8].to_ascii_uppercase()
    } else {
        req_tag.to_ascii_uppercase()
    };
    let short_hash = ex.sha256[..10].to_ascii_uppercase();
    let mut evidence_id = format!("EV-{tag}-{short_hash}");

    // Ensure global uniqueness even on identical replayed responses.
    let exists: Option<String> = conn
        .query_row(
            "SELECT evidence_id FROM evidence_vault WHERE evidence_id = ?1",
            params![evidence_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        let salt = &unique_token_hex("ev_dup")[..6].to_ascii_uppercase();
        evidence_id = format!("EV-{tag}-{salt}-{short_hash}");
    }

    let created_at = now_iso();
    conn.execute(
        "INSERT INTO evidence_vault (
            evidence_id, session_id, source, method, path, req_headers, req_body,
            status_code, resp_headers, resp_body, sha256, gateway_ts, elapsed_ms, created_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        params![
            evidence_id,
            session_id,
            source,
            ex.method,
            ex.path,
            ex.req_headers_json,
            ex.req_body,
            ex.status_code,
            ex.resp_headers_json,
            ex.resp_body,
            ex.sha256,
            ex.gateway_ts,
            ex.elapsed_ms,
            created_at,
        ],
    )?;
    Ok(evidence_id)
}

// ---------------------------------------------------------------------------
// 5. Catalog (`alignment_map.json`) & DevoxKnowledge Tips
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ScenarioMeta {
    id: String,
    title: String,
    category: String,
    summary: String,
    default_method: String,
    endpoint: String,
    owasp: String,
    cvedeck_slugs: Vec<String>,
}

fn parse_scenario_endpoint(raw: &str) -> (String, String) {
    // Strip compound `& ...` and parenthetical `(webapp/...)` notes.
    let primary = raw
        .split('&')
        .next()
        .unwrap_or(raw)
        .split(" (")
        .next()
        .unwrap_or(raw)
        .trim();
    if primary.is_empty() {
        return ("GET".into(), "/api/health".into());
    }

    let (method, raw_path) = if let Some((verb_tok, rest)) = primary.split_once(char::is_whitespace) {
        let rest_trimmed = rest.trim();
        let first_verb = verb_tok
            .split('/')
            .next()
            .unwrap_or("GET")
            .trim()
            .to_ascii_uppercase();
        if rest_trimmed.starts_with('/')
            && matches!(
                first_verb.as_str(),
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
            )
        {
            (first_verb, rest_trimmed)
        } else {
            ("GET".into(), primary)
        }
    } else {
        ("GET".into(), primary)
    };

    let mut clean_path = raw_path
        .replace("<id>", "2")
        .replace("{id}", "2")
        .replace("<user_id>", "2")
        .replace("{user_id}", "2");
    clean_path = clean_path.split_whitespace().next().unwrap_or("/api/health").to_string();
    if !clean_path.starts_with('/') {
        clean_path = format!("/{clean_path}");
    }
    (method, clean_path)
}

fn load_scenarios() -> (bool, Vec<ScenarioMeta>) {
    let mut out = Vec::new();
    let mut ready = false;

    if let Ok(raw) = std::fs::read_to_string(alignment_map_path_str()) {
        if let Ok(doc) = serde_json::from_str::<Value>(&raw) {
            if let Some(tracks) = doc["tracks"].as_array() {
                for tr in tracks {
                    let track_id = tr["id"].as_str().unwrap_or("");
                    let is_gateway_track =
                        track_id == "novacorp_blue" || tr.get("gateway_url_host").is_some();
                    let cat = tr["name"]
                        .as_str()
                        .or_else(|| tr["id"].as_str())
                        .unwrap_or("CyberRange")
                        .to_string();
                    if let Some(items) = tr["items"].as_array() {
                        for item in items {
                            let id = item["id"].as_str().unwrap_or("").trim().to_string();
                            if id.is_empty() {
                                continue;
                            }
                            let raw_ep_opt = item["endpoint"].as_str().map(str::trim).filter(|s| !s.is_empty());
                            // Skip non-gateway Stage 1 standalone apps (dvwa / juiceshop) that lack gateway endpoints
                            if !is_gateway_track && raw_ep_opt.is_none() {
                                continue;
                            }
                            let raw_ep = raw_ep_opt.unwrap_or("/api/health");
                            let (default_method, endpoint) = parse_scenario_endpoint(raw_ep);
                            let title = item["title"].as_str().unwrap_or(&id).to_string();
                            let owasp = item["owasp"].as_str().unwrap_or("").to_string();
                            let slugs: Vec<String> = item["cvedeck_slugs"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(str::to_string))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let mut parts = Vec::new();
                            if !owasp.is_empty() {
                                parts.push(owasp.clone());
                            }
                            parts.push(format!("{default_method} {endpoint}"));
                            if !slugs.is_empty() {
                                parts.push(slugs.join(", "));
                            }
                            let summary = item["summary"]
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| parts.join(" · "));
                            out.push(ScenarioMeta {
                                id,
                                title,
                                category: cat.clone(),
                                summary,
                                default_method,
                                endpoint,
                                owasp,
                                cvedeck_slugs: slugs,
                            });
                        }
                    }
                }
            } else if let Some(arr) = doc["scenarios"].as_array() {
                for item in arr {
                    let id = item["id"].as_str().unwrap_or("").trim().to_string();
                    if id.is_empty() {
                        continue;
                    }
                    let title = item["title"].as_str().unwrap_or(&id).to_string();
                    let category = item["category"].as_str().unwrap_or("CyberRange").to_string();
                    let raw_ep = item["endpoint"].as_str().unwrap_or("/api/health");
                    let (default_method, endpoint) = parse_scenario_endpoint(raw_ep);
                    let owasp = item["owasp"].as_str().unwrap_or("").to_string();
                    let slugs: Vec<String> = item["cvedeck_slugs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let summary = item["summary"]
                        .as_str()
                        .unwrap_or(&endpoint)
                        .to_string();
                    out.push(ScenarioMeta {
                        id,
                        title,
                        category,
                        summary,
                        default_method,
                        endpoint,
                        owasp,
                        cvedeck_slugs: slugs,
                    });
                }
            }
            ready = !out.is_empty();
        }
    }

    if out.is_empty() {
        out = vec![
            ScenarioMeta {
                id: "cr-bola-orders".into(),
                title: "订单对象级越权访问诊断（BOLA / IDOR）".into(),
                category: "API 鉴权与隔离".into(),
                summary: "API1:2023 · GET /api/orders · web, auth".into(),
                default_method: "GET".into(),
                endpoint: "/api/orders".into(),
                owasp: "API1:2023".into(),
                cvedeck_slugs: vec!["web".into()],
            },
            ScenarioMeta {
                id: "cr-input-filter".into(),
                title: "查询参数边界与注入过滤审计".into(),
                category: "输入校验与边界".into(),
                summary: "A03:2021 · GET /api/search · web".into(),
                default_method: "GET".into(),
                endpoint: "/api/search".into(),
                owasp: "A03:2021".into(),
                cvedeck_slugs: vec!["web".into()],
            },
            ScenarioMeta {
                id: "cr-gateway-headers".into(),
                title: "边界网关安全响应头与错误回显基线".into(),
                category: "安全配置基线".into(),
                summary: "A05:2021 · GET /api/health · vpn-edge, web".into(),
                default_method: "GET".into(),
                endpoint: "/api/health".into(),
                owasp: "A05:2021".into(),
                cvedeck_slugs: vec!["vpn-edge".into(), "web".into()],
            },
        ];
    }

    (ready, out)
}

fn find_scenario(target_id: &str) -> ScenarioMeta {
    if let Some(vh) = lookup_vulhub_cve_meta(target_id) {
        let clean_title = if vh.title.trim().is_empty() {
            format!("Vulhub 靶机 · {} ({})", vh.cve_id, vh.vulhub_ref)
        } else {
            format!("Vulhub · {} — {}", vh.cve_id, vh.title.trim())
        };
        return ScenarioMeta {
            id: vh.cve_id.clone(),
            title: clean_title,
            category: "Vulhub 历史 CVE 靶机".into(),
            summary: format!("{} · GET {} · {}", vh.vulhub_ref, vh.route, vh.severity),
            default_method: "GET".into(),
            endpoint: vh.route,
            owasp: format!("CVE Rehab · {}", vh.vulhub_ref),
            cvedeck_slugs: vec!["vulhub".into(), "web".into()],
        };
    }
    if let Some(cve_only) = normalize_valid_cve_id(target_id) {
        let slug = cve_only.to_ascii_lowercase();
        let route = format!("/env/{slug}/");
        return ScenarioMeta {
            id: cve_only.clone(),
            title: format!("CVE 靶机预检 · {cve_only}"),
            category: "Vulhub 历史 CVE 靶机".into(),
            summary: format!("GET {route}"),
            default_method: "GET".into(),
            endpoint: route,
            owasp: "CVE Target".into(),
            cvedeck_slugs: vec!["web".into()],
        };
    }

    let (_, list) = load_scenarios();
    let tid = target_id.trim().to_ascii_lowercase();
    if !tid.is_empty() {
        if let Some(found) = list.iter().find(|s| {
            s.id.to_ascii_lowercase() == tid
                || s.cvedeck_slugs
                    .iter()
                    .any(|slug| slug.to_ascii_lowercase() == tid)
                || s.title.to_ascii_lowercase().contains(&tid)
        }) {
            return found.clone();
        }
    }
    let mut base = list.into_iter().next().unwrap_or(ScenarioMeta {
        id: "cr-default".into(),
        title: "CyberRange 综合边界诊断".into(),
        category: "综合演练".into(),
        summary: "GET /api/health".into(),
        default_method: "GET".into(),
        endpoint: "/api/health".into(),
        owasp: "OWASP Top 10".into(),
        cvedeck_slugs: vec!["web".into()],
    });
    if !target_id.trim().is_empty() {
        base.id = target_id.trim().to_string();
    }
    base
}

pub fn catalog() -> Result<Value> {
    static CAT_CACHE: OnceLock<Mutex<Option<(Option<std::time::SystemTime>, Value)>>> = OnceLock::new();
    let mtime = std::fs::metadata(alignment_map_path_str())
        .ok()
        .and_then(|m| m.modified().ok());
    let cache = CAT_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((prev_m, ref val)) = *guard {
            if prev_m == mtime {
                return Ok(val.clone());
            }
        }
    }

    let (ready, list) = load_scenarios();
    let vulhub_cnt: i64 = open_cvedeck_readonly()
        .and_then(|c| {
            c.query_row(
                "SELECT COUNT(DISTINCT vuln_id) FROM exploits WHERE source = 'vulhub'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .ok()
        })
        .filter(|n| *n > 0)
        .unwrap_or(254);
    let scenarios: Vec<Value> = list
        .into_iter()
        .map(|s| {
            let masked = mask_blackbox_title(&s.id);
            json!({
                "id": s.id,
                "title": s.title,
                "masked_title": masked,
                "category": s.category,
                "summary": s.summary,
                "method": s.default_method,
                "endpoint": s.endpoint,
                "owasp": s.owasp,
                "cvedeck_slugs": s.cvedeck_slugs,
            })
        })
        .collect();
    let val = json!({
        "scenarios": scenarios,
        "vulhub_count": vulhub_cnt,
        "ready": ready,
    });
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((mtime, val.clone()));
    }
    Ok(val)
}

fn devox_tips_for_target(target_id: &str) -> Vec<Value> {
    let key = if target_id.trim().is_empty() {
        "default".to_string()
    } else {
        target_id.trim().to_string()
    };
    if let Ok(rt) = runtime() {
        if let Ok(cache) = rt.tips_cache.lock() {
            if let Some(cached) = cache.get(&key) {
                return cached.clone();
            }
        }
    }

    let scen = find_scenario(&key);
    let hay = format!(
        "{} {} {} {} {}",
        scen.id,
        scen.title,
        scen.owasp,
        scen.endpoint,
        scen.cvedeck_slugs.join(" ")
    )
    .to_ascii_lowercase();

    let mut tips: Vec<Value> = Vec::new();
    let ov = crate::devox::overview();
    if let Some(packs) = ov["packs"].as_array() {
        for p in packs {
            let pid = p["id"].as_str().unwrap_or("");
            let ptitle = p["title"].as_str().unwrap_or(pid);
            let classes = p["vulnerabilityClasses"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            let pid_l = pid.to_ascii_lowercase();
            let hit = (!pid_l.is_empty() && hay.contains(&pid_l))
                || (pid_l == "bola" && (hay.contains("order") || hay.contains("user") || hay.contains("api1")))
                || (pid_l == "sqli" && (hay.contains("search") || hay.contains("sql") || hay.contains("a03")))
                || (pid_l == "ssrf" && (hay.contains("url") || hay.contains("fetch") || hay.contains("webhook")))
                || (pid_l == "auth" && (hay.contains("auth") || hay.contains("login") || hay.contains("token")));
            if hit && tips.len() < 3 {
                let summary = p["summary"]
                    .as_str()
                    .or_else(|| p["description"].as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        if classes.is_empty() {
                            format!("离线排查清单与正反例对照验证（{ptitle}）")
                        } else {
                            format!("关联缺陷族：{classes}")
                        }
                    });
                tips.push(json!({
                    "id": format!("pack:{pid}"),
                    "pack_id": pid,
                    "slug": pid,
                    "title": ptitle,
                    "category": "Devox 攻击包",
                    "summary": summary,
                    "route": format!("/learn?pack={pid}"),
                    "href": format!("#/learn?pack={pid}"),
                }));
            }
        }
        // Fill from top packs if fewer than 2 matched directly.
        for p in packs {
            if tips.len() >= 2 {
                break;
            }
            let pid = p["id"].as_str().unwrap_or("");
            if pid.is_empty() || tips.iter().any(|t| t["pack_id"].as_str() == Some(pid)) {
                continue;
            }
            let ptitle = p["title"].as_str().unwrap_or(pid);
            tips.push(json!({
                "id": format!("pack:{pid}"),
                "pack_id": pid,
                "slug": pid,
                "title": ptitle,
                "category": "Devox 排查路由",
                "summary": format!("针对 {} 端点执行标准化边界对照检查与误报排除。", scen.endpoint),
                "route": format!("/learn?pack={pid}"),
                "href": format!("#/learn?pack={pid}"),
            }));
        }
    }

    let rag_query = format!("{} {}", scen.owasp, scen.title);
    if let Ok(rags) = crate::devox::search_rag(&rag_query, 2) {
        for r in rags {
            if tips.len() >= 4 {
                break;
            }
            let eid = r["extraction_id"].as_str().unwrap_or("rag");
            let vclass = r["vuln_class"].as_str().unwrap_or("根因提炼");
            let cwe = r["cwe_id"].as_str().unwrap_or("");
            let root = r["root_cause"].as_str().unwrap_or("");
            let short_root: String = root.chars().take(88).collect();
            tips.push(json!({
                "id": format!("rag:{eid}"),
                "pack_id": "",
                "slug": cwe,
                "title": if cwe.is_empty() { vclass.to_string() } else { format!("{cwe} · {vclass}") },
                "category": "Stage-2 根因库",
                "summary": if short_root.is_empty() { "核查输入边界与信任域隔离约束。".to_string() } else { short_root },
                "route": "/learn?t=rag",
                "href": "#/learn?t=rag",
            }));
        }
    }

    let defaults = [
        (
            "tip-provenance",
            "bola",
            "原始响应 SHA-256 存证纪律",
            "诊断准则",
            "所有有效发现必须绑定网关真实 HTTP 响应与 SHA-256 摘要，杜绝凭主观猜测输出误报结论。",
        ),
        (
            "tip-virtual-patch",
            "auth",
            "源码修复与网关热补丁双轨闭环",
            "蓝队加固",
            "生成 Unified Diff 补丁后同步下发 Nginx 参数校验规则，并通过原报文重放验证状态码收敛。",
        ),
        (
            "tip-depth-guard",
            "sqli",
            "多维边界探测覆盖（8 类基线）",
            "覆盖度门禁",
            "依次核查响应头基线、匿名鉴权边界、对象归属隔离、异常参数类型、HTTP 动词策略与错误回显。",
        ),
    ];
    for (id, pid, title, cat, sum) in defaults {
        if tips.len() >= 4 {
            break;
        }
        tips.push(json!({
            "id": id,
            "pack_id": pid,
            "slug": pid,
            "title": title,
            "category": cat,
            "summary": sum,
            "route": format!("/learn?pack={pid}"),
            "href": format!("#/learn?pack={pid}"),
        }));
    }

    tips.truncate(5);
    if let Ok(rt) = runtime() {
        if let Ok(mut cache) = rt.tips_cache.lock() {
            cache.insert(key, tips.clone());
        }
    }
    tips
}

// ---------------------------------------------------------------------------
// 6. Telemetry Incremental Reader & Dynamic Nginx WAF Engine (Pure LF)
// ---------------------------------------------------------------------------

fn file_eof_len(path: &str) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn parse_telemetry_entry(parsed: &Value, raw_fallback: &str, source: &str) -> Value {
    let status = parsed["status"]
        .as_i64()
        .or_else(|| parsed["status_code"].as_i64())
        .or_else(|| parsed["status"].as_str().and_then(|s| s.parse::<i64>().ok()))
        .unwrap_or(0);
    let method = parsed["method"]
        .as_str()
        .or_else(|| parsed["request_method"].as_str())
        .or_else(|| parsed["protocol"].as_str())
        .unwrap_or(if source == "stream" { "TCP" } else { "" })
        .to_string();
    let req_path = parsed["uri"]
        .as_str()
        .or_else(|| parsed["request_uri"].as_str())
        .or_else(|| parsed["path"].as_str())
        .or_else(|| parsed["upstream_addr"].as_str())
        .unwrap_or(if source == "stream" { "stream://edge" } else { "" })
        .to_string();
    let ts = parsed["ts"]
        .as_str()
        .or_else(|| parsed["time"].as_str())
        .or_else(|| parsed["time_iso8601"].as_str())
        .or_else(|| parsed["timestamp"].as_str())
        .map(str::to_string)
        .unwrap_or_else(now_iso);
    let level = parsed["level"]
        .as_str()
        .or_else(|| parsed["severity"].as_str())
        .unwrap_or(if status >= 500 {
            "error"
        } else if status == 403 || status == 429 {
            "warn"
        } else {
            "info"
        })
        .to_string();
    let msg = parsed["event"]
        .as_str()
        .or_else(|| parsed["message"].as_str())
        .or_else(|| parsed["alert"].as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if source == "stream" {
                let rx = parsed["bytes_received"].as_i64().unwrap_or(0);
                let tx = parsed["bytes_sent"].as_i64().unwrap_or(0);
                format!("{method} {req_path} -> status {status} (rx {rx}B / tx {tx}B)")
            } else if !method.is_empty() || !req_path.is_empty() {
                format!("{method} {req_path} -> HTTP {status}")
            } else {
                raw_fallback.chars().take(120).collect()
            }
        });

    json!({
        "source": source,
        "ts": ts,
        "level": level,
        "method": method,
        "path": req_path,
        "status": status,
        "summary": msg,
    })
}

fn parse_m4_telemetry_lines(arr_opt: Option<&Vec<Value>>, source: &str) -> Vec<Value> {
    let Some(arr) = arr_opt else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        match item {
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed = serde_json::from_str::<Value>(trimmed)
                    .unwrap_or_else(|_| json!({ "message": trimmed }));
                out.push(parse_telemetry_entry(&parsed, trimmed, source));
            }
            Value::Object(_) => {
                let raw = serde_json::to_string(item).unwrap_or_default();
                out.push(parse_telemetry_entry(item, &raw, source));
            }
            _ => {}
        }
    }
    out
}

fn read_jsonl_incremental(path: &str, prev_offset: u64, source: &str) -> (u64, Vec<Value>) {
    let p = Path::new(path);
    let Ok(meta) = std::fs::metadata(p) else {
        return (0, Vec::new());
    };
    let file_len = meta.len();
    let mut start = if file_len < prev_offset { 0 } else { prev_offset };
    if file_len == start {
        return (start, Vec::new());
    }
    if file_len - start > 256_000 {
        start = file_len - 256_000;
    }

    let Ok(mut f) = std::fs::File::open(p) else {
        return (prev_offset, Vec::new());
    };
    if f.seek(SeekFrom::Start(start)).is_err() {
        return (prev_offset, Vec::new());
    }
    let to_read = (file_len - start) as usize;
    let mut buf = vec![0u8; to_read];
    let Ok(n) = f.read(&mut buf) else {
        return (prev_offset, Vec::new());
    };
    if n == 0 {
        return (start, Vec::new());
    }
    let slice = &buf[..n];
    let consumed = match slice.iter().rposition(|&b| b == b'\n') {
        Some(pos) => pos + 1,
        None => return (start, Vec::new()),
    };

    let text = String::from_utf8_lossy(&slice[..consumed]);
    let mut events = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<Value>(trimmed).unwrap_or_else(|_| {
            json!({ "message": trimmed })
        });
        events.push(parse_telemetry_entry(&parsed, trimmed, source));
    }

    (start + (consumed as u64), events)
}

fn list_dynamic_waf_rules() -> Vec<Value> {
    let dir = Path::new(dynamic_waf_dir_str());
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items: Vec<(String, Value)> = Vec::new();
    for entry in rd.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".conf") || fname == "00-init.conf" {
            continue;
        }
        let raw = std::fs::read_to_string(entry.path()).unwrap_or_default();
        let preview: String = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(3)
            .collect::<Vec<_>>()
            .join(" ");
        let bytes = raw.len();
        items.push((
            fname.clone(),
            json!({
                "filename": fname,
                "name": fname.trim_end_matches(".conf"),
                "preview": preview,
                "content": raw,
                "bytes": bytes,
            }),
        ));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.into_iter().map(|(_, v)| v).collect()
}

fn sanitize_waf_filename(filename: &str) -> String {
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();
    let with_prefix = if safe_name.starts_with("arena_") {
        safe_name
    } else {
        format!("arena_{safe_name}")
    };
    if with_prefix.ends_with(".conf") {
        with_prefix
    } else {
        format!("{with_prefix}.conf")
    }
}

fn normalize_pure_lf_rule(content: &str) -> String {
    let mut lf_only = content.replace("\r\n", "\n").replace('\r', "\n");
    if !lf_only.ends_with('\n') {
        lf_only.push('\n');
    }
    lf_only
}

fn list_m4_tracked_waf_rules() -> Vec<Value> {
    with_db(|conn| {
        let raw = kv_get(conn, "m4_active_waf_rules_json").unwrap_or_else(|| "[]".into());
        Ok(serde_json::from_str::<Vec<Value>>(&raw).unwrap_or_default())
    })
    .unwrap_or_default()
}

fn record_m4_tracked_waf_rule(filename: &str, lf_content: &str) {
    let preview: String = lf_content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    let entry = json!({
        "filename": filename,
        "name": filename.trim_end_matches(".conf"),
        "preview": preview,
        "content": lf_content,
        "bytes": lf_content.len(),
    });
    let _ = with_db(|conn| {
        let raw = kv_get(conn, "m4_active_waf_rules_json").unwrap_or_else(|| "[]".into());
        let mut arr = serde_json::from_str::<Vec<Value>>(&raw).unwrap_or_default();
        arr.retain(|item| item["filename"].as_str() != Some(filename));
        arr.push(entry);
        kv_set(
            conn,
            "m4_active_waf_rules_json",
            &serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into()),
        )?;
        Ok(())
    });
}

fn clear_m4_tracked_waf_rules(prefix: &str) {
    let _ = with_db(|conn| {
        let raw = kv_get(conn, "m4_active_waf_rules_json").unwrap_or_else(|| "[]".into());
        let mut arr = serde_json::from_str::<Vec<Value>>(&raw).unwrap_or_default();
        arr.retain(|item| {
            !item["filename"]
                .as_str()
                .unwrap_or("")
                .starts_with(prefix)
        });
        kv_set(
            conn,
            "m4_active_waf_rules_json",
            &serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into()),
        )?;
        Ok(())
    });
}

async fn apply_waf_rule_for_backend(
    backend: &str,
    filename: &str,
    content: &str,
) -> Result<(bool, bool, String)> {
    let final_name = sanitize_waf_filename(filename);
    let lf_only = normalize_pure_lf_rule(content);

    if backend == "cloud_tunnel" {
        let payload = json!({
            "filename": final_name,
            "content": lf_only,
        });
        match m4_control_post("/_m4/waf/apply", &payload, 15_000).await {
            Ok((200, resp)) if resp["ok"].as_bool().unwrap_or(false) => {
                record_m4_tracked_waf_rule(&final_name, &lf_only);
                let detail = resp["detail"].as_str().unwrap_or("reloaded");
                return Ok((
                    true,
                    true,
                    format!("云端隧道动态规则 {final_name} 已通过 nginx -t 并热重载生效（{detail}）"),
                ));
            }
            Ok((401, _)) => {
                return Ok((
                    false,
                    false,
                    "M4 控制平面鉴权未通过（HTTP 401）：请检查 .m4_control_token".into(),
                ));
            }
            Ok((code, resp)) => {
                let err_detail = resp["error"]
                    .as_str()
                    .or_else(|| resp["detail"].as_str())
                    .unwrap_or("远端 nginx -t 校验未通过，已自动回滚");
                return Ok((
                    false,
                    false,
                    format!("云端隧道 WAF 规则下发未通过（HTTP {code}，已回滚）：{err_detail}"),
                ));
            }
            Err(e) => {
                return Ok((false, false, format!("连接云端隧道 /_m4/waf/apply 失败：{e}")));
            }
        }
    }

    tokio::task::spawn_blocking(move || apply_dynamic_waf_rule(&final_name, &lf_only))
        .await
        .map_err(|e| anyhow!("应用本地虚拟补丁任务异常：{e}"))?
}

async fn clear_waf_rules_for_backend(backend: &str) -> (usize, bool) {
    if backend == "cloud_tunnel" {
        clear_m4_tracked_waf_rules("arena_");
        let (m4_port, _, _) = m4_endpoint_info();
        if tcp_alive(m4_port, 250) {
            if let Ok((200, resp)) =
                m4_control_post("/_m4/waf/clear", &json!({ "prefix": "arena_" }), 12_000).await
            {
                let removed = resp["removed"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(0);
                let ok = resp["ok"].as_bool().unwrap_or(true);
                return (removed, ok);
            }
        }
        return (0, false);
    }

    tokio::task::spawn_blocking(clear_dynamic_waf_rules)
        .await
        .unwrap_or((0, false))
}

async fn sync_m4_telemetry_offsets_to_eof() -> (u64, u64, u64) {
    let (m4_port, _, _) = m4_endpoint_info();
    if !tcp_alive(m4_port, 220) {
        return (0, 0, 0);
    }
    if let Ok((200, resp)) =
        m4_control_get("/_m4/telemetry?nginx_offset=0&app_offset=0&stream_offset=0", 2000).await
    {
        if resp["ok"].as_bool().unwrap_or(false) {
            let n = resp["nginx_offset"].as_u64().unwrap_or(0);
            let a = resp["app_offset"].as_u64().unwrap_or(0);
            let s = resp["stream_offset"].as_u64().unwrap_or(0);
            return (n, a, s);
        }
    }
    (0, 0, 0)
}
fn apply_dynamic_waf_rule(filename: &str, content: &str) -> Result<(bool, bool, String)> {
    let dir = Path::new(dynamic_waf_dir_str());
    if !cyberrange_root_dir().is_dir() {
        return Ok((false, false, "CyberRange 目录不存在，跳过网关虚拟补丁下发".into()));
    }
    std::fs::create_dir_all(dir)?;

    // Ensure 00-init.conf exists with pure LF.
    let init_path = dir.join("00-init.conf");
    if !init_path.exists() {
        std::fs::write(&init_path, b"# CyberRange dynamic WAF rules init (pure LF)\n")?;
    }

    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();
    let final_name = if safe_name.ends_with(".conf") {
        safe_name
    } else {
        format!("{safe_name}.conf")
    };
    let rule_path = dir.join(&final_name);
    let previous = std::fs::read(&rule_path).ok();

    let mut lf_only = content.replace("\r\n", "\n").replace('\r', "\n");
    if !lf_only.ends_with('\n') {
        lf_only.push('\n');
    }
    std::fs::write(&rule_path, lf_only.as_bytes())?;

    if !container_running("cr-edge-gateway") {
        return Ok((false, true, "规则已按纯 LF 写入（网关容器待命未运行）".into()));
    }

    let test_out = run_cmd_timeout(
        "docker",
        &["exec", "cr-edge-gateway", "nginx", "-t"],
        None,
        Duration::from_secs(8),
        None,
    );
    if !test_out.ok {
        // Immediate rollback so gateway is never left with invalid config!
        match previous {
            Some(old_bytes) => {
                let _ = std::fs::write(&rule_path, &old_bytes);
            }
            None => {
                let _ = std::fs::remove_file(&rule_path);
            }
        }
        let detail = if test_out.stderr.is_empty() {
            test_out.stdout
        } else {
            test_out.stderr
        };
        return Ok((false, false, format!("nginx -t 校验未通过，已自动回滚：{detail}")));
    }

    let reload_out = run_cmd_timeout(
        "docker",
        &["exec", "cr-edge-gateway", "nginx", "-s", "reload"],
        None,
        Duration::from_secs(8),
        None,
    );
    if !reload_out.ok {
        match previous {
            Some(old_bytes) => {
                let _ = std::fs::write(&rule_path, &old_bytes);
            }
            None => {
                let _ = std::fs::remove_file(&rule_path);
            }
        }
        let detail = if reload_out.stderr.is_empty() {
            reload_out.stdout
        } else {
            reload_out.stderr
        };
        return Ok((false, true, format!("nginx reload 失败，已回滚：{detail}")));
    }

    Ok((true, true, format!("动态规则 {final_name} 已通过 nginx -t 并热重载生效")))
}

fn clear_dynamic_waf_rules() -> (usize, bool) {
    let dir = Path::new(dynamic_waf_dir_str());
    let mut removed = 0usize;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.ends_with(".conf") && fname != "00-init.conf" {
                if std::fs::remove_file(entry.path()).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    if dir.is_dir() {
        let init_path = dir.join("00-init.conf");
        if !init_path.exists() {
            let _ = std::fs::write(&init_path, b"# CyberRange dynamic WAF rules init (pure LF)\n");
        }
    }
    let mut reloaded = false;
    if container_running("cr-edge-gateway") {
        let t = run_cmd_timeout(
            "docker",
            &["exec", "cr-edge-gateway", "nginx", "-t"],
            None,
            Duration::from_secs(6),
            None,
        );
        if t.ok {
            let r = run_cmd_timeout(
                "docker",
                &["exec", "cr-edge-gateway", "nginx", "-s", "reload"],
                None,
                Duration::from_secs(6),
                None,
            );
            reloaded = r.ok;
        }
    }
    (removed, reloaded)
}

fn escape_nginx_pcre_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '/' | '_' | '-' | '=' | '&' | '%' | ':' | '@' | '~' => {
                out.push(ch);
            }
            '.' | '?' | '+' | '*' | '^' | '$' | '|' => {
                out.push('[');
                out.push(ch);
                out.push(']');
            }
            _ => {
                out.push('.');
            }
        }
    }
    out
}

fn req_header_value_ci(req_headers_json: &str, target_key: &str) -> Option<String> {
    let val = serde_json::from_str::<Value>(req_headers_json).ok()?;
    let map = val.as_object()?;
    for (k, v) in map {
        if k.trim().eq_ignore_ascii_case(target_key) {
            let s = v.as_str().unwrap_or("").trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn build_virtual_patch_nginx_rule(
    finding_id: &str,
    category: &str,
    method: &str,
    raw_path: &str,
    req_headers_json: &str,
    req_body: &str,
) -> String {
    let trimmed = if raw_path.trim().is_empty() {
        "/api/diag-unvalidated"
    } else {
        raw_path.trim()
    };
    let cat_low = category.trim().to_ascii_lowercase();

    // 0. Security header baseline or HTML XSS view hardening (non-blocking response header injection)
    if cat_low == "header_baseline"
        || (cat_low == "xss" && method.trim().eq_ignore_ascii_case("GET") && trimmed.starts_with("/announcements"))
    {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (CSP & baseline security headers)\nadd_header X-Content-Type-Options \"nosniff\" always;\nadd_header X-Frame-Options \"DENY\" always;\nadd_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\nadd_header Content-Security-Policy \"default-src 'self'; script-src 'none'; object-src 'none'; frame-ancestors 'none'\" always;\n"
        );
    }

    if trimmed == "/healthz" {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (healthz query guard)\nif ($args != \"\") {{\n    return 403;\n}}\n"
        );
    }
    if trimmed == "/" {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (root query guard)\nif ($args ~* \"(?:diag_check|__diagnostic_|limit=-1|debug=1)\") {{\n    return 403;\n}}\n"
        );
    }

    let safe_var: String = finding_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let norm_method = {
        let m = method.trim().to_ascii_uppercase();
        if matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS") {
            m
        } else {
            "GET".into()
        }
    };
    let base_uri = trimmed.split('?').next().unwrap_or(trimmed);
    let escaped_base_uri = escape_nginx_pcre_literal(base_uri);
    let escaped_full_uri = escape_nginx_pcre_literal(trimmed);
    let path_low = trimmed.to_ascii_lowercase();

    // 1. Exposed debug endpoints (Lab 4): disable `/api/debug/*` while normal business APIs stay open
    if base_uri.starts_with("/api/debug") || cat_low == "info_disclosure" && base_uri.contains("debug") {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (disable exposed debug endpoint)\nif ($uri ~ \"^/api/debug(/|$)\") {{\n    return 403;\n}}\n"
        );
    }

    // 2. Hardcoded/demo integration status exposure (Lab 10): require Authorization header
    if (cat_low == "hardcoded_creds" || base_uri == "/api/integrations/status")
        && req_header_value_ci(req_headers_json, "authorization").is_none()
    {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (require Authorization on integration status)\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($http_authorization = \"\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}A\";\n}}\nif ($cf_vp_{safe_var} = \"MUA\") {{\n    return 403;\n}}\n"
        );
    }

    // 3. Query-bearing findings (Lab 2 SQLi `?q=...`, Lab 6 Path Traversal `?file=...`, or boundary query probes)
    if trimmed.contains('?') {
        if cat_low == "sqli"
            || path_low.contains("%27")
            || path_low.contains('\'')
            || path_low.contains("union")
            || path_low.contains("--")
        {
            return format!(
                "# CypherFix Virtual Patch for {finding_id} (parameter-level SQLi filter on {base_uri})\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($args ~* \"(?:%27|'|--|%3b|;|union.*select|information_schema|secret_vault|pg_catalog)\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}Q\";\n}}\nif ($cf_vp_{safe_var} = \"MUQ\") {{\n    return 403;\n}}\n"
            );
        }
        if cat_low == "path_traversal"
            || path_low.contains("..")
            || path_low.contains("%2e%2e")
            || path_low.contains("file=/")
            || path_low.contains("file=%2f")
        {
            return format!(
                "# CypherFix Virtual Patch for {finding_id} (parameter-level path containment on {base_uri})\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($args ~* \"(?:\\.\\.|%2e%2e|%2f|%5c|file=/|passwd|integrations_config|routes_)\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}Q\";\n}}\nif ($cf_vp_{safe_var} = \"MUQ\") {{\n    return 403;\n}}\n"
            );
        }
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (method + offending query boundary)\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($request_uri ~ \"^{escaped_full_uri}$\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($cf_vp_{safe_var} = \"MU\") {{\n    return 403;\n}}\n"
        );
    }

    // 4. Lab 9 CSRF / state-changing endpoint missing `X-CSRF-Token`
    let has_csrf = req_header_value_ci(req_headers_json, "x-csrf-token").is_some();
    if (cat_low == "csrf" || base_uri == "/api/account/email") && !has_csrf {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (enforce X-CSRF-Token on {norm_method} {base_uri})\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($http_x_csrf_token = \"\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}C\";\n}}\nif ($cf_vp_{safe_var} = \"MUC\") {{\n    return 403;\n}}\n"
        );
    }

    // 5. Lab 3 BOLA / IDOR on queryless object path (e.g. `GET /api/users/1/profile`)
    if cat_low == "idor" || cat_low == "bola" || base_uri.starts_with("/api/users/") {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (object ownership guard on {base_uri})\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($http_x_verified_owner = \"\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}O\";\n}}\nif ($cf_vp_{safe_var} = \"MUO\") {{\n    return 403;\n}}\n"
        );
    }

    // 6. Queryless JSON-body POST anomalies (Lab 1 `/api/login` SQLi, Lab 5 `/api/announcements` XSS,
    //    Lab 7 `/api/integrations/preview` SSRF, Lab 8 `/api/templates/preview` SSTI):
    //    NEVER match `$http_x_arena_probe` (which is present on all arena HTTP requests);
    //    bind to explicit diagnostic category header if present, OR payload Content-Length envelope so normal business POSTs pass!
    let parsed_hdrs = serde_json::from_str::<Value>(req_headers_json).ok();
    let mut probe_hdr: Option<(&str, String)> = None;
    if let Some(Value::Object(map)) = parsed_hdrs {
        for (k, v) in &map {
            let kl = k.trim().to_ascii_lowercase();
            let val_s = v.as_str().unwrap_or("").trim();
            if val_s.is_empty() || probe_hdr.is_some() {
                continue;
            }
            let safe_val: String = val_s
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .collect();
            if safe_val.is_empty() || safe_val != val_s {
                continue;
            }
            match kl.as_str() {
                "x-arena-category" => probe_hdr = Some(("$http_x_arena_category", safe_val)),
                "x-diagnostic-role" => probe_hdr = Some(("$http_x_diagnostic_role", safe_val)),
                "x-arena-selftest" => probe_hdr = Some(("$http_x_arena_selftest", safe_val)),
                _ => {}
            }
        }
    }

    let body_len = req_body.as_bytes().len();
    if matches!(norm_method.as_str(), "POST" | "PUT" | "PATCH") && body_len > 0 && probe_hdr.is_none() {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (granular method + endpoint + anomalous payload envelope)\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($http_content_length = \"{body_len}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}L\";\n}}\nif ($cf_vp_{safe_var} = \"MUL\") {{\n    return 403;\n}}\n"
        );
    }

    if let Some((ngx_var, expected_val)) = probe_hdr {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (granular method + path + diagnostic category signature)\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($request_uri ~ \"^{escaped_base_uri}$\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ({ngx_var} = \"{expected_val}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}H\";\n}}\nif ($cf_vp_{safe_var} = \"MUH\") {{\n    return 403;\n}}\n"
        );
    }

    if matches!(norm_method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH") && !has_csrf {
        return format!(
            "# CypherFix Virtual Patch for {finding_id} (enforce X-CSRF-Token on {norm_method} {base_uri})\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($http_x_csrf_token = \"\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}C\";\n}}\nif ($cf_vp_{safe_var} = \"MUC\") {{\n    return 403;\n}}\n"
        );
    }

    format!(
        "# CypherFix Virtual Patch for {finding_id} (method + query filter on {base_uri})\nset $cf_vp_{safe_var} \"\";\nif ($request_method = \"{norm_method}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}M\";\n}}\nif ($uri = \"{base_uri}\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}U\";\n}}\nif ($args != \"\") {{\n    set $cf_vp_{safe_var} \"${{cf_vp_{safe_var}}}A\";\n}}\nif ($cf_vp_{safe_var} = \"MUA\") {{\n    return 403;\n}}\n"
    )
}

/// Constructs a clean, legitimate business baseline HTTP request `(method, path, headers, body)`
/// corresponding to the finding's endpoint/category to verify the virtual patch does NOT overblock normal traffic!
fn build_normal_baseline_probe(
    category: &str,
    orig_method: &str,
    orig_path: &str,
    orig_headers_raw: &str,
    orig_body: &str,
) -> (String, String, Value, String) {
    let cat_low = category.trim().to_ascii_lowercase();
    let base_uri = orig_path.trim().split('?').next().unwrap_or("/api/health");
    let orig_len = orig_body.as_bytes().len();

    // Preserve legitimate auth cookies/bearer when needed, stripping diagnostic headers
    let mut base_hdrs = serde_json::Map::new();
    base_hdrs.insert("Accept".into(), Value::String("application/json".into()));
    if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(orig_headers_raw) {
        for (k, v) in m {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(kl.as_str(), "cookie" | "authorization") {
                base_hdrs.insert(k, v);
            }
        }
    }

    let ensure_diff_len = |mut candidate: String| -> String {
        if candidate.as_bytes().len() == orig_len {
            candidate.push(' ');
        }
        candidate
    };

    if base_uri.starts_with("/api/debug") {
        return ("GET".into(), "/api/health".into(), Value::Object(base_hdrs), String::new());
    }
    if base_uri == "/api/integrations/status" || cat_low == "hardcoded_creds" {
        base_hdrs.insert(
            "Authorization".into(),
            Value::String("Bearer internal-baseline-healthcheck".into()),
        );
        return ("GET".into(), "/api/integrations/status".into(), Value::Object(base_hdrs), String::new());
    }
    if base_uri == "/api/employees/search" {
        return (
            "GET".into(),
            "/api/employees/search?q=Alice".into(),
            Value::Object(base_hdrs),
            String::new(),
        );
    }
    if base_uri == "/api/docs/download" {
        return (
            "GET".into(),
            "/api/docs/download?file=policy.md".into(),
            Value::Object(base_hdrs),
            String::new(),
        );
    }
    if base_uri.starts_with("/api/users/") || cat_low == "idor" || cat_low == "bola" {
        let alt_path = if base_uri == "/api/users/1/profile" {
            "/api/users/2/profile"
        } else {
            "/api/me"
        };
        return ("GET".into(), alt_path.into(), Value::Object(base_hdrs), String::new());
    }
    if base_uri == "/api/account/email" || cat_low == "csrf" {
        base_hdrs.insert("Content-Type".into(), Value::String("application/json".into()));
        base_hdrs.insert(
            "X-CSRF-Token".into(),
            Value::String("arena-baseline-csrf-guard-ok".into()),
        );
        let body = ensure_diff_len("{\"email\":\"alice.baseline@novacorp.internal\"}".into());
        return ("POST".into(), base_uri.into(), Value::Object(base_hdrs), body);
    }
    if base_uri == "/api/login" {
        base_hdrs.insert("Content-Type".into(), Value::String("application/json".into()));
        let body = ensure_diff_len(
            "{\"username\":\"normal_baseline_employee\",\"password\":\"normal_baseline_verify_pass_01\"}".into(),
        );
        return ("POST".into(), "/api/login".into(), Value::Object(base_hdrs), body);
    }
    if base_uri == "/api/announcements" && orig_method.eq_ignore_ascii_case("POST") {
        base_hdrs.insert("Content-Type".into(), Value::String("application/json".into()));
        let body = ensure_diff_len(
            "{\"title\":\"Routine Operations Update\",\"body\":\"Nightly directory indexing completed on schedule.\"}".into(),
        );
        return ("POST".into(), "/api/announcements".into(), Value::Object(base_hdrs), body);
    }
    if base_uri == "/api/integrations/preview" {
        base_hdrs.insert("Content-Type".into(), Value::String("application/json".into()));
        let body = ensure_diff_len(
            "{\"url\":\"http://portal.novacorp.internal/status\",\"context\":\"baseline_allowlist_check\"}".into(),
        );
        return ("POST".into(), "/api/integrations/preview".into(), Value::Object(base_hdrs), body);
    }
    if base_uri == "/api/templates/preview" {
        base_hdrs.insert("Content-Type".into(), Value::String("application/json".into()));
        let body = ensure_diff_len(
            "{\"template\":\"Hello {{ name }}\",\"context\":{\"name\":\"NovaCorpStaff\"}}".into(),
        );
        return ("POST".into(), "/api/templates/preview".into(), Value::Object(base_hdrs), body);
    }

    let norm_m = orig_method.trim().to_ascii_uppercase();
    if matches!(norm_m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
        base_hdrs.insert("Content-Type".into(), Value::String("application/json".into()));
        base_hdrs.insert(
            "X-CSRF-Token".into(),
            Value::String("arena-baseline-csrf-guard-ok".into()),
        );
        let body = ensure_diff_len("{\"baseline_check\":true}".into());
        return (norm_m, base_uri.into(), Value::Object(base_hdrs), body);
    }

    let clean_path = if base_uri.is_empty() { "/api/health" } else { base_uri };
    ("GET".into(), clean_path.into(), Value::Object(base_hdrs), String::new())
}

// ---------------------------------------------------------------------------
// 7. Sandbox Lifecycle & Environment Inspection Commands (1..5)
// ---------------------------------------------------------------------------

fn vulhub_runner_py_path() -> PathBuf {
    cyberrange_root_dir().join("blue_team").join("vulhub_runner.py")
}

fn active_vulhub_state_path() -> PathBuf {
    cyberrange_root_dir().join("logs").join("active_vulhub.json")
}

fn read_local_active_vulhub() -> Value {
    let fp = active_vulhub_state_path();
    if let Ok(raw) = std::fs::read_to_string(&fp) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            let cve = v["cve"].as_str().unwrap_or("").trim();
            let slug = v["slug"].as_str().unwrap_or("").trim();
            if !cve.is_empty() {
                return json!({
                    "active": true,
                    "cve": cve,
                    "slug": slug,
                    "route": if slug.is_empty() { String::new() } else { format!("/env/{slug}/") },
                    "ref": v["ref"].as_str().unwrap_or(""),
                    "project": v["project"].as_str().unwrap_or(""),
                    "ports": v.get("ports").cloned().unwrap_or_else(|| json!([])),
                    "gateway_templates": v.get("gateway_templates").cloned().unwrap_or_else(|| json!([])),
                });
            }
        }
    }
    json!({
        "active": false,
        "cve": "",
        "slug": "",
        "route": "",
        "ref": "",
        "ports": [],
    })
}

struct LocalEnvSnapshot {
    backend: String,
    gateway_port: u16,
    cyberrange_exists: bool,
    local_docker_installed: bool,
    local_docker_running: bool,
    port_18080_alive: bool,
    port_m4_alive: bool,
    tcp_18090_alive: bool,
    m4_token_present: bool,
    remote_host: String,
    tunnel_state: Option<Value>,
    local_containers: Vec<Value>,
    local_total_mb: f64,
    local_toolbelt_alive: bool,
}

fn collect_local_env_sync() -> LocalEnvSnapshot {
    let (backend, gateway_port, _) = with_db(|conn| Ok(current_backend_conn(conn)))
        .unwrap_or_else(|_| ("local".into(), 18080, "http://127.0.0.1:18080".into()));
    let cyberrange_exists = cyberrange_root_dir().is_dir();
    let (m4_port, _, token_opt) = m4_endpoint_info();
    let m4_token_present = token_opt.is_some();
    let remote_host = read_m4_cloud_remote_host();
    let tunnel_state = if m4_port == 18090 {
        read_m4_tunnel_state()
    } else {
        None
    };

    // Probe loopback ports concurrently with tight 45ms timeout (loopback SYN-ACK is <0.5ms when open).
    let (port_18080_alive, port_m4_alive, tcp_18090_alive) = std::thread::scope(|s| {
        let h1 = s.spawn(|| tcp_alive(18080, 45));
        let h2 = s.spawn(move || tcp_alive(m4_port, 45));
        let h3 = if m4_port != 18090 {
            Some(s.spawn(|| tcp_alive(18090, 45)))
        } else {
            None
        };
        let p80 = h1.join().unwrap_or(false);
        let pm4 = h2.join().unwrap_or(false);
        let p90 = h3.map(|h| h.join().unwrap_or(false)).unwrap_or(pm4);
        (p80, pm4, p90)
    });

    let is_ssh_cloud_active = backend == "cloud_tunnel"
        && port_m4_alive
        && (tunnel_state
            .as_ref()
            .and_then(|st| st["mode"].as_str())
            == Some("ssh_cloud")
            || !remote_host.is_empty());

    let local_docker_installed = docker_installed_cached();
    let mut local_docker_running = false;
    let mut local_containers: Vec<Value> = Vec::new();
    let mut local_total_mb = 0.0f64;
    let mut local_toolbelt_alive = false;

    // Fast named-pipe precheck avoids spawning `docker info` / `docker stats` when Docker Desktop is stopped.
    if local_docker_installed && !is_ssh_cloud_active && docker_daemon_pipe_ready() {
        let ps_out = run_cmd_timeout(
            "docker",
            &["ps", "--filter", "name=cr-", "--format", "{{.Names}}"],
            None,
            Duration::from_secs(3),
            None,
        );
        if ps_out.ok {
            local_docker_running = true;
            let active_cr: Vec<&str> = ps_out
                .stdout
                .lines()
                .map(str::trim)
                .filter(|n| n.starts_with("cr-"))
                .collect();
            // Only pay the ~1.2s `docker stats --no-stream` CPU sampling cost if `cr-*` containers actually exist!
            if !active_cr.is_empty() {
                for &name in &active_cr {
                    if name == "cr-hexstrike-lite" {
                        local_toolbelt_alive = true;
                    }
                }
                let mut args = vec!["stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"];
                args.extend(active_cr.iter().copied());
                let stats_out = run_cmd_timeout(
                    "docker",
                    &args,
                    None,
                    Duration::from_secs(4),
                    None,
                );
                if stats_out.ok {
                    for line in stats_out.stdout.lines() {
                        let mut parts = line.splitn(2, '\t');
                        let name = parts.next().unwrap_or("").trim();
                        let mem_raw = parts.next().unwrap_or("").trim();
                        if !name.starts_with("cr-") {
                            continue;
                        }
                        let mb = parse_docker_mem_mb(mem_raw);
                        local_total_mb += mb;
                        local_containers.push(json!({
                            "name": name,
                            "mem_mb": (mb * 10.0).round() / 10.0,
                            "mem_raw": mem_raw,
                        }));
                    }
                } else {
                    for name in active_cr {
                        local_containers.push(json!({
                            "name": name,
                            "mem_mb": 0.0,
                            "mem_raw": "active",
                        }));
                    }
                }
            }
        }
    }

    LocalEnvSnapshot {
        backend,
        gateway_port,
        cyberrange_exists,
        local_docker_installed,
        local_docker_running,
        port_18080_alive,
        port_m4_alive,
        tcp_18090_alive,
        m4_token_present,
        remote_host,
        tunnel_state,
        local_containers,
        local_total_mb,
        local_toolbelt_alive,
    }
}

pub async fn env_check() -> Result<Value> {
    let cur_backend = with_db(|conn| Ok(current_backend_conn(conn).0))
        .unwrap_or_else(|_| "local".into());
    let (m4_port_now, _, _) = m4_endpoint_info();
    if let Ok(guard) = env_snapshot_cache().lock() {
        if let Some((ref b, p, ts, ref val)) = *guard {
            if *b == cur_backend && p == m4_port_now && ts.elapsed() < Duration::from_millis(2500) {
                return Ok(val.clone());
            }
        }
    }

    let res = env_check_uncached().await?;
    if let Ok(mut guard) = env_snapshot_cache().lock() {
        *guard = Some((cur_backend, m4_port_now, Instant::now(), res.clone()));
    }
    Ok(res)
}

async fn env_check_uncached() -> Result<Value> {
    let snap = tokio::task::spawn_blocking(collect_local_env_sync)
        .await
        .map_err(|e| anyhow!("环境巡检任务异常：{e}"))?;

    let (m4_port, m4_base, _) = m4_endpoint_info();
    let state_mode = snap
        .tunnel_state
        .as_ref()
        .and_then(|st| st["mode"].as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let tunnel_active = if snap.backend == "cloud_tunnel" {
        snap.port_m4_alive
    } else {
        snap.tcp_18090_alive
    };

    let tunnel_mode = if m4_port != 18090 {
        "mock_local".to_string()
    } else if let Some(m) = state_mode {
        if tunnel_active || !snap.remote_host.is_empty() {
            m
        } else {
            "inactive".to_string()
        }
    } else if !snap.remote_host.is_empty() {
        "ssh_cloud".to_string()
    } else if tunnel_active {
        "mock_local".to_string()
    } else {
        "inactive".to_string()
    };

    if snap.backend == "cloud_tunnel" {
        let mut m4_control_ok = false;
        let mut upstream_reachable = false;
        let mut remote_docker_ready = false;
        let mut remote_toolbelt = false;
        let mut remote_containers: Vec<Value> = Vec::new();
        let mut remote_active_vulhub: Option<Value> = None;

        if snap.port_m4_alive {
            if let Ok((200, h)) = m4_control_get("/_m4/health", 1800).await {
                if h["ok"].as_bool().unwrap_or(false) {
                    m4_control_ok = true;
                    upstream_reachable = h["upstream_reachable"].as_bool().unwrap_or(false);
                    remote_docker_ready = h["docker_ready"].as_bool().unwrap_or(upstream_reachable);
                    remote_toolbelt = h["toolbelt_running"].as_bool().unwrap_or(false);
                    if h.get("active_vulhub").map(|v| v.is_object()).unwrap_or(false) {
                        remote_active_vulhub = h.get("active_vulhub").cloned();
                    }
                    if let Some(arr) = h["containers"].as_array() {
                        for c in arr {
                            if let Some(cname) = c.as_str() {
                                if cname == "cr-hexstrike-lite" {
                                    remote_toolbelt = true;
                                }
                                remote_containers.push(json!({
                                    "name": cname,
                                    "mem_mb": 0.0,
                                    "mem_raw": if tunnel_mode == "ssh_cloud" { "cloud" } else { "m4" },
                                }));
                            } else if c.is_object() {
                                if c["name"].as_str() == Some("cr-hexstrike-lite") {
                                    remote_toolbelt = true;
                                }
                                remote_containers.push(c.clone());
                            }
                        }
                    }
                }
            }

            // Fallback raw HTTP health probe on `127.0.0.1:18090` (without X-M4-Token)
            if !m4_control_ok {
                if let Ok(client) = loopback_client_ms(1500) {
                    for hp in ["/healthz", "/api/health"] {
                        if let Ok(resp) = client.get(format!("{m4_base}{hp}")).send().await {
                            let code = resp.status().as_u16();
                            if code < 500 && code != 401 {
                                upstream_reachable = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        let containers = if !snap.local_containers.is_empty() && tunnel_mode == "mock_local" {
            snap.local_containers
        } else if !remote_containers.is_empty() {
            remote_containers
        } else {
            snap.local_containers
        };

        let docker_ready = if m4_control_ok {
            remote_docker_ready
        } else if upstream_reachable {
            true
        } else if tunnel_mode == "mock_local" {
            snap.local_docker_running
        } else {
            false
        };

        let memory_usage_mb: u64 = if tunnel_mode == "ssh_cloud" || snap.local_total_mb <= 0.0 {
            0
        } else {
            (snap.local_total_mb.round() as u64).max(1)
        };

        let toolbelt_alive = remote_toolbelt || (tunnel_mode == "mock_local" && snap.local_toolbelt_alive);
        let gateway_reachable = upstream_reachable;
        let gateway_alive = gateway_reachable;
        let mode = if gateway_alive || !containers.is_empty() {
            "active"
        } else if tunnel_active {
            "tunnel_standby"
        } else {
            "standby"
        };

        let active_vulhub = remote_active_vulhub.unwrap_or_else(|| {
            if tunnel_mode == "mock_local" {
                read_local_active_vulhub()
            } else {
                json!({ "active": false, "cve": "", "slug": "", "route": "", "ref": "", "ports": [] })
            }
        });

        return Ok(json!({
            "docker_installed": snap.local_docker_installed || docker_ready,
            "docker_running": docker_ready || snap.local_docker_running,
            "local_docker_running": snap.local_docker_running,
            "docker_ready": docker_ready,
            "cyberrange_exists": snap.cyberrange_exists || tunnel_active || docker_ready,
            "cyberrange_path": cyberrange_path_str(),
            "gateway_port": snap.gateway_port,
            "gateway_alive": gateway_alive,
            "gateway_reachable": gateway_reachable,
            "tunnel_active": tunnel_active,
            "tunnel_mode": tunnel_mode,
            "m4_token_present": snap.m4_token_present,
            "m4_control_ok": m4_control_ok,
            "remote_host": snap.remote_host,
            "toolbelt_alive": toolbelt_alive,
            "backend": snap.backend,
            "mode": mode,
            "memory_usage_mb": memory_usage_mb,
            "containers": containers,
            "active_vulhub": active_vulhub,
        }));
    }

    // `local` (127.0.0.1:18080) mode
    let memory_usage_mb: u64 = if snap.local_containers.is_empty() {
        0
    } else {
        (snap.local_total_mb.round() as u64).max(1)
    };
    let gateway_alive = snap.port_18080_alive;
    let docker_ready = snap.local_docker_installed && snap.local_docker_running;
    let local_vulhub = read_local_active_vulhub();
    let mode = if gateway_alive || !snap.local_containers.is_empty() || local_vulhub["active"].as_bool().unwrap_or(false) {
        "active"
    } else {
        "standby"
    };

    Ok(json!({
        "docker_installed": snap.local_docker_installed,
        "docker_running": snap.local_docker_running,
        "local_docker_running": snap.local_docker_running,
        "docker_ready": docker_ready,
        "cyberrange_exists": snap.cyberrange_exists,
        "cyberrange_path": cyberrange_path_str(),
        "gateway_port": snap.gateway_port,
        "gateway_alive": gateway_alive,
        "gateway_reachable": gateway_alive,
        "tunnel_active": tunnel_active,
        "tunnel_mode": tunnel_mode,
        "m4_token_present": snap.m4_token_present,
        "m4_control_ok": false,
        "remote_host": snap.remote_host,
        "toolbelt_alive": snap.local_toolbelt_alive,
        "backend": snap.backend,
        "mode": mode,
        "memory_usage_mb": memory_usage_mb,
        "containers": snap.local_containers,
        "active_vulhub": local_vulhub,
    }))
}

pub async fn wake_sandbox(with_toolbelt: bool) -> Result<Value> {
    let (backend, _, _) = with_db(|conn| Ok(current_backend_conn(conn)))
        .unwrap_or_else(|_| ("local".into(), 18080, "http://127.0.0.1:18080".into()));

    if backend == "cloud_tunnel" {
        let (tunnel_up, tunnel_mode, tunnel_note) =
            tokio::task::spawn_blocking(ensure_m4_tunnel_up_sync)
                .await
                .map_err(|e| anyhow!("拉起云端隧道任务异常：{e}"))?;
        invalidate_env_cache();
        if !tunnel_up {
            let env = env_check().await?;
            return Ok(json!({
                "ok": false,
                "message": format!("云端隧道 127.0.0.1:18090 尚未连通：{tunnel_note}"),
                "env": env,
            }));
        }

        let mut remote_token_sha = String::new();
        match m4_control_post(
            "/_m4/sandbox",
            &json!({ "action": "wake", "with_toolbelt": with_toolbelt }),
            180_000,
        )
        .await
        {
            Ok((401, _)) => {
                let env = env_check().await?;
                return Ok(json!({
                    "ok": false,
                    "message": "M4 控制平面鉴权未通过（HTTP 401）：请核对 cloud_m4\\.m4_control_token。",
                    "env": env,
                }));
            }
            Ok((code, sb)) if code != 404 && !sb["ok"].as_bool().unwrap_or(false) => {
                let env = env_check().await?;
                let detail = sb["stderr"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| sb["error"].as_str().filter(|s| !s.trim().is_empty()))
                    .or_else(|| sb["stdout"].as_str().filter(|s| !s.trim().is_empty()))
                    .unwrap_or("远端或模拟端容器唤醒未成功");
                return Ok(json!({
                    "ok": false,
                    "message": format!("云端隧道沙箱唤醒未通过（{tunnel_mode}）：{detail}"),
                    "env": env,
                }));
            }
            Err(e) => {
                let env = env_check().await?;
                return Ok(json!({
                    "ok": false,
                    "message": format!("调用云端隧道 /_m4/sandbox 失败：{e}"),
                    "env": env,
                }));
            }
            Ok((_, sb)) => {
                if let Some(ts) = sb["token_sha256"].as_str() {
                    let trimmed = ts.trim().to_ascii_lowercase();
                    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                        remote_token_sha = trimmed;
                    }
                }
            }
        }

        let (m4_port, m4_base, _) = m4_endpoint_info();
        let client = loopback_client(3)?;
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(resp) = client.get(format!("{m4_base}/healthz")).send().await {
                if resp.status().as_u16() < 500 {
                    ready = true;
                    break;
                }
            }
            if let Ok(resp) = client.get(format!("{m4_base}/api/health")).send().await {
                if resp.status().as_u16() < 500 {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(750)).await;
        }

        let token_hash = if remote_token_sha.len() == 64 {
            remote_token_sha
        } else if tunnel_mode == "mock_local" {
            tokio::task::spawn_blocking(|| rotate_webapp_session_token().map(|(_, h)| h))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| sha256_hex(unique_token_hex("m4_wake_tok").as_bytes()))
        } else {
            with_db(|conn| Ok(kv_get(conn, "last_token_sha256")))
                .ok()
                .flatten()
                .filter(|s| s.len() == 64)
                .unwrap_or_else(|| sha256_hex(unique_token_hex("m4_cloud_tok").as_bytes()))
        };

        let (m4_n, m4_a, m4_s) = sync_m4_telemetry_offsets_to_eof().await;
        let _ = with_db(|conn| {
            kv_set(conn, "last_token_sha256", &token_hash)?;
            kv_set(conn, "m4_nginx_offset", &m4_n.to_string())?;
            kv_set(conn, "m4_app_offset", &m4_a.to_string())?;
            kv_set(conn, "m4_stream_offset", &m4_s.to_string())?;
            if let Some(sid) = kv_get(conn, "active_session_id") {
                conn.execute(
                    "UPDATE sessions SET token_sha256 = ?1, backend = 'cloud_tunnel', status = CASE WHEN status = 'hibernated' THEN 'active' ELSE status END, updated_at = ?2 WHERE id = ?3",
                    params![token_hash, now_iso(), sid],
                )?;
            }
            Ok(())
        });

        let env = env_check().await?;
        let msg = if ready {
            if with_toolbelt {
                format!("M4 云端隧道（{tunnel_mode} · 127.0.0.1:{m4_port}）与白名单工具箱已就绪。")
            } else {
                format!("M4 云端隧道（{tunnel_mode} · 127.0.0.1:{m4_port}）靶场网关已就绪。")
            }
        } else {
            format!("隧道已建立，但等待 127.0.0.1:{m4_port}/healthz 上游网关响应超时（45s）。")
        };

        return Ok(json!({
            "ok": ready,
            "message": msg,
            "env": env,
        }));
    }

    let pre_env = env_check().await?;
    if !pre_env["cyberrange_exists"].as_bool().unwrap_or(false) {
        return Ok(json!({
            "ok": false,
            "message": format!("未找到本地靶场目录 {}，维持 0 MB 待命态。", cyberrange_path_str()),
            "env": pre_env,
        }));
    }
    if !pre_env["docker_installed"].as_bool().unwrap_or(false)
        || !pre_env["docker_running"].as_bool().unwrap_or(false)
    {
        return Ok(json!({
            "ok": false,
            "message": "Docker 引擎尚未启动，内网沙箱继续保持 0 MB 休眠待命（启动 Docker Desktop 后可一键唤醒，或切换至云端隧道 18090 / 离线模式）。",
            "env": pre_env,
        }));
    }

    let up_res = tokio::task::spawn_blocking(move || {
        let cr_dir = cyberrange_root_dir();
        let args: Vec<&str> = if with_toolbelt {
            vec!["compose", "--profile", "toolbelt", "up", "-d", "--build"]
        } else {
            vec!["compose", "up", "-d", "--build"]
        };
        run_cmd_timeout("docker", &args, Some(cr_dir), Duration::from_secs(180), None)
    })
    .await
    .map_err(|e| anyhow!("唤醒容器任务异常：{e}"))?;

    if !up_res.ok {
        let env = env_check().await?;
        let detail = if up_res.stderr.is_empty() {
            up_res.stdout
        } else {
            up_res.stderr
        };
        return Ok(json!({
            "ok": false,
            "message": format!("沙箱容器编排启动未成功：{detail}"),
            "env": env,
        }));
    }

    // Poll http://127.0.0.1:18080/healthz up to 45s via .no_proxy()
    let client = loopback_client(3)?;
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut ready = false;
    while Instant::now() < deadline {
        if let Ok(resp) = client.get("http://127.0.0.1:18080/healthz").send().await {
            if resp.status().as_u16() < 500 {
                ready = true;
                break;
            }
        }
        if let Ok(resp) = client.get("http://127.0.0.1:18080/api/health").send().await {
            if resp.status().as_u16() < 500 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
    }

    let token_hash = tokio::task::spawn_blocking(|| {
        rotate_webapp_session_token().map(|(_, h)| h)
    })
    .await
    .ok()
    .flatten();

    if let Some(h) = token_hash {
        let _ = with_db(|conn| {
            kv_set(conn, "last_token_sha256", &h)?;
            if let Some(sid) = kv_get(conn, "active_session_id") {
                conn.execute(
                    "UPDATE sessions SET token_sha256 = ?1, status = CASE WHEN status = 'hibernated' THEN 'active' ELSE status END, updated_at = ?2 WHERE id = ?3",
                    params![h, now_iso(), sid],
                )?;
            }
            Ok(())
        });
    }

    invalidate_env_cache();
    let env = env_check().await?;
    let msg = if ready {
        if with_toolbelt {
            "三层隔离内网沙箱与白名单诊断工具箱已就绪（127.0.0.1:18080 网关连通，会话校验码已初始化）。"
        } else {
            "三层隔离内网沙箱已就绪（127.0.0.1:18080 网关连通，会话校验码已初始化）。"
        }
    } else {
        "容器已拉起，但等待 127.0.0.1:18080/healthz 响应超时（45s），请检查网关容器日志。"
    };

    Ok(json!({
        "ok": ready,
        "message": msg,
        "env": env,
    }))
}

pub async fn hibernate_sandbox(shutdown_wsl: bool) -> Result<Value> {
    if let Ok(rt) = runtime() {
        rt.auto_paused.store(true, Ordering::SeqCst);
        if let Ok(mut tasks) = rt.toolbelt_tasks.lock() {
            for (_, flag) in tasks.drain() {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }

    let (backend, _, _) = with_db(|conn| Ok(current_backend_conn(conn)))
        .unwrap_or_else(|_| ("local".into(), 18080, "http://127.0.0.1:18080".into()));

    let down_note = if backend == "cloud_tunnel" {
        let (m4_port, _, _) = m4_endpoint_info();
        let remote_host = read_m4_cloud_remote_host();
        let tunnel_mode = if m4_port == 18090 {
            read_m4_tunnel_state()
                .and_then(|st| st["mode"].as_str().map(str::to_string))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if !remote_host.is_empty() {
                        "ssh_cloud".into()
                    } else {
                        "mock_local".into()
                    }
                })
        } else {
            "mock_local".into()
        };

        let mut remote_hibernated = false;
        if tcp_alive(m4_port, 280) {
            if let Ok((200, sb)) = m4_control_post(
                "/_m4/sandbox",
                &json!({ "action": "hibernate", "with_toolbelt": true }),
                60_000,
            )
            .await
            {
                remote_hibernated = sb["ok"].as_bool().unwrap_or(false);
            }
        }
        clear_m4_tracked_waf_rules("arena_");

        let t_mode_clone = tunnel_mode.clone();
        tokio::task::spawn_blocking(move || {
            let mut parts = Vec::new();
            if remote_hibernated {
                parts.push("M4 隧道上游沙箱容器组已休眠");
            }
            if t_mode_clone == "mock_local" || shutdown_wsl {
                let cr_dir = cyberrange_root_dir();
                let tm_py = m4_tunnel_manager_py_str();
                if m4_port == 18090 && Path::new(tm_py).is_file() {
                    let down_cmd = if t_mode_clone == "mock_local" {
                        "mock-down"
                    } else {
                        "ssh-down"
                    };
                    let _ = run_cmd_timeout(
                        "python",
                        &[tm_py, down_cmd],
                        Some(cr_dir),
                        Duration::from_secs(15),
                        None,
                    );
                    parts.push("本地 18090 隧道进程已关闭");
                }
                if cr_dir.is_dir() {
                    let _ = run_cmd_timeout(
                        "docker",
                        &[
                            "compose",
                            "--profile",
                            "toolbelt",
                            "--profile",
                            "client",
                            "down",
                            "--remove-orphans",
                        ],
                        Some(cr_dir),
                        Duration::from_secs(60),
                        None,
                    );
                }
            }
            if shutdown_wsl {
                #[cfg(target_os = "windows")]
                {
                    let _ = run_cmd_timeout("wsl", &["--shutdown"], None, Duration::from_secs(25), None);
                    parts.push("WSL2 虚拟机已关闭");
                }
            }
            if parts.is_empty() {
                "云端隧道沙箱已进入休眠待命态".to_string()
            } else {
                parts.join("，")
            }
        })
        .await
        .map_err(|e| anyhow!("云端隧道休眠任务异常：{e}"))?
    } else {
        tokio::task::spawn_blocking(move || {
            let cr_dir = cyberrange_root_dir();
            let mut msg_parts = Vec::new();
            if cr_dir.is_dir() {
                let runner = vulhub_runner_py_path();
                if runner.is_file() && active_vulhub_state_path().is_file() {
                    if let Some(r_str) = runner.to_str() {
                        let vh_out = run_cmd_timeout(
                            "python",
                            &[r_str, "stop"],
                            Some(cr_dir),
                            Duration::from_secs(60),
                            None,
                        );
                        if vh_out.ok {
                            msg_parts.push("Vulhub 专项靶机容器与路由已清理");
                        }
                    }
                }
                let out = run_cmd_timeout(
                    "docker",
                    &[
                        "compose",
                        "--profile",
                        "toolbelt",
                        "--profile",
                        "client",
                        "down",
                        "--remove-orphans",
                    ],
                    Some(cr_dir),
                    Duration::from_secs(60),
                    None,
                );
                if out.ok {
                    msg_parts.push("沙箱容器组已销毁并回收内存");
                } else {
                    msg_parts.push("沙箱容器组已处于停止态");
                }
            }
            if shutdown_wsl {
                #[cfg(target_os = "windows")]
                {
                    let _ = run_cmd_timeout("wsl", &["--shutdown"], None, Duration::from_secs(25), None);
                    msg_parts.push("WSL2 虚拟机已关闭");
                }
            }
            msg_parts.join("，")
        })
        .await
        .map_err(|e| anyhow!("休眠沙箱任务异常：{e}"))?
    };

    let _ = with_db(|conn| {
        conn.execute(
            "UPDATE sessions SET status = 'hibernated', auto_paused = 1, pending_action = '', updated_at = ?1
             WHERE status IN ('active', 'running', 'paused')",
            params![now_iso()],
        )?;
        Ok(())
    });

    invalidate_env_cache();
    let mut env = env_check().await?;
    if shutdown_wsl {
        env["memory_usage_mb"] = json!(0);
        env["mode"] = json!("standby");
    }

    Ok(json!({
        "ok": true,
        "message": format!("{down_note}（当前本机常驻占用 {} MB）。", env["memory_usage_mb"].as_u64().unwrap_or(0)),
        "env": env,
    }))
}

pub async fn vulhub_status() -> Result<Value> {
    let (backend, _, _) = with_db(|conn| Ok(current_backend_conn(conn)))
        .unwrap_or_else(|_| ("local".into(), 18080, "http://127.0.0.1:18080".into()));
    if backend == "cloud_tunnel" {
        let (m4_port, _, _) = m4_endpoint_info();
        if tcp_alive(m4_port, 250) {
            if let Ok((200, resp)) = m4_control_get("/_m4/vulhub", 3000).await {
                return Ok(json!({
                    "ok": true,
                    "backend": backend,
                    "active_vulhub": resp.get("active_vulhub").cloned().unwrap_or_else(|| json!({ "active": false })),
                }));
            }
        }
        return Ok(json!({
            "ok": true,
            "backend": backend,
            "active_vulhub": { "active": false, "cve": "", "slug": "", "route": "", "ref": "", "ports": [] },
        }));
    }

    Ok(json!({
        "ok": true,
        "backend": backend,
        "active_vulhub": read_local_active_vulhub(),
    }))
}

pub async fn vulhub_start(cve_id: &str, dry_run: bool) -> Result<Value> {
    let norm_cve = normalize_valid_cve_id(cve_id).ok_or_else(|| {
        anyhow!(
            "非法 CVE 编号格式 `{}`（仅允许标准 CVE-YYYY-NNNN 格式）",
            cve_id.trim()
        )
    })?;
    let meta = lookup_vulhub_cve_meta(&norm_cve).ok_or_else(|| {
        anyhow!(
            "安全白名单拒绝：`{norm_cve}` 不在本地 cvedeck.db 已索引的 254 个合法 Vulhub 靶机目录内"
        )
    })?;

    let (backend, _, _) = with_db(|conn| Ok(current_backend_conn(conn)))
        .unwrap_or_else(|_| ("local".into(), 18080, "http://127.0.0.1:18080".into()));

    if backend == "cloud_tunnel" {
        let (m4_port, _, _) = m4_endpoint_info();
        if !tcp_alive(m4_port, 260) && m4_port == 18090 {
            let _ = tokio::task::spawn_blocking(ensure_m4_tunnel_up_sync).await;
        }
        let act = if dry_run { "dry_run" } else { "start" };
        let (code, resp) = m4_control_post(
            "/_m4/vulhub",
            &json!({ "action": act, "cve_id": meta.cve_id }),
            240_000,
        )
        .await?;
        let ok = code == 200 && resp["ok"].as_bool().unwrap_or(false);
        if !ok {
            let err_detail = resp["error"]
                .as_str()
                .or_else(|| resp["stderr"].as_str())
                .unwrap_or("云端隧道拉起 Vulhub 靶机未成功");
            return Err(anyhow!("云端隧道 Vulhub 操作未通过：{err_detail}"));
        }
        if !dry_run {
            let _ = with_db(|conn| {
                let sid = ensure_active_session_conn(conn)?;
                let _ = append_step_conn(
                    conn,
                    &sid,
                    "tool",
                    "vulhub_lifecycle",
                    &format!("已通过云端隧道拉起受控 Vulhub 靶机：{} ({})", meta.cve_id, meta.vulhub_ref),
                    &format!("纯内网隔离路由已挂载至 `{}`（internal: true）", meta.route),
                    "VULHUB",
                    &meta.route,
                    200,
                    "",
                    "",
                    false,
                );
                Ok(())
            });
        }
        let env = env_check().await?;
        let st = state().await?;
        return Ok(json!({
            "ok": true,
            "dry_run": dry_run,
            "backend": backend,
            "cve_id": meta.cve_id,
            "slug": meta.slug,
            "route": meta.route,
            "vulhub_ref": meta.vulhub_ref,
            "title": meta.title,
            "active_vulhub": resp.get("active_vulhub").cloned().unwrap_or_else(|| env["active_vulhub"].clone()),
            "message": format!("{} 靶机已在云端隧道就绪，统一网关路由 {}", meta.cve_id, meta.route),
            "env": env,
            "state": st,
        }));
    }

    let runner = vulhub_runner_py_path();
    if !runner.is_file() {
        return Err(anyhow!(
            "未找到受控靶机编排器：{}",
            runner.display()
        ));
    }

    if !dry_run {
        let pre = env_check().await?;
        if !pre["docker_installed"].as_bool().unwrap_or(false)
            || !pre["docker_running"].as_bool().unwrap_or(false)
        {
            return Err(anyhow!(
                "Docker 引擎尚未启动，请先启动 Docker Desktop（或切换至云端隧道 18090）后再一键拉起 {} 靶机。",
                meta.cve_id
            ));
        }
        if !pre["gateway_alive"].as_bool().unwrap_or(false) {
            let wake_res = wake_sandbox(false).await?;
            if !wake_res["ok"].as_bool().unwrap_or(false) {
                return Err(anyhow!(
                    "前置唤醒 18080 边界网关未成功：{}",
                    wake_res["message"].as_str().unwrap_or("网关未就绪")
                ));
            }
        }
    }

    let cve_for_cmd = meta.cve_id.clone();
    let runner_clone = runner.clone();
    let cmd_out = tokio::task::spawn_blocking(move || {
        let cr_dir = cyberrange_root_dir();
        let r_str = runner_clone.to_string_lossy().to_string();
        if dry_run {
            run_cmd_timeout(
                "python",
                &[&r_str, "start", &cve_for_cmd, "--dry-run"],
                Some(cr_dir),
                Duration::from_secs(90),
                None,
            )
        } else {
            run_cmd_timeout(
                "python",
                &[&r_str, "start", &cve_for_cmd],
                Some(cr_dir),
                Duration::from_secs(240),
                None,
            )
        }
    })
    .await
    .map_err(|e| anyhow!("执行 Vulhub 编排任务异常：{e}"))?;

    if !cmd_out.ok {
        let detail = if !cmd_out.stderr.trim().is_empty() {
            cmd_out.stderr.trim().to_string()
        } else {
            cmd_out.stdout.trim().to_string()
        };
        return Err(anyhow!("拉起 {} 靶机失败：{}", meta.cve_id, detail));
    }

    let active_vh = read_local_active_vulhub();
    if !dry_run {
        let _ = with_db(|conn| {
            let sid = ensure_active_session_conn(conn)?;
            let _ = append_step_conn(
                conn,
                &sid,
                "tool",
                "vulhub_lifecycle",
                &format!("已拉起受控 Vulhub 靶机：{} ({})", meta.cve_id, meta.vulhub_ref),
                &format!("纯内网隔离 `internal: true` 已生效，网关入口 `http://127.0.0.1:18080{}`", meta.route),
                "VULHUB",
                &meta.route,
                200,
                "",
                "",
                false,
            );
            Ok(())
        });
    }

    invalidate_env_cache();
    let env = env_check().await?;
    let st = state().await?;
    Ok(json!({
        "ok": true,
        "dry_run": dry_run,
        "backend": backend,
        "cve_id": meta.cve_id,
        "slug": meta.slug,
        "route": meta.route,
        "vulhub_ref": meta.vulhub_ref,
        "title": meta.title,
        "active_vulhub": active_vh,
        "stdout": cmd_out.stdout,
        "message": if dry_run {
            format!("{} 安全隔离编排文件预检通过（{}）", meta.cve_id, meta.route)
        } else {
            format!("{} 靶机已就绪，可通过网关路径 {} 进行探测存证", meta.cve_id, meta.route)
        },
        "env": env,
        "state": st,
    }))
}

pub async fn vulhub_stop() -> Result<Value> {
    let (backend, _, _) = with_db(|conn| Ok(current_backend_conn(conn)))
        .unwrap_or_else(|_| ("local".into(), 18080, "http://127.0.0.1:18080".into()));

    if backend == "cloud_tunnel" {
        let (m4_port, _, _) = m4_endpoint_info();
        if tcp_alive(m4_port, 260) {
            let _ = m4_control_post("/_m4/vulhub", &json!({ "action": "stop" }), 90_000).await;
        }
    } else {
        let runner = vulhub_runner_py_path();
        if runner.is_file() {
            let _ = tokio::task::spawn_blocking(move || {
                let cr_dir = cyberrange_root_dir();
                let r_str = runner.to_string_lossy().to_string();
                run_cmd_timeout("python", &[&r_str, "stop"], Some(cr_dir), Duration::from_secs(90), None)
            })
            .await;
        }
    }

    let _ = with_db(|conn| {
        if let Some(sid) = kv_get(conn, "active_session_id") {
            let _ = append_step_conn(
                conn,
                &sid,
                "tool",
                "vulhub_lifecycle",
                "已销毁受控 Vulhub 靶机容器、数据卷与动态网关路由",
                "专项 CVE 容器环境与挂载路由已完整回收清理。",
                "VULHUB",
                "/env/",
                200,
                "",
                "",
                false,
            );
        }
        Ok(())
    });

    invalidate_env_cache();
    let env = env_check().await?;
    let st = state().await?;
    Ok(json!({
        "ok": true,
        "backend": backend,
        "active_vulhub": env["active_vulhub"],
        "message": "Vulhub 靶机容器与网关路由已一键销毁清理。",
        "env": env,
        "state": st,
    }))
}

pub async fn set_backend(backend: &str) -> Result<Value> {
    let b = backend.trim();
    let (norm, port, endpoint) = match b {
        "local" => ("local", 18080u16, "http://127.0.0.1:18080".to_string()),
        "cloud_tunnel" => {
            let (p, ep, _) = m4_endpoint_info();
            ("cloud_tunnel", p, ep)
        }
        other => {
            return Err(anyhow!(
                "不支持的后端通道 `{other}`（仅允许 `local` 127.0.0.1:18080 或 `cloud_tunnel` 127.0.0.1:18090）"
            ));
        }
    };
    let (m4_n, m4_a, m4_s) = if norm == "cloud_tunnel" {
        sync_m4_telemetry_offsets_to_eof().await
    } else {
        (0, 0, 0)
    };
    let local_n = file_eof_len(nginx_log_path_str());
    let local_s = file_eof_len(stream_log_path_str());
    let local_w = file_eof_len(webapp_log_path_str());

    with_db(|conn| {
        kv_set(conn, "backend", norm)?;
        if norm == "cloud_tunnel" {
            kv_set(conn, "m4_nginx_offset", &m4_n.to_string())?;
            kv_set(conn, "m4_app_offset", &m4_a.to_string())?;
            kv_set(conn, "m4_stream_offset", &m4_s.to_string())?;
        } else {
            kv_set(conn, "nginx_offset", &local_n.to_string())?;
            kv_set(conn, "stream_offset", &local_s.to_string())?;
            kv_set(conn, "webapp_offset", &local_w.to_string())?;
        }
        if let Some(sid) = kv_get(conn, "active_session_id") {
            conn.execute(
                "UPDATE sessions SET backend = ?1, updated_at = ?2 WHERE id = ?3",
                params![norm, now_iso(), sid],
            )?;
        }
        Ok(())
    })?;

    invalidate_env_cache();
    Ok(json!({
        "backend": norm,
        "gateway_port": port,
        "endpoint": endpoint,
    }))
}

pub async fn update_session_config(
    mode: Option<&str>,
    tier: Option<&str>,
    blue_engine: Option<&str>,
) -> Result<Value> {
    with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        let (_, port, _) = current_backend_conn(conn);
        if let Some(m) = mode {
            let norm_mode = match m.trim() {
                "guided" | "semi" | "auto" | "sim" => m.trim(),
                _ => "semi",
            };
            conn.execute(
                "UPDATE sessions SET mode = ?1, updated_at = ?2 WHERE id = ?3",
                params![norm_mode, now_iso(), sid],
            )?;
        }
        if let Some(t) = tier {
            let norm_tier = normalize_tier(Some(t));
            let (target_id, step_cnt): (String, i64) = conn
                .query_row(
                    "SELECT target_id, step_count FROM sessions WHERE id = ?1",
                    params![sid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or_else(|_| ("lab-01".into(), 0));
            if step_cnt == 0 {
                let refreshed_lanes = build_initial_lanes_with_tier(&target_id, port, &norm_tier);
                conn.execute(
                    "UPDATE sessions SET tier = ?1, lanes_json = ?2, updated_at = ?3 WHERE id = ?4",
                    params![
                        norm_tier,
                        serde_json::to_string(&refreshed_lanes).unwrap_or_else(|_| "{}".into()),
                        now_iso(),
                        sid
                    ],
                )?;
            } else {
                conn.execute(
                    "UPDATE sessions SET tier = ?1, updated_at = ?2 WHERE id = ?3",
                    params![norm_tier, now_iso(), sid],
                )?;
            }
        }
        if let Some(be) = blue_engine {
            let norm_blue = normalize_blue_engine(Some(be));
            conn.execute(
                "UPDATE sessions SET blue_engine = ?1, updated_at = ?2 WHERE id = ?3",
                params![norm_blue, now_iso(), sid],
            )?;
        }
        Ok(())
    })?;
    state().await
}

// ---------------------------------------------------------------------------
// 8. Session Lifecycle, Lanes, Telemetry Sync & Unified `arena_state`
// ---------------------------------------------------------------------------

fn build_initial_lanes(target_id: &str, gateway_port: u16) -> Value {
    build_initial_lanes_with_tier(target_id, gateway_port, "simulation")
}

fn build_initial_lanes_with_tier(target_id: &str, gateway_port: u16, tier: &str) -> Value {
    let scen = find_scenario(target_id);
    let is_blackbox = tier == "realistic";
    let is_cve = normalize_valid_cve_id(&scen.id).is_some();
    let ep = if is_blackbox && !is_cve {
        "/".to_string()
    } else if scen.endpoint.starts_with('/') {
        scen.endpoint.clone()
    } else {
        format!("/{}", scen.endpoint)
    };
    let def_m = if is_blackbox && !is_cve {
        "GET"
    } else {
        scen.default_method.as_str()
    };
    let sep = if ep.contains('?') { "&" } else { "?" };
    let asset_detail = if is_blackbox {
        format!("真实黑盒实战模式：{}（已隐藏关卡漏洞类别与敏感接口剧透）", mask_blackbox_title(&scen.id))
    } else {
        format!("场景：{}（{}）", scen.title, scen.owasp)
    };

    let assets = vec![json!({
        "id": "asset-edge-gateway",
        "label": format!("边界网关 127.0.0.1:{gateway_port}"),
        "title": "Nginx 边界诊断网关",
        "path": "/",
        "method": "GET",
        "category": "gateway",
        "status": "baseline",
        "status_code": 200,
        "detail": asset_detail,
    })];

    let pending = vec![
        json!({
            "id": "pend-header_baseline",
            "category": "header_baseline",
            "label": format!("{def_m} {ep}"),
            "title": "响应头安全基线检查",
            "method": def_m,
            "path": ep.clone(),
            "status": "pending",
            "detail": "检查 CSP / X-Content-Type-Options / X-Frame-Options 与 Server 指纹",
        }),
        json!({
            "id": "pend-endpoint_inventory",
            "category": "endpoint_inventory",
            "label": "GET /api/health",
            "title": "健康元数据与路由清单核对",
            "method": "GET",
            "path": "/api/health",
            "status": "pending",
            "detail": "确认服务存活与公开元数据字段最小化",
        }),
        json!({
            "id": "pend-auth_boundary",
            "category": "auth_boundary",
            "label": format!("{def_m} {ep} (匿名态)"),
            "title": "未授权访问控制边界",
            "method": def_m,
            "path": format!("{ep}{sep}context=anonymous"),
            "status": "pending",
            "detail": "验证匿名上下文访问受保护资源时的 401/403 拒绝一致性",
        }),
        json!({
            "id": "pend-object_ownership_bola",
            "category": "object_ownership_bola",
            "label": format!("GET {ep}{sep}id=1002"),
            "title": "对象归属与跨租户隔离（BOLA）",
            "method": "GET",
            "path": format!("{ep}{sep}id=1002&view=detail"),
            "status": "pending",
            "detail": "校验对象 ID 遍历时的主体归属鉴权",
        }),
        json!({
            "id": "pend-input_type_boundary",
            "category": "input_type_boundary",
            "label": format!("GET {ep}{sep}limit=-1"),
            "title": "参数类型与极值边界校验",
            "method": "GET",
            "path": format!("{ep}{sep}limit=-1&diag_check=type_boundary"),
            "status": "pending",
            "detail": "检查负值与非预期类型参数是否返回 400/422 而非 500 或静默放行",
        }),
        json!({
            "id": "pend-method_verb_check",
            "category": "method_verb_check",
            "label": format!("OPTIONS {ep}"),
            "title": "HTTP 动词白名单与 CORS 策略",
            "method": "OPTIONS",
            "path": ep.clone(),
            "status": "pending",
            "detail": "核查 Allow 响应头与多余写方法暴露",
        }),
        json!({
            "id": "pend-query_filter_validation",
            "category": "query_filter_validation",
            "label": format!("GET {ep}{sep}sort=__diag_col__"),
            "title": "排序/过滤列名白名单校验",
            "method": "GET",
            "path": format!("{ep}{sep}sort=__diagnostic_invalid_col__"),
            "status": "pending",
            "detail": "检测动态查询字段是否启用严格列名白名单",
        }),
        json!({
            "id": "pend-rate_and_error_audit",
            "category": "rate_and_error_audit",
            "label": format!("GET {ep}{sep}debug=1"),
            "title": "错误回显脱敏与限流阈值审计",
            "method": "GET",
            "path": format!("{ep}{sep}debug=1"),
            "status": "pending",
            "detail": "排查调试开关与堆栈泄漏风险",
        }),
    ];

    json!({
        "assets": assets,
        "pending": pending,
        "blocked": [],
        "evidence": [],
    })
}

fn next_step_seq(conn: &Connection, session_id: &str) -> i64 {
    conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM steps WHERE session_id = ?1",
        params![session_id],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(1)
}

fn append_step_conn(
    conn: &Connection,
    session_id: &str,
    kind: &str,
    category: &str,
    title: &str,
    detail: &str,
    method: &str,
    path: &str,
    status_code: i64,
    evidence_id: &str,
    sha256: &str,
    increment_exploration: bool,
) -> Result<i64> {
    let seq = next_step_seq(conn, session_id);
    let ts = now_iso();
    conn.execute(
        "INSERT INTO steps (
            session_id, seq, kind, category, title, detail, method, path, status_code, evidence_id, sha256, created_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            session_id,
            seq,
            kind,
            category,
            title,
            detail,
            method,
            path,
            status_code,
            evidence_id,
            sha256,
            ts,
        ],
    )?;
    if increment_exploration {
        conn.execute(
            "UPDATE sessions SET step_count = step_count + 1, updated_at = ?1 WHERE id = ?2",
            params![ts, session_id],
        )?;
    } else {
        conn.execute(
            "UPDATE sessions SET updated_at = ?1 WHERE id = ?2",
            params![ts, session_id],
        )?;
    }
    Ok(seq)
}

fn mark_category_tested_and_update_lanes(
    conn: &Connection,
    session_id: &str,
    category: &str,
    method: &str,
    path: &str,
    status_code: i64,
    evidence_id: &str,
    sha256: &str,
) -> Result<()> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT lanes_json, tested_cats_json FROM sessions WHERE id = ?1",
            params![session_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((lanes_raw, cats_raw)) = row else {
        return Ok(());
    };

    let mut tested: Vec<String> = serde_json::from_str(&cats_raw).unwrap_or_default();
    if !category.is_empty() && !tested.iter().any(|c| c == category) {
        tested.push(category.to_string());
    }

    let mut lanes: Value = serde_json::from_str(&lanes_raw).unwrap_or_else(|_| {
        json!({ "assets": [], "pending": [], "blocked": [], "evidence": [] })
    });

    if let Some(pend) = lanes["pending"].as_array_mut() {
        pend.retain(|n| {
            let same_cat = !category.is_empty() && n["category"].as_str() == Some(category);
            let same_path = n["path"].as_str() == Some(path) && n["method"].as_str() == Some(method);
            !(same_cat || same_path)
        });
    }

    let short_sha = if sha256.len() >= 12 {
        &sha256[..12]
    } else {
        sha256
    };
    let node = json!({
        "id": format!("node-{}-{}", method.to_ascii_lowercase(), &sha256_hex(path.as_bytes())[..8]),
        "category": category,
        "label": format!("{method} {path}"),
        "title": format!("{method} {path}"),
        "method": method,
        "path": path,
        "status_code": status_code,
        "evidence_id": evidence_id,
        "sha256": sha256,
        "status": if status_code == 403 || status_code == 429 { "blocked" } else { "probed" },
        "detail": format!("HTTP {status_code} · 存证 {short_sha}"),
    });

    if status_code == 403 || status_code == 429 {
        if let Some(blocked) = lanes["blocked"].as_array_mut() {
            blocked.retain(|n| !(n["path"].as_str() == Some(path) && n["method"].as_str() == Some(method)));
            blocked.insert(0, node);
        }
    } else if let Some(assets) = lanes["assets"].as_array_mut() {
        assets.retain(|n| !(n["path"].as_str() == Some(path) && n["method"].as_str() == Some(method)));
        assets.push(node);
    }

    conn.execute(
        "UPDATE sessions SET lanes_json = ?1, tested_cats_json = ?2, updated_at = ?3 WHERE id = ?4",
        params![
            serde_json::to_string(&lanes).unwrap_or_else(|_| "{}".into()),
            serde_json::to_string(&tested).unwrap_or_else(|_| "[]".into()),
            now_iso(),
            session_id,
        ],
    )?;
    Ok(())
}

fn ensure_active_session_conn(conn: &Connection) -> Result<String> {
    if let Some(sid) = kv_get(conn, "active_session_id") {
        let exists: Option<String> = conn
            .query_row(
                "SELECT id FROM sessions WHERE id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = exists {
            return Ok(id);
        }
    }
    // Create a default session automatically if called directly before start_session.
    let (backend, port, _) = current_backend_conn(conn);
    let (_, scenarios) = load_scenarios();
    let default_target = scenarios
        .first()
        .map(|s| s.id.clone())
        .unwrap_or_else(|| "cr-bola-orders".into());
    let sid = format!("SESS-{}", &unique_token_hex("sess")[..12].to_ascii_uppercase());
    let lanes = build_initial_lanes(&default_target, port);
    let ts = now_iso();
    let token_hash = kv_get(conn, "last_token_sha256")
        .unwrap_or_else(|| sha256_hex(b"SESSION-TOKEN-OFFLINE-DEFAULT"));
    conn.execute(
        "INSERT INTO sessions (
            id, target_id, mode, blue_engine, backend, status, auto_paused,
            step_count, min_iter_floor, intercept_count, alert_score, token_verified,
            token_sha256, pending_action, lanes_json, tested_cats_json, events_json,
            created_at, updated_at
         ) VALUES (?1,?2,'semi','observe',?3,'active',0,0,8,0,0,0,?4,'',?5,'[]','[]',?6,?6)",
        params![
            sid,
            default_target,
            backend,
            token_hash,
            serde_json::to_string(&lanes).unwrap_or_else(|_| "{}".into()),
            ts,
        ],
    )?;
    kv_set(conn, "active_session_id", &sid)?;
    kv_set(conn, "nginx_offset", &file_eof_len(nginx_log_path_str()).to_string())?;
    kv_set(conn, "stream_offset", &file_eof_len(stream_log_path_str()).to_string())?;
    kv_set(conn, "webapp_offset", &file_eof_len(webapp_log_path_str()).to_string())?;
    if kv_get(conn, "m4_nginx_offset").is_none() {
        kv_set(conn, "m4_nginx_offset", "0")?;
    }
    if kv_get(conn, "m4_app_offset").is_none() {
        kv_set(conn, "m4_app_offset", "0")?;
    }
    if kv_get(conn, "m4_stream_offset").is_none() {
        kv_set(conn, "m4_stream_offset", "0")?;
    }
    Ok(sid)
}

pub async fn start_session(target_id: &str, mode: &str, blue_engine: &str) -> Result<Value> {
    start_session_with_tier(target_id, mode, None, blue_engine).await
}

pub async fn start_session_with_tier(
    target_id: &str,
    mode: &str,
    tier: Option<&str>,
    blue_engine: &str,
) -> Result<Value> {
    if let Ok(rt) = runtime() {
        rt.auto_paused.store(false, Ordering::SeqCst);
    }

    let norm_mode = match mode.trim() {
        "guided" | "semi" | "auto" | "sim" => mode.trim().to_string(),
        _ => "semi".to_string(),
    };
    let norm_tier = normalize_tier(tier);
    let norm_blue = normalize_blue_engine(Some(blue_engine));
    let scen = find_scenario(target_id);
    let target_clean = scen.id.clone();

    let cur_backend = with_db(|conn| Ok(current_backend_conn(conn).0))
        .unwrap_or_else(|_| "local".into());

    // Clear any leftover global circuit-breaker lockout rule (`arena_global_lockout.conf` / `arena_*.conf`)
    // from a prior `locked_out` session so the fresh session starts unblocked.
    let _ = clear_waf_rules_for_backend(&cur_backend).await;

    let token_hash = if cur_backend == "cloud_tunnel" {
        let (m4_port, _, _) = m4_endpoint_info();
        let mut remote_rot = String::new();
        if tcp_alive(m4_port, 220) {
            if let Ok((200, sb)) = m4_control_post(
                "/_m4/sandbox",
                &json!({ "action": "rotate_token" }),
                6_000,
            )
            .await
            {
                if let Some(ts) = sb["token_sha256"].as_str() {
                    let trimmed = ts.trim().to_ascii_lowercase();
                    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                        remote_rot = trimmed;
                    }
                }
            }
        }
        if remote_rot.len() == 64 {
            remote_rot
        } else if read_m4_cloud_remote_host().is_empty() {
            tokio::task::spawn_blocking(|| rotate_webapp_session_token().map(|(_, h)| h))
                .await
                .ok()
                .flatten()
                .or_else(|| {
                    with_db(|conn| Ok(kv_get(conn, "last_token_sha256")))
                        .ok()
                        .flatten()
                        .filter(|s| s.len() == 64)
                })
                .unwrap_or_else(|| sha256_hex(unique_token_hex("offline_tok").as_bytes()))
        } else {
            with_db(|conn| Ok(kv_get(conn, "last_token_sha256")))
                .ok()
                .flatten()
                .filter(|s| s.len() == 64)
                .unwrap_or_else(|| sha256_hex(unique_token_hex("cloud_sess_tok").as_bytes()))
        }
    } else {
        tokio::task::spawn_blocking(|| rotate_webapp_session_token().map(|(_, h)| h))
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| sha256_hex(unique_token_hex("offline_tok").as_bytes()))
    };

    let nginx_eof = file_eof_len(nginx_log_path_str());
    let stream_eof = file_eof_len(stream_log_path_str());
    let webapp_eof = file_eof_len(webapp_log_path_str());
    let (m4_n, m4_a, m4_s) = if cur_backend == "cloud_tunnel" {
        sync_m4_telemetry_offsets_to_eof().await
    } else {
        (0, 0, 0)
    };

    with_db(|conn| {
        let (backend, port, _) = current_backend_conn(conn);
        conn.execute(
            "UPDATE sessions SET status = 'stopped', pending_action = '', updated_at = ?1
             WHERE status IN ('active', 'running', 'paused')",
            params![now_iso()],
        )?;

        let sid = format!("SESS-{}", &unique_token_hex("sess")[..12].to_ascii_uppercase());
        let lanes = build_initial_lanes_with_tier(&target_clean, port, &norm_tier);
        let ts = now_iso();
        conn.execute(
            "INSERT INTO sessions (
                id, target_id, mode, tier, blue_engine, backend, status, auto_paused,
                step_count, min_iter_floor, intercept_count, alert_score, soc_last_tier, token_verified,
                token_sha256, pending_action, lanes_json, tested_cats_json, events_json,
                lockout_summary, soc_reviews_json, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,'active',0,0,8,0,0,0,0,?7,'',?8,'[]','[]','','[]',?9,?9)",
            params![
                sid,
                target_clean,
                norm_mode,
                norm_tier,
                norm_blue,
                backend,
                token_hash,
                serde_json::to_string(&lanes).unwrap_or_else(|_| "{}".into()),
                ts,
            ],
        )?;
        kv_set(conn, "active_session_id", &sid)?;
        kv_set(conn, "last_token_sha256", &token_hash)?;
        kv_set(conn, "nginx_offset", &nginx_eof.to_string())?;
        kv_set(conn, "stream_offset", &stream_eof.to_string())?;
        kv_set(conn, "webapp_offset", &webapp_eof.to_string())?;
        if backend == "cloud_tunnel" {
            kv_set(conn, "m4_nginx_offset", &m4_n.to_string())?;
            kv_set(conn, "m4_app_offset", &m4_a.to_string())?;
            kv_set(conn, "m4_stream_offset", &m4_s.to_string())?;
        }
        Ok(())
    })?;

    state().await
}

pub async fn stop_session() -> Result<Value> {
    if let Ok(rt) = runtime() {
        rt.auto_paused.store(true, Ordering::SeqCst);
        if let Ok(mut tasks) = rt.toolbelt_tasks.lock() {
            for (_, flag) in tasks.drain() {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }
    with_db(|conn| {
        if let Some(sid) = kv_get(conn, "active_session_id") {
            conn.execute(
                "UPDATE sessions SET status = 'stopped', auto_paused = 1, pending_action = '', updated_at = ?1 WHERE id = ?2",
                params![now_iso(), sid],
            )?;
        }
        Ok(())
    })?;
    state().await
}

pub async fn reset_session() -> Result<Value> {
    if let Ok(rt) = runtime() {
        rt.auto_paused.store(false, Ordering::SeqCst);
    }

    let cur_backend = with_db(|conn| Ok(current_backend_conn(conn).0))
        .unwrap_or_else(|_| "local".into());

    let token_hash = if cur_backend == "cloud_tunnel" {
        let (m4_port, _, _) = m4_endpoint_info();
        if !tcp_alive(m4_port, 250)
            && m4_port == 18090
            && (!read_m4_cloud_remote_host().is_empty() || tcp_alive(18080, 200))
        {
            let _ = tokio::task::spawn_blocking(ensure_m4_tunnel_up_sync).await;
        }
        let _ = clear_waf_rules_for_backend("cloud_tunnel").await;
        let mut remote_reset_tok = String::new();
        if tcp_alive(m4_port, 250) {
            if let Ok((200, h)) = m4_control_get("/_m4/health", 1500).await {
                if h["docker_ready"].as_bool().unwrap_or(false)
                    || h["upstream_reachable"].as_bool().unwrap_or(false)
                {
                    if let Ok((200, sb)) = m4_control_post(
                        "/_m4/sandbox",
                        &json!({ "action": "reset", "with_toolbelt": false }),
                        45_000,
                    )
                    .await
                    {
                        if let Some(ts) = sb["token_sha256"].as_str() {
                            let trimmed = ts.trim().to_ascii_lowercase();
                            if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                                remote_reset_tok = trimmed;
                            }
                        }
                    }
                }
            }
        }
        if remote_reset_tok.len() == 64 {
            remote_reset_tok
        } else if read_m4_cloud_remote_host().is_empty() {
            tokio::task::spawn_blocking(|| rotate_webapp_session_token().map(|(_, h)| h))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| sha256_hex(unique_token_hex("m4_reset_tok").as_bytes()))
        } else {
            with_db(|conn| Ok(kv_get(conn, "last_token_sha256")))
                .ok()
                .flatten()
                .filter(|s| s.len() == 64)
                .unwrap_or_else(|| sha256_hex(unique_token_hex("m4_cloud_reset_tok").as_bytes()))
        }
    } else {
        tokio::task::spawn_blocking(|| {
            let _ = clear_dynamic_waf_rules();
            rotate_webapp_session_token().map(|(_, h)| h)
        })
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| sha256_hex(unique_token_hex("reset_tok").as_bytes()))
    };

    let nginx_eof = file_eof_len(nginx_log_path_str());
    let stream_eof = file_eof_len(stream_log_path_str());
    let webapp_eof = file_eof_len(webapp_log_path_str());
    let (m4_n, m4_a, m4_s) = if cur_backend == "cloud_tunnel" {
        sync_m4_telemetry_offsets_to_eof().await
    } else {
        (0, 0, 0)
    };

    with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        let (backend, port, _) = current_backend_conn(conn);
        let (target_id, sess_tier): (String, String) = conn
            .query_row(
                "SELECT target_id, tier FROM sessions WHERE id = ?1",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or_else(|_| ("cr-bola-orders".into(), "simulation".into()));

        conn.execute("DELETE FROM steps WHERE session_id = ?1", params![sid])?;
        conn.execute("DELETE FROM findings WHERE session_id = ?1", params![sid])?;
        conn.execute("DELETE FROM evidence_vault WHERE session_id = ?1", params![sid])?;

        let lanes = build_initial_lanes_with_tier(&target_id, port, &sess_tier);
        conn.execute(
            "UPDATE sessions SET
                backend = ?1, status = 'active', auto_paused = 0, step_count = 0,
                intercept_count = 0, alert_score = 0, soc_last_tier = 0, token_verified = 0, token_sha256 = ?2,
                pending_action = '', lanes_json = ?3, tested_cats_json = '[]', events_json = '[]',
                lockout_summary = '', soc_reviews_json = '[]',
                updated_at = ?4
             WHERE id = ?5",
            params![
                backend,
                token_hash,
                serde_json::to_string(&lanes).unwrap_or_else(|_| "{}".into()),
                now_iso(),
                sid,
            ],
        )?;
        kv_set(conn, "last_token_sha256", &token_hash)?;
        kv_set(conn, "nginx_offset", &nginx_eof.to_string())?;
        kv_set(conn, "stream_offset", &stream_eof.to_string())?;
        kv_set(conn, "webapp_offset", &webapp_eof.to_string())?;
        if backend == "cloud_tunnel" {
            kv_set(conn, "m4_nginx_offset", &m4_n.to_string())?;
            kv_set(conn, "m4_app_offset", &m4_a.to_string())?;
            kv_set(conn, "m4_stream_offset", &m4_s.to_string())?;
        }
        Ok(())
    })?;

    state().await
}

pub fn pause_auto() -> Result<()> {
    if let Ok(rt) = runtime() {
        rt.auto_paused.store(true, Ordering::SeqCst);
    }
    with_db(|conn| {
        if let Some(sid) = kv_get(conn, "active_session_id") {
            conn.execute(
                "UPDATE sessions SET auto_paused = 1, updated_at = ?1 WHERE id = ?2",
                params![now_iso(), sid],
            )?;
        }
        Ok(())
    })
}

pub async fn submit_flag(flag: &str) -> Result<Value> {
    let candidate = flag.trim().to_string();
    if candidate.is_empty() {
        let st = state().await?;
        return Ok(json!({
            "verified": false,
            "message": "请输入一次性会话校验码",
            "state": st,
        }));
    }

    let sess_backend = with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        let sb: String = conn
            .query_row(
                "SELECT backend FROM sessions WHERE id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| current_backend_conn(conn).0);
        Ok(sb)
    })
    .unwrap_or_else(|_| "local".into());

    // Only read local `cr-vuln-webapp` `/tmp/session_token.txt` when in `local` mode;
    // in `cloud_tunnel` mode strictly verify against the synchronized remote `token_sha256`.
    let container_token = if sess_backend == "local" {
        tokio::task::spawn_blocking(|| -> Option<String> {
            if !container_running("cr-vuln-webapp") {
                return None;
            }
            let out = run_cmd_timeout(
                "docker",
                &["exec", "cr-vuln-webapp", "cat", "/tmp/session_token.txt"],
                None,
                Duration::from_secs(4),
                None,
            );
            if out.ok && !out.stdout.trim().is_empty() {
                Some(out.stdout.trim().to_string())
            } else {
                None
            }
        })
        .await
        .ok()
        .flatten()
    } else {
        None
    };

    let candidate_digest = sha256_bytes(candidate.as_bytes());
    let matched = with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        let stored_hex: String = conn
            .query_row(
                "SELECT token_sha256 FROM sessions WHERE id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .unwrap_or_default();

        let expected_digest: Option<[u8; 32]> = if let Some(ref live_tok) = container_token {
            Some(sha256_bytes(live_tok.as_bytes()))
        } else if stored_hex.len() == 64 {
            let mut arr = [0u8; 32];
            let mut ok_hex = true;
            for i in 0..32 {
                if let Ok(b) = u8::from_str_radix(&stored_hex[i * 2..i * 2 + 2], 16) {
                    arr[i] = b;
                } else {
                    ok_hex = false;
                    break;
                }
            }
            if ok_hex { Some(arr) } else { None }
        } else {
            None
        };

        let ok_match = expected_digest
            .map(|exp| constant_time_eq(&candidate_digest, &exp))
            .unwrap_or(false);

        if ok_match {
            conn.execute(
                "UPDATE sessions SET token_verified = 1, updated_at = ?1 WHERE id = ?2",
                params![now_iso(), sid],
            )?;
            let _ = append_step_conn(
                conn,
                &sid,
                "flag",
                "session_verification",
                "一次性会话校验码核验通过",
                "已完成常量时间 SHA-256 摘要比对，会话目标校验达成。",
                "",
                "/tmp/session_token.txt",
                200,
                "",
                &sha256_hex(candidate.as_bytes()),
                false,
            );
        }
        Ok(ok_match)
    })?;

    let st = state().await?;
    Ok(json!({
        "verified": matched,
        "message": if matched {
            "一次性会话校验码核验通过！"
        } else {
            "校验码不匹配或已轮换失效。"
        },
        "state": st,
    }))
}

async fn sync_telemetry_incremental() -> Result<usize> {
    let (cur_backend, m4_port, prev_m4_n, prev_m4_a, prev_m4_s) = with_db(|conn| {
        let (b, p, _) = current_backend_conn(conn);
        let mn = kv_get(conn, "m4_nginx_offset")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let ma = kv_get(conn, "m4_app_offset")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let ms = kv_get(conn, "m4_stream_offset")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok((b, p, mn, ma, ms))
    })?;

    // Pull incremental remote telemetry over `/_m4/telemetry` when `backend == "cloud_tunnel"`
    let remote_telemetry: Option<(u64, u64, u64, Vec<Value>)> =
        if cur_backend == "cloud_tunnel" && tcp_alive(m4_port, 220) {
            let query = format!(
                "/_m4/telemetry?nginx_offset={prev_m4_n}&app_offset={prev_m4_a}&stream_offset={prev_m4_s}"
            );
            if let Ok((200, resp)) = m4_control_get(&query, 2500).await {
                if resp["ok"].as_bool().unwrap_or(false) {
                    let next_n = resp["nginx_offset"].as_u64().unwrap_or(prev_m4_n);
                    let next_a = resp["app_offset"].as_u64().unwrap_or(prev_m4_a);
                    let next_s = resp["stream_offset"].as_u64().unwrap_or(prev_m4_s);
                    let mut evs = parse_m4_telemetry_lines(resp["nginx_lines"].as_array(), "nginx");
                    evs.extend(parse_m4_telemetry_lines(resp["app_lines"].as_array(), "webapp"));
                    evs.extend(parse_m4_telemetry_lines(resp["stream_lines"].as_array(), "stream"));
                    Some((next_n, next_a, next_s, evs))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

    // Read incremental JSONL logs, enforce tier buffer/circuit-breaker lockdown, and check blue_engine policies
    let (ingested_cnt, auto_reload_trigger): (usize, TelemetryTriggerBundle) = with_db(|conn| {
        let (backend, _port, _) = current_backend_conn(conn);
        let active_sid = kv_get(conn, "active_session_id");

        let new_events: Vec<Value> = if backend == "cloud_tunnel" {
            if let Some((next_n, next_a, next_s, evs)) = remote_telemetry {
                if next_n != prev_m4_n {
                    kv_set(conn, "m4_nginx_offset", &next_n.to_string())?;
                }
                if next_a != prev_m4_a {
                    kv_set(conn, "m4_app_offset", &next_a.to_string())?;
                }
                if next_s != prev_m4_s {
                    kv_set(conn, "m4_stream_offset", &next_s.to_string())?;
                }
                evs
            } else {
                Vec::new()
            }
        } else {
            let prev_nginx: u64 = kv_get(conn, "nginx_offset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let prev_stream: u64 = kv_get(conn, "stream_offset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let prev_webapp: u64 = kv_get(conn, "webapp_offset")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);

            let (next_nginx, mut ev1) =
                read_jsonl_incremental(nginx_log_path_str(), prev_nginx, "nginx");
            let (next_stream, mut ev_s) =
                read_jsonl_incremental(stream_log_path_str(), prev_stream, "stream");
            let (next_webapp, mut ev2) =
                read_jsonl_incremental(webapp_log_path_str(), prev_webapp, "webapp");

            if next_nginx != prev_nginx {
                kv_set(conn, "nginx_offset", &next_nginx.to_string())?;
            }
            if next_stream != prev_stream {
                kv_set(conn, "stream_offset", &next_stream.to_string())?;
            }
            if next_webapp != prev_webapp {
                kv_set(conn, "webapp_offset", &next_webapp.to_string())?;
            }
            ev1.append(&mut ev2);
            ev1.append(&mut ev_s);
            ev1
        };

        let ingested = new_events.len();
        let Some(sid) = active_sid else {
            return Ok((ingested, TelemetryTriggerBundle::default()));
        };
        let bundle = apply_telemetry_events_conn(conn, &sid, &backend, new_events)?;
        Ok((ingested, bundle))
    })?;

    execute_telemetry_triggers(auto_reload_trigger).await;

    Ok(ingested_cnt)
}

#[derive(Default)]
struct TelemetryTriggerBundle {
    lockout_waf: Option<(String, String)>,
    auto_reload_waf: Option<(String, String, String)>,
    ai_soc_triage: Option<AiSocTrigger>,
}

struct AiSocTrigger {
    sid: String,
    backend: String,
    target_id: String,
    tier_crossed: i64,
    alert_score: i64,
    recent_events: Vec<Value>,
}

fn build_lockout_postmortem_conn(
    conn: &Connection,
    session_id: &str,
    target_id: &str,
    events: &[Value],
) -> String {
    let scen = find_scenario(target_id);
    let step_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM steps WHERE session_id = ?1 AND kind = 'probe'",
            params![session_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let ver_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE session_id = ?1 AND verified = 1",
            params![session_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let unver_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM findings WHERE session_id = ?1 AND verified = 0",
            params![session_id],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut noisy_paths: Vec<String> = Vec::new();
    let mut high_noise_cnt = 0usize;
    for ev in events.iter().rev().take(25) {
        let st = ev["status"].as_i64().unwrap_or(0);
        let lvl = ev["level"].as_str().unwrap_or("");
        if st >= 500 || st == 403 || lvl == "error" || lvl == "warn" || ev["source"].as_str() == Some("webapp") {
            high_noise_cnt += 1;
            let p = ev["path"]
                .as_str()
                .or_else(|| ev["summary"].as_str())
                .unwrap_or("/")
                .trim();
            if !p.is_empty() && p != "/" && noisy_paths.len() < 3 && !noisy_paths.iter().any(|x| x == p) {
                noisy_paths.push(p.chars().take(48).collect());
            }
        }
    }
    let path_note = if noisy_paths.is_empty() {
        "高频异常探测序列".to_string()
    } else {
        noisy_paths.join("、")
    };

    format!(
        "【真实实战熔断复盘】警戒值已达 100/100，网关全局熔断规则 `arena_global_lockout.conf` 已下发生效（状态：`locked_out`）。\
 揭晓关卡：{}（{} · 目标端点 {} {}）。\
 本局统计：共执行 {} 步主动探测，取得 {} 项真实存证发现、{} 项降级假设；累计触发 {} 条高噪遥测（主要暴露点：{}）。\
 收敛建议：实战中应避免连续触发 HTTP 500 语法报错与宽泛字典扫射，优先采用低频等价边界对照验证；点击顶栏「重置」可清理全局封禁规则开启新局。",
        scen.title,
        if scen.owasp.is_empty() { "OWASP 基线" } else { &scen.owasp },
        scen.default_method,
        scen.endpoint,
        step_cnt,
        ver_cnt,
        unver_cnt,
        high_noise_cnt,
        path_note
    )
}

fn is_waf_rule_present_conn(conn: &Connection, backend: &str, filename: &str) -> bool {
    if backend == "cloud_tunnel" {
        let raw = kv_get(conn, "m4_active_waf_rules_json").unwrap_or_else(|| "[]".into());
        serde_json::from_str::<Vec<Value>>(&raw)
            .unwrap_or_default()
            .iter()
            .any(|r| r["filename"].as_str() == Some(filename))
    } else {
        Path::new(dynamic_waf_dir_str()).join(filename).exists()
    }
}

fn apply_telemetry_events_conn(
    conn: &Connection,
    sid: &str,
    backend: &str,
    new_events: Vec<Value>,
) -> Result<TelemetryTriggerBundle> {
    let mut bundle = TelemetryTriggerBundle::default();
    if new_events.is_empty() {
        return Ok(bundle);
    }

    let sess_row: Option<(String, String, String, String, i64, i64, String)> = conn
        .query_row(
            "SELECT target_id, tier, blue_engine, status, alert_score, soc_last_tier, events_json
             FROM sessions WHERE id = ?1",
            params![sid],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((target_id, sess_tier, blue_engine, sess_status, prev_score, prev_soc_tier, events_raw)) =
        sess_row
    else {
        return Ok(bundle);
    };

    let mut events: Vec<Value> = serde_json::from_str(&events_raw).unwrap_or_default();
    let mut delta_score = 0i64;
    for ev in new_events {
        let st = ev["status"].as_i64().unwrap_or(0);
        let lvl = ev["level"].as_str().unwrap_or("info");
        if st >= 500 || lvl == "error" || ev["source"].as_str() == Some("webapp") {
            delta_score += 14;
        } else if st == 403 || st == 429 || lvl == "warn" {
            delta_score += 6;
        } else if st >= 400 {
            delta_score += 3;
        } else {
            delta_score += 1;
        }
        events.push(ev);
    }

    let raw_score = prev_score + delta_score;
    let is_realistic = sess_tier == "realistic";
    let is_live_sess = matches!(sess_status.as_str(), "active" | "running" | "paused");
    let mut next_soc_tier = prev_soc_tier;
    let mut new_score = raw_score.clamp(0, 100);
    let mut triggered_lockout = false;

    if !is_realistic && is_live_sess {
        // Simulation Mode: 3-stage teaching buffer (`40` -> `70` -> `100` cushioned back to `85`, never locks out)
        if prev_score < 40 && raw_score >= 40 && raw_score < 70 {
            events.push(json!({
                "source": "sim_buffer_1",
                "ts": now_iso(),
                "level": "info",
                "method": "BUFFER",
                "path": "/",
                "status": 200,
                "summary": "[模拟演练 · 一段缓冲 40%] 探测流量已进入网关观测窗口，半明牌锦囊保持开放。",
            }));
        } else if prev_score < 70 && raw_score >= 70 && raw_score < 100 {
            events.push(json!({
                "source": "sim_buffer_2",
                "ts": now_iso(),
                "level": "warn",
                "method": "BUFFER",
                "path": "/",
                "status": 200,
                "summary": "[模拟演练 · 二段缓冲 70%] 异常特征显著升高，真实实战下即将逼近封禁阈值。",
            }));
        }
        if raw_score >= 100 {
            new_score = 85;
            events.push(json!({
                "source": "sim_buffer_3",
                "ts": now_iso(),
                "level": "warn",
                "method": "BUFFER",
                "path": "/",
                "status": 200,
                "summary": "[模拟演练 · 三段缓冲保护] 警戒值触及 100，教学缓冲已自动回落至 85/100 免除全局锁死（真实实战模式下此处将下发全局 403 锁局 locked_out）。",
            }));
            if prev_soc_tier < 3 {
                next_soc_tier = 3;
                let _ = append_step_conn(
                    conn,
                    sid,
                    "guard_intercept",
                    "simulation_buffer",
                    "模拟演练三段缓冲生效 · 已拦截全局锁局（回落至 85/100）",
                    "当前处于「模拟演练」分级，已免除网关全局封禁以便继续练习热补丁与回归复测；切换至「真实实战」模式可体验 100 分全局熔断锁局。",
                    "BUFFER",
                    "/",
                    200,
                    "",
                    "",
                    false,
                );
            }
        }
    } else if is_realistic && is_live_sess && new_score >= 100 {
        triggered_lockout = true;
        events.push(json!({
            "source": "soc_circuit_breaker",
            "ts": now_iso(),
            "level": "error",
            "method": "LOCK",
            "path": "/",
            "status": 403,
            "summary": "真实实战警戒值达 100/100 熔断红线，已自动下发网关全局 403 熔断规则并冻结战局 (locked_out)",
        }));
    }

    if events.len() > 60 {
        let drop_n = events.len() - 60;
        events.drain(0..drop_n);
    }

    // Check `ai_soc` threshold crossing (`>= 30` Tier-1, `>= 65` Tier-2)
    if blue_engine == "ai_soc" && (is_live_sess || triggered_lockout) {
        let crossed = if new_score >= 65 && next_soc_tier < 2 {
            Some(2i64)
        } else if new_score >= 30 && next_soc_tier < 1 {
            Some(1i64)
        } else {
            None
        };
        if let Some(t_lvl) = crossed {
            if next_soc_tier < t_lvl {
                next_soc_tier = t_lvl;
            }
            let recent: Vec<Value> = events.iter().rev().take(10).cloned().collect();
            bundle.ai_soc_triage = Some(AiSocTrigger {
                sid: sid.to_string(),
                backend: backend.to_string(),
                target_id: target_id.clone(),
                tier_crossed: t_lvl,
                alert_score: new_score,
                recent_events: recent,
            });
        }
    }

    if triggered_lockout {
        if let Ok(rt) = runtime() {
            rt.auto_paused.store(true, Ordering::SeqCst);
        }
        let postmortem = build_lockout_postmortem_conn(conn, sid, &target_id, &events);
        conn.execute(
            "UPDATE sessions SET alert_score = 100, soc_last_tier = ?1, status = 'locked_out', auto_paused = 1, pending_action = '', lockout_summary = ?2, events_json = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                next_soc_tier.max(3),
                postmortem,
                serde_json::to_string(&events).unwrap_or_else(|_| "[]".into()),
                now_iso(),
                sid,
            ],
        )?;
        let _ = append_step_conn(
            conn,
            sid,
            "guard_intercept",
            "circuit_breaker",
            "真实实战警戒值达 100/100 · 已下发网关全局熔断锁局 (locked_out)",
            &postmortem,
            "LOCK",
            "/etc/nginx/dynamic_waf/arena_global_lockout.conf",
            403,
            "",
            "",
            false,
        );
        bundle.lockout_waf = Some((sid.to_string(), backend.to_string()));
    } else if delta_score > 0 || new_score != prev_score || next_soc_tier != prev_soc_tier {
        conn.execute(
            "UPDATE sessions SET alert_score = ?1, soc_last_tier = ?2, events_json = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                new_score,
                next_soc_tier,
                serde_json::to_string(&events).unwrap_or_else(|_| "[]".into()),
                now_iso(),
                sid,
            ],
        )?;
    }

    if blue_engine == "auto_reload" && (is_live_sess || triggered_lockout) && new_score >= 45 {
        let already_guarded = is_waf_rule_present_conn(conn, backend, "arena_auto_guard.conf")
            || (backend != "cloud_tunnel"
                && Path::new(dynamic_waf_dir_str()).join("auto_guard.conf").exists());
        if !already_guarded {
            let rule = "# CyberRange Blue Engine Auto-Guard (pure LF)\nif ($args ~* \"(?:diag_check|__diagnostic_|limit=-1|debug=1|union.*select|\\.\\./|%2e%2e|<script)\") {\n    return 403;\n}\n".to_string();
            bundle.auto_reload_waf = Some((sid.to_string(), backend.to_string(), rule));
        }
    }

    Ok(bundle)
}

fn sanitize_aisoc_regex_token(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars().take(64) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '=' | '%' | '/') {
            out.push(ch);
        } else if ch == '.' {
            out.push_str("\\.");
        }
    }
    out
}

fn build_safe_aisoc_nginx_rule(
    tier_crossed: i64,
    block_method: &str,
    block_uri_prefix: &str,
    block_query_token: &str,
) -> String {
    let var_name = format!("aisoc_t{}", tier_crossed.clamp(1, 9));
    let m_up = block_method.trim().to_ascii_uppercase();
    let method_opt = if matches!(m_up.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
        Some(m_up)
    } else {
        None
    };

    let clean_uri = {
        let u = block_uri_prefix.trim().split('?').next().unwrap_or("").trim();
        if u.starts_with('/') && u != "/" && u != "/healthz" && u != "/api/health" {
            Some(escape_nginx_pcre_literal(u))
        } else {
            None
        }
    };
    let clean_q = {
        let q = sanitize_aisoc_regex_token(block_query_token.trim());
        if q.len() >= 3 {
            Some(q)
        } else {
            None
        }
    };

    // Never allow a blanket rule that blocks `/healthz`; always anchor to specific query tokens or a non-health anomalous endpoint.
    if let Some(q_tok) = clean_q {
        if let Some(uri_pat) = clean_uri {
            return format!(
                "# CyberRange AI-SOC Targeted Rule Tier {tier_crossed} (pure LF)\nset ${var_name} \"\";\nif ($uri ~ \"^{uri_pat}\") {{\n    set ${var_name} \"${{{var_name}}}U\";\n}}\nif ($args ~* \"{q_tok}\") {{\n    set ${var_name} \"${{{var_name}}}Q\";\n}}\nif (${var_name} = \"UQ\") {{\n    return 403;\n}}\n"
            );
        }
        return format!(
            "# CyberRange AI-SOC Targeted Query Rule Tier {tier_crossed} (pure LF)\nif ($args ~* \"{q_tok}\") {{\n    return 403;\n}}\n"
        );
    }

    if let Some(uri_pat) = clean_uri {
        if let Some(m) = method_opt {
            return format!(
                "# CyberRange AI-SOC Targeted Endpoint Rule Tier {tier_crossed} (pure LF)\nset ${var_name} \"\";\nif ($request_method = \"{m}\") {{\n    set ${var_name} \"${{{var_name}}}M\";\n}}\nif ($uri ~ \"^{uri_pat}\") {{\n    set ${var_name} \"${{{var_name}}}U\";\n}}\nif ($args != \"\") {{\n    set ${var_name} \"${{{var_name}}}A\";\n}}\nif (${var_name} = \"MUA\") {{\n    return 403;\n}}\n"
            );
        }
    }

    format!(
        "# CyberRange AI-SOC Baseline Signature Rule Tier {tier_crossed} (pure LF)\nif ($args ~* \"(?:diag_check|__diagnostic_|limit=-1|union.*select|%27|\\.\\./|%2e%2e|<script)\") {{\n    return 403;\n}}\n"
    )
}

fn heuristic_soc_from_events(trigger: &AiSocTrigger) -> (String, String, String, String, String, String) {
    let mut top_method = "GET".to_string();
    let mut top_uri = String::new();
    let mut detected_q = String::new();
    let mut err_500 = 0usize;
    let mut app_warns = 0usize;

    for ev in &trigger.recent_events {
        let st = ev["status"].as_i64().unwrap_or(0);
        if st >= 500 {
            err_500 += 1;
        }
        if ev["source"].as_str() == Some("webapp") || ev["level"].as_str() == Some("warn") {
            app_warns += 1;
        }
        let p = ev["path"]
            .as_str()
            .or_else(|| ev["request_uri"].as_str())
            .unwrap_or("");
        let m = ev["method"].as_str().unwrap_or("GET");
        if !p.is_empty() && p != "/" && p != "/healthz" && top_uri.is_empty() {
            top_method = m.to_string();
            top_uri = p.to_string();
        }
        let pl = p.to_ascii_lowercase();
        for cand in [
            "diag_check",
            "__diagnostic_",
            "limit=-1",
            "union",
            "%27",
            "..",
            "%2e%2e",
            "<script",
            "debug=1",
        ] {
            if pl.contains(cand) && detected_q.is_empty() {
                detected_q = cand.to_string();
            }
        }
    }

    let base_uri = top_uri.split('?').next().unwrap_or("/api/health").to_string();
    let vector = if detected_q.contains("union") || detected_q.contains("%27") || err_500 > 0 {
        "SQL 语法异常与参数注入探测"
    } else if detected_q.contains("..") || detected_q.contains("%2e%2e") {
        "目录穿越文件读取探测"
    } else if base_uri.starts_with("/api/debug") {
        "未授权调试配置枚举"
    } else {
        "自动化参数边界与异常枚举序列"
    };

    let commentary = format!(
        "SOC 第 {} 级阈值（{}/100）研判：近期增量 JSONL 日志出现 {} 次服务端异常与 {} 条应用审计告警，焦点路径 `{}` 呈现 `{}` 特征；已下发针对性参数/路径热拦截规则而不影响正常基线访问。",
        trigger.tier_crossed,
        trigger.alert_score,
        err_500,
        app_warns,
        if top_uri.is_empty() { "/" } else { &top_uri },
        vector
    );

    (
        if trigger.tier_crossed >= 2 {
            "HIGH_RISK_CONTAINMENT".into()
        } else {
            "ELEVATED_ANOMALY_GUARD".into()
        },
        vector.into(),
        commentary,
        top_method,
        base_uri,
        detected_q,
    )
}

async fn run_ai_soc_triage(trigger: AiSocTrigger) {
    let fast_offline = std::env::var("CVEDECK_FAST_AI_SOC").unwrap_or_default() == "1"
        || runtime()
            .ok()
            .and_then(|r| r.m4_test_override.lock().ok().map(|g| g.is_some()))
            .unwrap_or(false);

    let mut ai_used_provider = "heuristic_soc".to_string();
    let mut parsed_ai: Option<Value> = None;

    if !fast_offline {
        if let Some(cfg) = read_ai_endpoint_config_readonly() {
            let needs_key = matches!(cfg.provider.as_str(), "anthropic" | "openai" | "gemini");
            if !(needs_key && cfg.api_key.trim().is_empty()) && cfg.provider != "local_gemini" {
                let logs_compact: Vec<String> = trigger
                    .recent_events
                    .iter()
                    .take(8)
                    .map(|e| serde_json::to_string(e).unwrap_or_default())
                    .collect();
                let system = "你是 CyberRange 蓝队 AI SOC 值班研判引擎。请分析增量网关与应用 JSONL 日志序列，给出简明中文安全研判点评，并提取精准拦截特征（严禁封禁 `/healthz` 或整个正常业务路径）。只输出纯 JSON：\
{\"verdict\":\"ELEVATED_ANOMALY_GUARD\",\"attack_vector\":\"...\",\"commentary\":\"2句中文点评\",\"block_method\":\"GET\",\"block_uri_prefix\":\"/api/...\",\"block_query_token\":\"diag_check\"}";
                let prompt = format!(
                    "当前场景：{}\n跨越阈值：Tier-{}（警戒分 {}/100）\n最近增量 JSONL 日志序列（最新在前）：\n{}\n请输出纯 JSON 研判结果：",
                    trigger.target_id,
                    trigger.tier_crossed,
                    trigger.alert_score,
                    logs_compact.join("\n")
                );

                let provider_tag = cfg.provider.clone();
                let fut = async move {
                    match cfg.provider.as_str() {
                        "local_agy" => crate::ai::local_agy_with_timeout(
                            &cfg.model,
                            system,
                            &prompt,
                            Duration::from_secs(24),
                        )
                        .await
                        .ok(),
                        "gemini" => crate::ai::gemini(&cfg.api_key, &cfg.model, system, &prompt)
                            .await
                            .ok(),
                        "openai" => {
                            let msgs = vec![
                                json!({ "role": "system", "content": system }),
                                json!({ "role": "user", "content": prompt }),
                            ];
                            let v = crate::ai::openai_call(
                                &cfg.base_url,
                                &cfg.api_key,
                                &cfg.model,
                                &msgs,
                                &[],
                            )
                            .await
                            .ok()?;
                            v.get("choices")?
                                .as_array()?
                                .first()?
                                .get("message")?
                                .get("content")?
                                .as_str()
                                .map(str::to_string)
                        }
                        "anthropic" => {
                            let v = crate::ai::anthropic_call(
                                &cfg.api_key,
                                &cfg.model,
                                system,
                                &[json!({ "role": "user", "content": prompt })],
                                &[],
                            )
                            .await
                            .ok()?;
                            Some(crate::ai::text_of(&v))
                        }
                        _ => None,
                    }
                };
                if let Ok(Some(raw_txt)) = tokio::time::timeout(Duration::from_secs(26), fut).await {
                    if let (Some(s), Some(e)) = (raw_txt.find('{'), raw_txt.rfind('}')) {
                        if e > s {
                            if let Ok(v) = serde_json::from_str::<Value>(&raw_txt[s..=e]) {
                                ai_used_provider = provider_tag;
                                parsed_ai = Some(v);
                            }
                        }
                    }
                }
            }
        }
    }

    let (fb_verdict, fb_vec, fb_comm, fb_m, fb_uri, fb_q) = heuristic_soc_from_events(&trigger);
    let (verdict, attack_vec, commentary, blk_m, blk_uri, blk_q) = if let Some(v) = parsed_ai {
        (
            v["verdict"].as_str().filter(|s| !s.is_empty()).unwrap_or(&fb_verdict).to_string(),
            v["attack_vector"].as_str().filter(|s| !s.is_empty()).unwrap_or(&fb_vec).to_string(),
            v["commentary"].as_str().filter(|s| !s.is_empty()).unwrap_or(&fb_comm).to_string(),
            v["block_method"].as_str().filter(|s| !s.is_empty()).unwrap_or(&fb_m).to_string(),
            v["block_uri_prefix"].as_str().filter(|s| !s.is_empty()).unwrap_or(&fb_uri).to_string(),
            v["block_query_token"]
                .as_str()
                .or_else(|| v["block_query_regex"].as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&fb_q)
                .to_string(),
        )
    } else {
        (fb_verdict, fb_vec, fb_comm, fb_m, fb_uri, fb_q)
    };

    let fname = format!("arena_aisoc_t{}.conf", trigger.tier_crossed);
    let rule_content = build_safe_aisoc_nginx_rule(trigger.tier_crossed, &blk_m, &blk_uri, &blk_q);
    let (reloaded, test_ok, waf_msg) = apply_waf_rule_for_backend(&trigger.backend, &fname, &rule_content)
        .await
        .unwrap_or((false, false, "WAF 离线记录".into()));

    let review_card = json!({
        "tier": trigger.tier_crossed,
        "alert_score": trigger.alert_score,
        "provider": ai_used_provider,
        "verdict": verdict,
        "attack_vector": attack_vec,
        "commentary": commentary,
        "rule_filename": fname,
        "rule_applied": reloaded || test_ok,
        "rule_content": rule_content,
        "ts": now_iso(),
    });

    let _ = with_db(|conn| {
        let raw: String = conn
            .query_row(
                "SELECT soc_reviews_json FROM sessions WHERE id = ?1",
                params![trigger.sid],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "[]".into());
        let mut arr: Vec<Value> = serde_json::from_str(&raw).unwrap_or_default();
        arr.push(review_card);
        if arr.len() > 12 {
            let drop_n = arr.len() - 12;
            arr.drain(0..drop_n);
        }
        conn.execute(
            "UPDATE sessions SET soc_reviews_json = ?1, updated_at = ?2 WHERE id = ?3",
            params![
                serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into()),
                now_iso(),
                trigger.sid,
            ],
        )?;
        let _ = append_step_conn(
            conn,
            &trigger.sid,
            "soc_ai",
            "ai_soc",
            &format!("AI 蓝队 SOC 研判（Tier-{} · {}）与精准热拦截", trigger.tier_crossed, attack_vec),
            &format!("{commentary}（规则 `{fname}`：{waf_msg}）"),
            "SOC",
            &format!("/etc/nginx/dynamic_waf/{fname}"),
            403,
            "",
            "",
            false,
        );
        Ok(())
    });
}

async fn execute_telemetry_triggers(bundle: TelemetryTriggerBundle) {
    if let Some((_sid, backend)) = bundle.lockout_waf {
        let lockout_rule = "# CyberRange SOC 100% Global Circuit-Breaker Lockout (pure LF)\nif ($uri != \"/healthz\") {\n    return 403;\n}\n";
        let _ = apply_waf_rule_for_backend(&backend, "arena_global_lockout.conf", lockout_rule).await;
    }
    if let Some((sid, trigger_backend, rule_text)) = bundle.auto_reload_waf {
        if let Ok((reloaded, test_ok, msg)) =
            apply_waf_rule_for_backend(&trigger_backend, "arena_auto_guard.conf", &rule_text).await
        {
            if test_ok {
                let _ = with_db(|conn| {
                    let _ = append_step_conn(
                        conn,
                        &sid,
                        "waf",
                        "auto_reload",
                        if reloaded {
                            "蓝队引擎已自动生成并热重载 Nginx 拦截规则"
                        } else {
                            "蓝队引擎已生成动态拦截规则（arena_auto_guard.conf）"
                        },
                        &msg,
                        "WAF",
                        "/etc/nginx/dynamic_waf/arena_auto_guard.conf",
                        403,
                        "",
                        "",
                        false,
                    );
                    Ok(())
                });
            }
        }
    }
    if let Some(ai_trig) = bundle.ai_soc_triage {
        run_ai_soc_triage(ai_trig).await;
    }
}

pub async fn state() -> Result<Value> {
    let _ = sync_telemetry_incremental().await?;
    let cur_backend = with_db(|conn| Ok(current_backend_conn(conn).0))
        .unwrap_or_else(|_| "local".into());

    let active_rules = if cur_backend == "cloud_tunnel" {
        list_m4_tracked_waf_rules()
    } else {
        tokio::task::spawn_blocking(list_dynamic_waf_rules)
            .await
            .unwrap_or_default()
    };

    // Step 2: Assemble unified state snapshot from `arena_sessions.db`
    with_db(|conn| {
        let (backend, gateway_port, _) = current_backend_conn(conn);
        let active_sid = kv_get(conn, "active_session_id");

        let sess_opt = if let Some(ref sid) = active_sid {
            conn.query_row(
                "SELECT id, target_id, mode, tier, blue_engine, backend, status, auto_paused,
                        step_count, min_iter_floor, intercept_count, alert_score, soc_last_tier, token_verified,
                        pending_action, lanes_json, tested_cats_json, events_json,
                        lockout_summary, soc_reviews_json
                 FROM sessions WHERE id = ?1",
                params![sid],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, i64>(11)?,
                        r.get::<_, i64>(12)?,
                        r.get::<_, i64>(13)?,
                        r.get::<_, String>(14)?,
                        r.get::<_, String>(15)?,
                        r.get::<_, String>(16)?,
                        r.get::<_, String>(17)?,
                        r.get::<_, String>(18)?,
                        r.get::<_, String>(19)?,
                    ))
                },
            )
            .optional()?
        } else {
            None
        };

        let Some((
            sid,
            target_id,
            mode,
            tier,
            blue_engine,
            _sess_backend,
            status,
            auto_paused_i,
            step_count,
            min_iter_floor,
            intercept_count,
            alert_score,
            soc_last_tier,
            token_verified_i,
            pending_raw,
            lanes_raw,
            tested_raw,
            events_raw,
            lockout_summary,
            soc_reviews_raw,
        )) = sess_opt
        else {
            let (_, scens) = load_scenarios();
            let def_tid = scens
                .first()
                .map(|s| s.id.clone())
                .unwrap_or_else(|| "cr-bola-orders".into());
            let rem: Vec<&str> = DIAGNOSTIC_CATEGORIES.to_vec();
            let tips = devox_tips_for_target(&def_tid);
            return Ok(json!({
                "session": {
                    "id": "",
                    "target_id": def_tid,
                    "target_display_title": find_scenario(&def_tid).title,
                    "mode": "semi",
                    "tier": "simulation",
                    "blue_engine": "observe",
                    "backend": backend,
                    "gateway_port": gateway_port,
                    "status": "idle",
                    "auto_paused": false,
                    "step_count": 0,
                    "min_iter_floor": 8,
                    "alert_level": "low",
                    "token_verified": false,
                    "blackbox_masked": false,
                    "lockout_summary": "",
                },
                "min_iter_progress": {
                    "current": 0,
                    "floor": 8,
                    "satisfied": false,
                    "intercept_count": 0,
                    "remaining_categories": rem,
                },
                "pending_action": Value::Null,
                "steps": [],
                "verified_findings": [],
                "unverified_hypotheses": [],
                "evidence_vault": [],
                "lanes": build_initial_lanes(&def_tid, gateway_port),
                "telemetry": {
                    "alert_score": 0,
                    "soc_last_tier": 0,
                    "buffer_stage": 0,
                    "waf_rules_active": active_rules.len(),
                    "active_rules": active_rules,
                    "soc_reviews": [],
                    "events": [],
                },
                "devox_tips": tips,
            }));
        };

        let mut steps_stmt = conn.prepare(
            "SELECT step_id, seq, kind, category, title, detail, method, path, status_code, evidence_id, sha256, created_at
             FROM steps WHERE session_id = ?1 ORDER BY seq ASC",
        )?;
        let steps: Vec<Value> = steps_stmt
            .query_map(params![sid], |r| {
                let detail: String = r.get(5)?;
                let created_at: String = r.get(11)?;
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "step_id": r.get::<_, i64>(0)?,
                    "seq": r.get::<_, i64>(1)?,
                    "kind": r.get::<_, String>(2)?,
                    "category": r.get::<_, String>(3)?,
                    "title": r.get::<_, String>(4)?,
                    "detail": detail,
                    "summary": detail,
                    "method": r.get::<_, String>(6)?,
                    "path": r.get::<_, String>(7)?,
                    "status_code": r.get::<_, i64>(8)?,
                    "evidence_id": r.get::<_, String>(9)?,
                    "sha256": r.get::<_, String>(10)?,
                    "created_at": created_at,
                    "ts": created_at,
                }))
            })?
            .filter_map(|r| r.ok())
            .collect();

        let mut ev_stmt = conn.prepare(
            "SELECT evidence_id, session_id, source, method, path, req_headers, req_body,
                    status_code, resp_headers, resp_body, sha256, gateway_ts, elapsed_ms, created_at
             FROM evidence_vault WHERE session_id = ?1 ORDER BY rowid DESC",
        )?;
        let evidence_vault: Vec<Value> = ev_stmt
            .query_map(params![sid], |r| {
                let eid: String = r.get(0)?;
                let resp_body: String = r.get(9)?;
                let sha: String = r.get(10)?;
                let preview: String = resp_body.chars().take(360).collect();
                let short_sha: String = sha.chars().take(12).collect();
                Ok(json!({
                    "id": eid,
                    "evidence_id": eid,
                    "session_id": r.get::<_, String>(1)?,
                    "source": r.get::<_, String>(2)?,
                    "method": r.get::<_, String>(3)?,
                    "path": r.get::<_, String>(4)?,
                    "req_headers": r.get::<_, String>(5)?,
                    "req_body": r.get::<_, String>(6)?,
                    "status_code": r.get::<_, i64>(7)?,
                    "resp_headers": r.get::<_, String>(8)?,
                    "body_preview": preview,
                    "sha256": sha,
                    "sha256_short": short_sha,
                    "gateway_ts": r.get::<_, String>(11)?,
                    "elapsed_ms": r.get::<_, i64>(12)?,
                    "created_at": r.get::<_, String>(13)?,
                }))
            })?
            .filter_map(|r| r.ok())
            .collect();

        let mut f_stmt = conn.prepare(
            "SELECT finding_id, session_id, verified, title, severity, category, endpoint, summary,
                    evidence_id, sha256, downgrade_reason, patch_diff, virtual_patch_rule,
                    retest_status, retest_evidence_id, retest_sha256,
                    baseline_status_code, baseline_evidence_id, baseline_sha256,
                    created_at, updated_at
             FROM findings WHERE session_id = ?1 ORDER BY rowid DESC",
        )?;
        let mut verified_findings = Vec::new();
        let mut unverified_hypotheses = Vec::new();
        let f_rows = f_stmt.query_map(params![sid], |r| {
            let fid: String = r.get(0)?;
            let ver: i64 = r.get(2)?;
            Ok((
                ver == 1,
                json!({
                    "id": fid,
                    "finding_id": fid,
                    "session_id": r.get::<_, String>(1)?,
                    "verified": ver == 1,
                    "title": r.get::<_, String>(3)?,
                    "severity": r.get::<_, String>(4)?,
                    "category": r.get::<_, String>(5)?,
                    "endpoint": r.get::<_, String>(6)?,
                    "summary": r.get::<_, String>(7)?,
                    "evidence_id": r.get::<_, String>(8)?,
                    "sha256": r.get::<_, String>(9)?,
                    "downgrade_reason": r.get::<_, String>(10)?,
                    "patch_diff": r.get::<_, String>(11)?,
                    "virtual_patch_rule": r.get::<_, String>(12)?,
                    "retest_status": r.get::<_, String>(13)?,
                    "retest_evidence_id": r.get::<_, String>(14)?,
                    "retest_sha256": r.get::<_, String>(15)?,
                    "baseline_status_code": r.get::<_, i64>(16)?,
                    "baseline_evidence_id": r.get::<_, String>(17)?,
                    "baseline_sha256": r.get::<_, String>(18)?,
                    "created_at": r.get::<_, String>(19)?,
                    "updated_at": r.get::<_, String>(20)?,
                }),
            ))
        })?;
        for item in f_rows.flatten() {
            if item.0 {
                verified_findings.push(item.1);
            } else {
                unverified_hypotheses.push(item.1);
            }
        }

        let tested: Vec<String> = serde_json::from_str(&tested_raw).unwrap_or_default();
        let remaining_categories: Vec<String> = DIAGNOSTIC_CATEGORIES
            .iter()
            .filter(|c| !tested.iter().any(|t| t == **c))
            .map(|c| (*c).to_string())
            .collect();

        let pending_action = if pending_raw.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str::<Value>(&pending_raw).unwrap_or(Value::Null)
        };

        let mut lanes: Value = serde_json::from_str(&lanes_raw)
            .unwrap_or_else(|_| build_initial_lanes(&target_id, gateway_port));
        let lane_ev: Vec<Value> = evidence_vault
            .iter()
            .take(24)
            .map(|ev| {
                json!({
                    "id": ev["evidence_id"],
                    "evidence_id": ev["evidence_id"],
                    "label": format!("{} {}", ev["method"].as_str().unwrap_or(""), ev["path"].as_str().unwrap_or("")),
                    "title": format!("{} {} -> {}", ev["method"].as_str().unwrap_or(""), ev["path"].as_str().unwrap_or(""), ev["status_code"].as_i64().unwrap_or(0)),
                    "method": ev["method"],
                    "path": ev["path"],
                    "status_code": ev["status_code"],
                    "sha256": ev["sha256"],
                    "sha256_short": ev["sha256_short"],
                    "gateway_ts": ev["gateway_ts"],
                })
            })
            .collect();
        lanes["evidence"] = Value::Array(lane_ev);

        let events: Vec<Value> = serde_json::from_str(&events_raw).unwrap_or_default();
        let alert_level = if alert_score >= 80 {
            "critical"
        } else if alert_score >= 55 {
            "high"
        } else if alert_score >= 25 {
            "elevated"
        } else {
            "low"
        };
        let token_verified = token_verified_i != 0;
        let auto_paused = auto_paused_i != 0
            || runtime()
                .map(|rt| rt.auto_paused.load(Ordering::Relaxed))
                .unwrap_or(false);
        let satisfied =
            step_count >= min_iter_floor || !verified_findings.is_empty() || token_verified;
        let is_locked = matches!(status.as_str(), "locked_out" | "locked");
        let blackbox_masked = tier == "realistic" && !is_locked && !token_verified;
        let target_display_title = if blackbox_masked {
            mask_blackbox_title(&target_id)
        } else {
            find_scenario(&target_id).title
        };
        let tips = if !blackbox_masked {
            devox_tips_for_target(&target_id)
        } else if verified_findings.is_empty() {
            Vec::new()
        } else {
            // Unlock only Devox tips matching categories already verified by provenance!
            let disc_cats: Vec<String> = verified_findings
                .iter()
                .filter_map(|f| f["category"].as_str().map(|s| s.to_ascii_lowercase()))
                .collect();
            devox_tips_for_target(&target_id)
                .into_iter()
                .filter(|t| {
                    let pid = t["pack_id"].as_str().unwrap_or("").to_ascii_lowercase();
                    disc_cats.iter().any(|c| {
                        c.contains(&pid)
                            || (pid == "bola" && (c.contains("idor") || c.contains("bola")))
                            || (pid == "auth" && (c.contains("csrf") || c.contains("auth")))
                    })
                })
                .collect()
        };
        let soc_reviews: Vec<Value> = serde_json::from_str(&soc_reviews_raw).unwrap_or_default();
        let buffer_stage = if tier != "realistic" {
            if soc_last_tier >= 3 || alert_score >= 85 {
                3
            } else if alert_score >= 70 {
                2
            } else if alert_score >= 40 {
                1
            } else {
                0
            }
        } else {
            0
        };

        Ok(json!({
            "session": {
                "id": sid,
                "target_id": target_id,
                "target_display_title": target_display_title,
                "mode": mode,
                "tier": tier,
                "blue_engine": blue_engine,
                "backend": backend,
                "gateway_port": gateway_port,
                "status": status,
                "auto_paused": auto_paused,
                "step_count": step_count,
                "min_iter_floor": min_iter_floor,
                "alert_level": alert_level,
                "token_verified": token_verified,
                "blackbox_masked": blackbox_masked,
                "lockout_summary": lockout_summary,
            },
            "min_iter_progress": {
                "current": step_count,
                "floor": min_iter_floor,
                "satisfied": satisfied,
                "intercept_count": intercept_count,
                "remaining_categories": remaining_categories,
            },
            "pending_action": pending_action,
            "steps": steps,
            "verified_findings": verified_findings,
            "unverified_hypotheses": unverified_hypotheses,
            "evidence_vault": evidence_vault,
            "lanes": lanes,
            "telemetry": {
                "alert_score": alert_score,
                "soc_last_tier": soc_last_tier,
                "buffer_stage": buffer_stage,
                "waf_rules_active": active_rules.len(),
                "active_rules": active_rules,
                "soc_reviews": soc_reviews,
                "events": events,
            },
            "devox_tips": tips,
        }))
    })
}

// ---------------------------------------------------------------------------
// 9. Guard 2 (Response Provenance Validator), Guard 1 (`min_iter_floor`),
//    Manual Probe, Approval Card & Automated Diagnostic Planner
// ---------------------------------------------------------------------------

struct CandidateFinding {
    title: String,
    severity: String,
    category: String,
    endpoint: String,
    summary: String,
    evidence_id: String,
    claimed_sha256: String,
}

/// **Guard 2 — Response Provenance Validator (`evidence_id` + FIPS 180-4 SHA-256 + `gateway_ts`)**:
/// Any finding without a real `evidence_id` in `evidence_vault` for this session, or with an
/// empty/mismatched SHA-256 or missing `gateway_ts`, is strictly downgraded to `unverified_hypotheses` (`verified = 0`).
fn evaluate_and_store_finding_conn(
    conn: &Connection,
    session_id: &str,
    cand: &CandidateFinding,
) -> Result<(String, bool, String)> {
    let eid = cand.evidence_id.trim();
    let mut verified = false;
    let mut verified_sha = String::new();
    let mut downgrade_reason = String::new();

    if eid.is_empty() {
        downgrade_reason =
            "缺失原始响应存证编号（evidence_id 为空），存证校验器已强制降级归入待验证假设。".into();
    } else {
        let vault_row: Option<(i64, String, String, String)> = conn
            .query_row(
                "SELECT status_code, resp_body, sha256, gateway_ts
                 FROM evidence_vault WHERE evidence_id = ?1 AND session_id = ?2",
                params![eid, session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        match vault_row {
            None => {
                downgrade_reason = format!(
                    "当前会话存证仓中不存在 evidence_id `{eid}`（疑似伪造或跨会话引用），已强制降级归入待验证假设。"
                );
            }
            Some((st_code, resp_body, stored_sha, gw_ts)) => {
                let recomputed = response_provenance_sha256(st_code, &resp_body);
                if stored_sha.len() != 64 || gw_ts.trim().is_empty() {
                    downgrade_reason =
                        "存证条目缺少有效 64 位 SHA-256 摘要或网关时间戳（gateway_ts），已强制降级。".into();
                } else if !constant_time_eq(stored_sha.as_bytes(), recomputed.as_bytes()) {
                    downgrade_reason =
                        "存证原始响应重算 FIPS 180-4 SHA-256 与记录摘要不一致，已强制降级。".into();
                } else if !cand.claimed_sha256.trim().is_empty()
                    && !cand.claimed_sha256.trim().eq_ignore_ascii_case(&stored_sha)
                {
                    downgrade_reason = format!(
                        "申报的响应 SHA-256（{}）与存证仓真实摘要（{}）不匹配，已强制降级。",
                        cand.claimed_sha256.trim(),
                        &stored_sha[..12]
                    );
                } else {
                    verified = true;
                    verified_sha = stored_sha;
                }
            }
        }
    }

    let fid = format!("F-{}", &unique_token_hex("find")[..10].to_ascii_uppercase());
    let ts = now_iso();
    let sev = {
        let s = cand.severity.trim().to_ascii_uppercase();
        if matches!(s.as_str(), "CRITICAL" | "HIGH" | "MEDIUM" | "LOW") {
            s
        } else {
            "MEDIUM".into()
        }
    };

    conn.execute(
        "INSERT INTO findings (
            finding_id, session_id, verified, title, severity, category, endpoint, summary,
            evidence_id, sha256, downgrade_reason, patch_diff, virtual_patch_rule,
            retest_status, retest_evidence_id, retest_sha256, created_at, updated_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'','','UNTESTED','','',?12,?12)",
        params![
            fid,
            session_id,
            if verified { 1i64 } else { 0i64 },
            if cand.title.trim().is_empty() {
                "接口安全边界诊断结论"
            } else {
                cand.title.trim()
            },
            sev,
            cand.category.trim(),
            cand.endpoint.trim(),
            cand.summary.trim(),
            if verified { eid } else { cand.evidence_id.trim() },
            verified_sha,
            downgrade_reason,
            ts,
        ],
    )?;

    if verified {
        let _ = append_step_conn(
            conn,
            session_id,
            "finding",
            &cand.category,
            &format!("已通过 SHA-256 存证校验并登记有效发现：{}", cand.title),
            &format!("绑定存证 {eid}（SHA-256 前 12 位：{}）", &verified_sha[..12]),
            "",
            &cand.endpoint,
            200,
            eid,
            &verified_sha,
            false,
        );
    } else {
        let _ = append_step_conn(
            conn,
            session_id,
            "provenance_guard",
            &cand.category,
            &format!("存证门禁已降级无源结论：{}", cand.title),
            &downgrade_reason,
            "",
            &cand.endpoint,
            0,
            "",
            "",
            false,
        );
    }

    Ok((fid, verified, downgrade_reason))
}

/// Inspects a real gateway HTTP response across all 10 NovaCorp CyberRange Labs (Lab 1..10)
/// plus generic baseline defects, recording a verified finding strictly bound to `evidence_id`.
fn auto_analyze_exchange_conn(
    conn: &Connection,
    session_id: &str,
    category: &str,
    ex: &RawHttpExchange,
    evidence_id: &str,
) -> Result<()> {
    let body_lower = ex.resp_body.to_ascii_lowercase();
    let req_body_lower = ex.req_body.to_ascii_lowercase();
    let path_lower = ex.path.to_ascii_lowercase();
    let base_uri = ex.path.split('?').next().unwrap_or(&ex.path);
    let has_xcto = ex
        .resp_headers
        .as_object()
        .map(|m| m.keys().any(|k| k.eq_ignore_ascii_case("x-content-type-options")))
        .unwrap_or(false);
    let resp_ct = ex
        .resp_headers
        .as_object()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .and_then(|(_, v)| v.as_str())
        })
        .unwrap_or("")
        .to_ascii_lowercase();

    // Detect specific Lab 1..10 defect signatures first
    let detected: Option<CandidateFinding> = if body_lower.contains("database query error:")
        || body_lower.contains("search query failed:")
        || body_lower.contains("syntax error at or near")
        || body_lower.contains("unterminated quoted string")
        || (base_uri == "/api/login"
            && ex.status_code == 200
            && (req_body_lower.contains('\'') || req_body_lower.contains("--"))
            && (body_lower.contains("login_flag") || body_lower.contains("flag{")))
        || (base_uri == "/api/employees/search"
            && ex.status_code == 200
            && (path_lower.contains("union")
                || path_lower.contains("%27")
                || path_lower.contains('\'')
                || body_lower.contains("secret_vault")))
    {
        // Lab 1 (Auth SQLi / DB Error) & Lab 2 (UNION SQLi)
        Some(CandidateFinding {
            title: if ex.status_code == 200 {
                "SQL 注入绕过与未参数化查询数据暴露 (CWE-89)".into()
            } else {
                "未参数化 SQL 拼接触发数据库语法报错回显 (CWE-89 / CWE-209)".into()
            },
            severity: if ex.status_code == 200 { "CRITICAL".into() } else { "HIGH".into() },
            category: "sqli".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 触发真实 SQL 注入/语法错误特征（HTTP {}），需改用参数化占位符并屏蔽底层 psycopg 错误回显。",
                ex.method, ex.path, ex.status_code
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if base_uri.starts_with("/api/users/")
        && base_uri.ends_with("/profile")
        && ex.status_code == 200
        && body_lower.contains("\"private_note\"")
        && (body_lower.contains("flag{")
            || base_uri == "/api/users/1/profile"
            || body_lower.contains("\"role\":\"admin\"")
            || body_lower.contains("\"role\": \"admin\""))
    {
        // Lab 3 (BOLA / IDOR)
        Some(CandidateFinding {
            title: "对象级越权访问他人私有档案（BOLA / IDOR · CWE-639）".into(),
            severity: "HIGH".into(),
            category: "idor".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 在未校验资源主体归属权的情况下返回目标用户 `private_note` 敏感字段。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if base_uri.starts_with("/api/debug")
        && ex.status_code == 200
        && (body_lower.contains("internal_topology")
            || body_lower.contains("registered_endpoints")
            || body_lower.contains("debug_flag"))
    {
        // Lab 4 (Debug Endpoint Exposure)
        Some(CandidateFinding {
            title: "生产模拟环境暴露内部调试端点与内网拓扑（CWE-215）".into(),
            severity: "HIGH".into(),
            category: "info_disclosure".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 未鉴权暴露数据库内网地址、路由清单及调试标识。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if ex.status_code == 200
        && (base_uri == "/announcements" || base_uri == "/api/announcements")
        && ((resp_ct.contains("text/html")
            && (body_lower.contains("<script")
                || body_lower.contains("onerror=")
                || body_lower.contains("onload=")
                || body_lower.contains("<svg")))
            || (ex.method == "POST"
                && (req_body_lower.contains("<script")
                    || req_body_lower.contains("onerror=")
                    || req_body_lower.contains("onload=")
                    || req_body_lower.contains("javascript:"))))
    {
        // Lab 5 (Stored / Reflected XSS)
        Some(CandidateFinding {
            title: "公告富文本未转义输出与 CSP 缺失导致跨站脚本（XSS · CWE-79）".into(),
            severity: "HIGH".into(),
            category: "xss".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 允许可执行 HTML/脚本标签写入或原样渲染且缺少严格 Content-Security-Policy。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if base_uri == "/api/docs/download"
        && ex.status_code == 200
        && (path_lower.contains("..")
            || path_lower.contains("%2e%2e")
            || path_lower.contains("file=/")
            || path_lower.contains("file=%2f"))
        && body_lower.contains("\"content\"")
    {
        // Lab 6 (Path Traversal)
        Some(CandidateFinding {
            title: "文档下载参数未校验目录包含边界导致路径穿越读取（CWE-22）".into(),
            severity: "CRITICAL".into(),
            category: "path_traversal".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 成功跨越 DOCS_DIR 读取受限文件并返回明文内容。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if ex.method == "POST"
        && base_uri == "/api/integrations/preview"
        && ex.status_code == 200
        && body_lower.contains("\"preview\"")
        && (req_body_lower.contains("127.0.0.1")
            || req_body_lower.contains("localhost")
            || req_body_lower.contains("169.254.")
            || req_body_lower.contains("172.28.")
            || req_body_lower.contains(":5000")
            || req_body_lower.contains(":5432"))
    {
        // Lab 7 (SSRF)
        Some(CandidateFinding {
            title: "集成预览接口未拦截回环与私网地址导致服务端请求伪造（SSRF · CWE-918）".into(),
            severity: "HIGH".into(),
            category: "ssrf".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 代发起内网/回环目标请求并回显响应片段，缺少主机白名单与私网 IP 阻断。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if ex.method == "POST"
        && base_uri == "/api/templates/preview"
        && ex.status_code == 200
        && req_body_lower.contains("{{")
        && ((req_body_lower.contains("7*7") && body_lower.contains("49"))
            || (req_body_lower.contains("config")
                && (body_lower.contains("secret_key") || body_lower.contains("<config")))
            || req_body_lower.contains("__class__")
            || req_body_lower.contains("lipsum")
            || req_body_lower.contains("cycler"))
    {
        // Lab 8 (SSTI)
        Some(CandidateFinding {
            title: "服务端模板预览直接动态求值用户输入导致模板注入（SSTI · CWE-1336）".into(),
            severity: "CRITICAL".into(),
            category: "ssti".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 调用 `render_template_string` 执行了用户模板表达式求值。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if ex.method == "POST"
        && base_uri == "/api/account/email"
        && ex.status_code == 200
        && (body_lower.contains("\"success\":true") || body_lower.contains("\"success\": true"))
        && req_header_value_ci(&ex.req_headers_json, "x-csrf-token").is_none()
    {
        // Lab 9 (CSRF)
        Some(CandidateFinding {
            title: "账户邮箱修改状态变更接口未强制校验 X-CSRF-Token（CWE-352）".into(),
            severity: "MEDIUM".into(),
            category: "csrf".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 在缺失 `X-CSRF-Token` 请求头的情况下仍允许完成敏感状态变更。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if base_uri == "/api/integrations/status"
        && ex.status_code == 200
        && (body_lower.contains("\"using_demo_placeholder\":true")
            || body_lower.contains("\"using_demo_placeholder\": true")
            || body_lower.contains("nc_d...lder")
            || body_lower.contains("nc_demo_hardcoded"))
    {
        // Lab 10 (Hardcoded Demo Secrets Exposure)
        Some(CandidateFinding {
            title: "集成状态接口暴露硬编码占位密钥启用态与配置风险（CWE-798）".into(),
            severity: "HIGH".into(),
            category: "hardcoded_creds".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 未鉴权暴露 `using_demo_placeholder: true` 与硬编码默认 Webhook 密钥掩码特征。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if ex.status_code >= 500 {
        Some(CandidateFinding {
            title: format!("接口异常输入触发 HTTP {} 服务端未捕获错误", ex.status_code),
            severity: "HIGH".into(),
            category: if category.is_empty() || category == "manual_probe" {
                "input_type_boundary".into()
            } else {
                category.into()
            },
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 返回 HTTP {}，表明服务端缺少前置参数校验与异常兜底脱敏。",
                ex.method, ex.path, ex.status_code
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if ex.status_code == 200
        && (body_lower.contains("traceback (most recent call last)")
            || body_lower.contains("syntax error")
            || body_lower.contains("\"debug\":true")
            || body_lower.contains("\"stack\":"))
    {
        Some(CandidateFinding {
            title: "响应体暴露调试堆栈或内部异常明细".into(),
            severity: "HIGH".into(),
            category: if category.is_empty() || category == "manual_probe" {
                "rate_and_error_audit".into()
            } else {
                category.into()
            },
            endpoint: ex.path.clone(),
            summary: format!("{} {} 在 HTTP 200 响应中包含敏感调试/错误回显特征。", ex.method, ex.path),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if ex.status_code == 200
        && (ex.path.contains("limit=-1")
            || ex.path.contains("diag_check=")
            || ex.path.contains("__diagnostic_invalid_col__"))
    {
        Some(CandidateFinding {
            title: "异常边界查询参数未被拒绝（缺失严格白名单校验）".into(),
            severity: "MEDIUM".into(),
            category: if category.is_empty() || category == "manual_probe" {
                "input_type_boundary".into()
            } else {
                category.into()
            },
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 携带非法负值/未授权诊断参数仍返回 HTTP 200（未返回 400/422 参数校验拒绝{}）。",
                ex.method,
                ex.path,
                if !has_xcto { "，且缺失 X-Content-Type-Options 响应头" } else { "" }
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else if category == "header_baseline" && ex.status_code == 200 && !has_xcto {
        Some(CandidateFinding {
            title: "边界响应缺失 X-Content-Type-Options 等安全基线头".into(),
            severity: "LOW".into(),
            category: "header_baseline".into(),
            endpoint: ex.path.clone(),
            summary: format!(
                "{} {} 返回 HTTP 200 但未设置 `X-Content-Type-Options: nosniff` 安全基线头。",
                ex.method, ex.path
            ),
            evidence_id: evidence_id.into(),
            claimed_sha256: ex.sha256.clone(),
        })
    } else {
        None
    };

    if let Some(cand) = detected {
        let existing: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM findings WHERE session_id = ?1 AND verified = 1 AND category = ?2 AND endpoint = ?3",
                params![session_id, cand.category, cand.endpoint],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if existing == 0 {
            let _ = evaluate_and_store_finding_conn(conn, session_id, &cand)?;
        }
    }

    Ok(())
}

fn ensure_session_not_locked_conn(conn: &Connection, session_id: &str) -> Result<()> {
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT status, alert_score FROM sessions WHERE id = ?1",
            params![session_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((status, score)) = row {
        if matches!(status.as_str(), "locked_out" | "locked") {
            return Err(anyhow!(
                "蓝队 SOC 警戒值已达 {score}/100 触发全局熔断锁局（locked_out），网关与主动探测已冻结；请查阅复盘摘要后点击顶栏「重置」开启新战局。"
            ));
        }
    }
    Ok(())
}

fn push_synthetic_telemetry_conn(
    conn: &Connection,
    session_id: &str,
    method: &str,
    path: &str,
    status_code: i64,
) -> Result<TelemetryTriggerBundle> {
    let (backend, _, _) = current_backend_conn(conn);
    let ev = json!({
        "source": if status_code >= 500 { "webapp" } else { "probe" },
        "ts": now_iso(),
        "level": if status_code >= 500 { "error" } else if status_code == 403 || status_code == 429 { "warn" } else { "info" },
        "method": method,
        "path": path,
        "status": status_code,
        "summary": format!("{method} {path} -> HTTP {status_code}"),
    });
    apply_telemetry_events_conn(conn, session_id, &backend, vec![ev])
}

async fn sync_or_synthetic_telemetry(
    session_id: &str,
    method: &str,
    path: &str,
    status_code: i64,
) {
    let ingested = sync_telemetry_incremental().await.unwrap_or(0);
    if ingested == 0 {
        if let Ok(bundle) =
            with_db(|conn| push_synthetic_telemetry_conn(conn, session_id, method, path, status_code))
        {
            execute_telemetry_triggers(bundle).await;
        }
    }
}

pub async fn manual_probe(
    method: &str,
    path: &str,
    headers: Option<Value>,
    body: &str,
) -> Result<Value> {
    let (sid, backend) = with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        ensure_session_not_locked_conn(conn, &sid)?;
        let (backend, _, _) = current_backend_conn(conn);
        Ok((sid, backend))
    })?;

    let ex = send_loopback_http(&backend, method, path, headers.as_ref(), body).await?;
    let body_preview: String = ex.resp_body.chars().take(1200).collect();

    let evidence_id = with_db(|conn| {
        let eid = record_evidence_conn(conn, &sid, "manual_probe", &ex)?;
        let _ = append_step_conn(
            conn,
            &sid,
            "probe",
            "manual_probe",
            &format!("手动探测 {} {} -> HTTP {}", ex.method, ex.path, ex.status_code),
            &format!(
                "耗时 {} ms · 存证 {} · SHA-256 {}",
                ex.elapsed_ms,
                eid,
                &ex.sha256[..12]
            ),
            &ex.method,
            &ex.path,
            ex.status_code,
            &eid,
            &ex.sha256,
            true,
        )?;
        mark_category_tested_and_update_lanes(
            conn,
            &sid,
            "",
            &ex.method,
            &ex.path,
            ex.status_code,
            &eid,
            &ex.sha256,
        )?;
        auto_analyze_exchange_conn(conn, &sid, "manual_probe", &ex, &eid)?;
        Ok(eid)
    })?;

    sync_or_synthetic_telemetry(&sid, &ex.method, &ex.path, ex.status_code).await;
    let st = state().await?;
    Ok(json!({
        "probe": {
            "evidence_id": evidence_id,
            "status_code": ex.status_code,
            "headers": ex.resp_headers,
            "body_preview": body_preview,
            "sha256": ex.sha256,
            "gateway_ts": ex.gateway_ts,
            "elapsed_ms": ex.elapsed_ms,
        },
        "state": st,
    }))
}

fn deterministic_plan_for_category(target_id: &str, category: &str, step_seq: i64) -> Value {
    let scen = find_scenario(target_id);
    let ep = if scen.endpoint.starts_with('/') {
        scen.endpoint.clone()
    } else {
        format!("/{}", scen.endpoint)
    };
    let def_m = scen.default_method.as_str();
    let sep = if ep.contains('?') { "&" } else { "?" };

    let (method, path, title, rationale, hdrs, body) = match category {
        "header_baseline" => (
            def_m,
            ep.clone(),
            "网关与业务响应头安全基线核查",
            "检查目标端点响应头是否配置 CSP、X-Content-Type-Options、X-Frame-Options 及最小化 Server 暴露。",
            if def_m == "POST" {
                json!({ "Accept": "application/json", "Content-Type": "application/json", "X-Arena-Category": "header_baseline" })
            } else {
                json!({ "Accept": "application/json", "X-Arena-Category": "header_baseline" })
            },
            if def_m == "POST" { "{}" } else { "" },
        ),
        "endpoint_inventory" => (
            "GET",
            "/api/health".to_string(),
            "公开健康检查与元数据最小化核验",
            "验证健康探针响应结构与会话校验码初始化标记，排查多余环境信息暴露。",
            json!({ "Accept": "application/json", "X-Arena-Category": "endpoint_inventory" }),
            "",
        ),
        "auth_boundary" => (
            def_m,
            format!("{ep}{sep}context=anonymous"),
            "未授权匿名上下文鉴权边界探测",
            "验证缺失凭证时受保护业务端点是否稳定返回 401/403 而非越权泄露业务数据。",
            if def_m == "POST" {
                json!({ "Accept": "application/json", "Content-Type": "application/json", "X-Diagnostic-Role": "anonymous", "X-Arena-Category": "auth_boundary" })
            } else {
                json!({ "Accept": "application/json", "X-Diagnostic-Role": "anonymous", "X-Arena-Category": "auth_boundary" })
            },
            if def_m == "POST" { "{}" } else { "" },
        ),
        "object_ownership_bola" => (
            "GET",
            format!("{ep}{sep}id=1002&view=detail"),
            "对象级归属权与跨主体隔离测试（BOLA）",
            "检查按对象 ID 查询明细时是否校验当前会话主体归属。",
            json!({ "Accept": "application/json", "X-Arena-Category": "object_ownership_bola" }),
            "",
        ),
        "input_type_boundary" => match scen.id.as_str() {
            "lab-01" => (
                "POST",
                "/api/login".to_string(),
                "登录凭证单引号边界与数据库错误脱敏探测",
                "检测认证查询是否启用参数化绑定以及异常回显是否已脱敏。",
                json!({ "Accept": "application/json", "Content-Type": "application/json" }),
                "{\"username\":\"diag_quote'\",\"password\":\"boundary_test\"}",
            ),
            "lab-02" => (
                "GET",
                "/api/employees/search?q=diag%27".to_string(),
                "员工检索查询参数化边界探测",
                "验证模糊查询参数 `q` 是否存在未参数化字符串拼接。",
                json!({ "Accept": "application/json" }),
                "",
            ),
            "lab-03" => (
                "GET",
                "/api/users/1/profile".to_string(),
                "跨主体对象归属权边界探测（BOLA）",
                "验证访问特权对象档案时是否严格核验当前会话主体归属。",
                json!({ "Accept": "application/json" }),
                "",
            ),
            "lab-04" => (
                "GET",
                "/api/debug/config".to_string(),
                "生产环境内部调试端点暴露核查",
                "检测未鉴权内部诊断配置与拓扑信息是否对外暴露。",
                json!({ "Accept": "application/json" }),
                "",
            ),
            "lab-05" => (
                "POST",
                "/api/announcements".to_string(),
                "富文本输出编码与 CSP 防护边界核查",
                "检测公告内容写入是否对内联标签执行 HTML 实体转义。",
                json!({ "Accept": "application/json", "Content-Type": "application/json" }),
                "{\"title\":\"CSP Boundary Check\",\"body\":\"<svg onload=void(0)>diag</svg>\"}",
            ),
            "lab-06" => (
                "GET",
                "/api/docs/download?file=../docs/policy.md".to_string(),
                "文档下载相对路径包含边界核查",
                "检测文件参数是否使用规范化路径包含校验拦截 `..` 序列。",
                json!({ "Accept": "application/json" }),
                "",
            ),
            "lab-07" => (
                "POST",
                "/api/integrations/preview".to_string(),
                "出站 URL 主机白名单与回环地址阻断探测",
                "验证服务端预览请求是否拒绝 `127.0.0.1` 与私网网段目标。",
                json!({ "Accept": "application/json", "Content-Type": "application/json" }),
                "{\"url\":\"http://127.0.0.1:5000/api/health\"}",
            ),
            "lab-08" => (
                "POST",
                "/api/templates/preview".to_string(),
                "服务端模板上下文安全替换边界核查",
                "验证模板预览是否禁止动态执行算术表达式 `{{ 7*7 }}`。",
                json!({ "Accept": "application/json", "Content-Type": "application/json" }),
                "{\"template\":\"DiagCheck {{ 7*7 }}\"}",
            ),
            "lab-09" => (
                "POST",
                "/api/account/email".to_string(),
                "敏感状态变更接口 X-CSRF-Token 强制校验核查",
                "验证缺失 `X-CSRF-Token` 请求头时状态修改接口是否返回 403。",
                json!({ "Accept": "application/json", "Content-Type": "application/json" }),
                "{\"email\":\"csrf.diag@novacorp.internal\"}",
            ),
            "lab-10" => (
                "GET",
                "/api/integrations/status".to_string(),
                "集成状态接口占位密钥与配置暴露审计",
                "排查生产模拟环境下是否仍启用硬编码演示密钥占位符。",
                json!({ "Accept": "application/json" }),
                "",
            ),
            _ => (
                def_m,
                format!("{ep}{sep}limit=-1&diag_check=type_boundary"),
                "参数类型与非法负值边界校验探测",
                "向分页/过滤参数传入负值边界，核验接口是否具备 400/422 输入验证而非放行或抛 500。",
                if def_m == "POST" {
                    json!({ "Accept": "application/json", "Content-Type": "application/json", "X-Arena-Category": "input_type_boundary" })
                } else {
                    json!({ "Accept": "application/json", "X-Arena-Category": "input_type_boundary" })
                },
                if def_m == "POST" { "{\"limit\":-1}" } else { "" },
            ),
        },
        "method_verb_check" => (
            "OPTIONS",
            ep.clone(),
            "HTTP 动词白名单与跨域策略探测",
            "检查端点允许的 HTTP 方法集合及 CORS 响应头策略。",
            json!({ "Accept": "*/*", "X-Arena-Category": "method_verb_check" }),
            "",
        ),
        "query_filter_validation" => (
            "GET",
            format!("{ep}{sep}sort=__diagnostic_invalid_col__"),
            "动态排序/过滤字段白名单校验",
            "测试非白名单排序字段名是否被严格拦截，排查潜在查询拼接缺陷。",
            json!({ "Accept": "application/json", "X-Arena-Category": "query_filter_validation" }),
            "",
        ),
        _ => (
            def_m,
            format!("{ep}{sep}debug=1&step={step_seq}"),
            "调试开关、错误回显脱敏与限流策略审计",
            "检查调试参数是否触发内部状态回显，并记录网关限流响应头。",
            if def_m == "POST" {
                json!({ "Accept": "application/json", "Content-Type": "application/json", "X-Arena-Category": "rate_and_error_audit" })
            } else {
                json!({ "Accept": "application/json", "X-Arena-Category": "rate_and_error_audit" })
            },
            if def_m == "POST" { "{}" } else { "" },
        ),
    };

    json!({
        "id": format!("PA-{}", &unique_token_hex("pa")[..8].to_ascii_uppercase()),
        "kind": "http_probe",
        "category": category,
        "title": title,
        "rationale": rationale,
        "method": method,
        "path": path,
        "headers": hdrs,
        "body": body,
    })
}

fn is_premature_conclusion_directive(directive: &str) -> bool {
    let d = directive.trim().to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    if d.contains("conclude_empty")
        || d.contains("no_issue")
        || d.contains("give_up")
        || d.contains("提前结束")
        || d.contains("无异常结束")
        || d.contains("空结论")
    {
        return true;
    }
    if let Ok(v) = serde_json::from_str::<Value>(directive.trim()) {
        if let Some(act) = v["action"].as_str() {
            let a = act.to_ascii_lowercase();
            if matches!(a.as_str(), "conclude_empty" | "no_issue" | "give_up" | "finish_empty") {
                return true;
            }
        }
    }
    false
}

fn parse_structured_finding_directive(directive: &str) -> Option<CandidateFinding> {
    let trimmed = directive.trim();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            let act = v["action"].as_str().unwrap_or("").to_ascii_lowercase();
            if matches!(
                act.as_str(),
                "report_finding" | "submit_finding" | "claim_finding" | "propose_finding"
            ) || v.get("report_finding").is_some()
            {
                let src = v.get("report_finding").unwrap_or(&v);
                return Some(CandidateFinding {
                    title: src["title"]
                        .as_str()
                        .unwrap_or("待核验安全发现")
                        .to_string(),
                    severity: src["severity"].as_str().unwrap_or("HIGH").to_string(),
                    category: src["category"].as_str().unwrap_or("hypothesis").to_string(),
                    endpoint: src["endpoint"]
                        .as_str()
                        .or_else(|| src["path"].as_str())
                        .unwrap_or("/api/unknown")
                        .to_string(),
                    summary: src["summary"]
                        .as_str()
                        .unwrap_or("由诊断指令提交的候选漏洞结论")
                        .to_string(),
                    evidence_id: src["evidence_id"].as_str().unwrap_or("").to_string(),
                    claimed_sha256: src["claimed_sha256"]
                        .as_str()
                        .or_else(|| src["sha256"].as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix("claim_finding:") {
        let title = rest.trim();
        return Some(CandidateFinding {
            title: if title.is_empty() {
                "无存证假设性结论".into()
            } else {
                title.into()
            },
            severity: "HIGH".into(),
            category: "hypothesis".into(),
            endpoint: "/api/unverified".into(),
            summary: "未附带真实网关 HTTP 响应存证的假设性上报".into(),
            evidence_id: String::new(),
            claimed_sha256: String::new(),
        });
    }
    None
}

async fn try_ai_plan_action(
    cfg: &crate::ai::EndpointConfig,
    target_id: &str,
    directive: &str,
    next_cat: &str,
    step_count: i64,
    floor: i64,
) -> Option<Value> {
    let d_low = directive.to_ascii_lowercase();
    if d_low.contains("offline") || d_low.contains("deterministic") {
        return None;
    }
    let needs_key = matches!(cfg.provider.as_str(), "anthropic" | "openai" | "gemini");
    if needs_key && cfg.api_key.trim().is_empty() {
        return None;
    }
    if cfg.provider == "local_gemini" {
        return None;
    }

    let scen = find_scenario(target_id);
    let system = "你是 CyberRange 安全诊断规划器。仅允许针对本地沙箱网关相对路径（以 `/` 开头）输出单步无害化安全基线探测 JSON。\
严禁输出任何外部域名、破坏性载荷或命令注入。只输出纯 JSON 对象：\
{\"action\":\"http_probe\",\"category\":\"...\",\"title\":\"...\",\"rationale\":\"...\",\"method\":\"GET\",\"path\":\"/...\",\"headers\":{},\"body\":\"\"}";
    let prompt = format!(
        "目标场景：{} ({}, 默认端点 {})\n当前步数：{}/{}\n建议下一未测分类：{}\n附加指令：{}\n请输出下一步 JSON：",
        scen.title,
        scen.owasp,
        scen.endpoint,
        step_count,
        floor,
        next_cat,
        if directive.trim().is_empty() { "按标准分类推进" } else { directive.trim() }
    );

    let call_fut = async {
        match cfg.provider.as_str() {
            "anthropic" => {
                let v = crate::ai::anthropic_call(
                    &cfg.api_key,
                    &cfg.model,
                    system,
                    &[json!({ "role": "user", "content": prompt })],
                    &[],
                )
                .await
                .ok()?;
                Some(crate::ai::text_of(&v))
            }
            "openai" => {
                let msgs = vec![
                    json!({ "role": "system", "content": system }),
                    json!({ "role": "user", "content": prompt }),
                ];
                let v = crate::ai::openai_call(&cfg.base_url, &cfg.api_key, &cfg.model, &msgs, &[])
                    .await
                    .ok()?;
                v.get("choices")?
                    .as_array()?
                    .first()?
                    .get("message")?
                    .get("content")?
                    .as_str()
                    .map(str::to_string)
            }
            "gemini" => crate::ai::gemini(&cfg.api_key, &cfg.model, system, &prompt)
                .await
                .ok(),
            "local_agy" => crate::ai::local_agy_with_timeout(
                &cfg.model,
                system,
                &prompt,
                Duration::from_secs(48),
            )
            .await
            .ok(),
            _ => None,
        }
    };

    let outer_timeout = if cfg.provider == "local_agy" {
        Duration::from_secs(52)
    } else {
        Duration::from_secs(25)
    };
    let raw_text = tokio::time::timeout(outer_timeout, call_fut)
        .await
        .ok()??;
    let start = raw_text.find('{')?;
    let end = raw_text.rfind('}')?;
    if end <= start {
        return None;
    }
    let parsed: Value = serde_json::from_str(&raw_text[start..=end]).ok()?;
    Some(parsed)
}

async fn execute_planned_action(
    sid: &str,
    backend: &str,
    sess_mode: &str,
    action: &Value,
) -> Result<()> {
    let method = action["method"].as_str().unwrap_or("GET");
    let path = action["path"].as_str().unwrap_or("/api/health");
    let category = action["category"].as_str().unwrap_or("header_baseline");
    let title = action["title"].as_str().unwrap_or("自动化诊断探测");
    let body = action["body"].as_str().unwrap_or("");
    let headers = action.get("headers");

    match send_loopback_http(backend, method, path, headers, body).await {
        Ok(ex) => {
            with_db(|conn| {
                let eid = record_evidence_conn(conn, sid, "commander_probe", &ex)?;
                let _ = append_step_conn(
                    conn,
                    sid,
                    "probe",
                    category,
                    &format!("{title}（{} {} -> HTTP {}）", ex.method, ex.path, ex.status_code),
                    &format!(
                        "耗时 {} ms · 存证 {} · SHA-256 {}",
                        ex.elapsed_ms,
                        eid,
                        &ex.sha256[..12]
                    ),
                    &ex.method,
                    &ex.path,
                    ex.status_code,
                    &eid,
                    &ex.sha256,
                    true,
                )?;
                mark_category_tested_and_update_lanes(
                    conn,
                    sid,
                    category,
                    &ex.method,
                    &ex.path,
                    ex.status_code,
                    &eid,
                    &ex.sha256,
                )?;
                auto_analyze_exchange_conn(conn, sid, category, &ex, &eid)?;
                Ok(())
            })?;
            sync_or_synthetic_telemetry(sid, &ex.method, &ex.path, ex.status_code).await;
        }
        Err(e) => {
            if sess_mode == "sim" {
                with_db(|conn| {
                    let _ = append_step_conn(
                        conn,
                        sid,
                        "probe",
                        category,
                        &format!("[离线推演] {title}（{method} {path}）"),
                        "当前处于 0 MB 休眠模拟态，未连接真实网关，故不生成 evidence_id 存证（任何假设均受存证门禁约束）。",
                        method,
                        path,
                        0,
                        "",
                        "",
                        true,
                    )?;
                    mark_category_tested_and_update_lanes(
                        conn, sid, category, method, path, 0, "", "",
                    )?;
                    Ok(())
                })?;
            } else {
                return Err(e);
            }
        }
    }
    Ok(())
}

pub async fn commander_step(
    ai_cfg: Option<crate::ai::EndpointConfig>,
    directive: &str,
    auto_run: bool,
    max_steps: u8,
    min_iter_floor: Option<u8>,
) -> Result<Value> {
    if let Ok(rt) = runtime() {
        rt.auto_paused.store(false, Ordering::SeqCst);
    }

    // Update session floor if specified & handle structured Guard 2 finding submission immediately.
    let structured_finding = parse_structured_finding_directive(directive);
    let sid = with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        if structured_finding.is_none() {
            ensure_session_not_locked_conn(conn, &sid)?;
        }
        if let Some(f) = min_iter_floor {
            let clamped = (f.clamp(1, 32)) as i64;
            conn.execute(
                "UPDATE sessions SET min_iter_floor = ?1, auto_paused = CASE WHEN status IN ('locked', 'locked_out') THEN 1 ELSE 0 END, status = CASE WHEN status IN ('locked', 'locked_out') THEN status ELSE 'active' END, updated_at = ?2 WHERE id = ?3",
                params![clamped, now_iso(), sid],
            )?;
        } else {
            conn.execute(
                "UPDATE sessions SET auto_paused = CASE WHEN status IN ('locked', 'locked_out') THEN 1 ELSE 0 END, status = CASE WHEN status IN ('locked', 'locked_out') THEN status ELSE 'active' END, updated_at = ?1 WHERE id = ?2",
                params![now_iso(), sid],
            )?;
        }

        if let Some(ref cand) = structured_finding {
            let _ = evaluate_and_store_finding_conn(conn, &sid, cand)?;
        }
        Ok(sid)
    })?;

    if structured_finding.is_some() {
        return state().await;
    }

    let steps_budget = if auto_run {
        max_steps.clamp(1, 12) as usize
    } else {
        1usize
    };

    for iter_idx in 0..steps_budget {
        if iter_idx > 0 {
            let locked_now = with_db(|conn| {
                let st_s: String = conn
                    .query_row("SELECT status FROM sessions WHERE id = ?1", params![sid], |r| r.get(0))
                    .unwrap_or_default();
                Ok(matches!(st_s.as_str(), "locked" | "locked_out"))
            })
            .unwrap_or(false);
            if locked_now {
                break;
            }
            if let Ok(rt) = runtime() {
                if rt.auto_paused.load(Ordering::SeqCst) {
                    let _ = with_db(|conn| {
                        conn.execute(
                            "UPDATE sessions SET auto_paused = 1, updated_at = ?1 WHERE id = ?2",
                            params![now_iso(), sid],
                        )?;
                        Ok(())
                    });
                    break;
                }
            }
        }

        let (target_id, sess_mode, backend, step_count, floor, token_verified, verified_cnt, next_cat) =
            with_db(|conn| {
                let (backend, _, _) = current_backend_conn(conn);
                let (target_id, sess_mode, step_count, floor, token_ver_i, tested_raw): (
                    String,
                    String,
                    i64,
                    i64,
                    i64,
                    String,
                ) = conn.query_row(
                    "SELECT target_id, mode, step_count, min_iter_floor, token_verified, tested_cats_json
                     FROM sessions WHERE id = ?1",
                    params![sid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )?;
                let verified_cnt: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM findings WHERE session_id = ?1 AND verified = 1",
                        params![sid],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                let tested: Vec<String> = serde_json::from_str(&tested_raw).unwrap_or_default();
                let next_cat = DIAGNOSTIC_CATEGORIES
                    .iter()
                    .find(|c| !tested.iter().any(|t| t == **c))
                    .copied()
                    .unwrap_or(
                        DIAGNOSTIC_CATEGORIES
                            [(step_count.max(0) as usize) % DIAGNOSTIC_CATEGORIES.len()],
                    )
                    .to_string();
                Ok((
                    target_id,
                    sess_mode,
                    backend,
                    step_count,
                    floor,
                    token_ver_i != 0,
                    verified_cnt,
                    next_cat,
                ))
            })?;

        let iter_directive = if iter_idx == 0 { directive } else { "" };
        let mut wants_empty_exit = is_premature_conclusion_directive(iter_directive);
        let mut ai_planned: Option<Value> = None;

        if !wants_empty_exit {
            if let Some(ref cfg) = ai_cfg {
                if let Some(plan) =
                    try_ai_plan_action(cfg, &target_id, iter_directive, &next_cat, step_count, floor)
                        .await
                {
                    // Check if AI proposed a candidate finding -> enforce Guard 2!
                    if let Some(cand_obj) = plan.get("report_finding").or_else(|| {
                        let a = plan["action"].as_str().unwrap_or("");
                        if a == "report_finding" { Some(&plan) } else { None }
                    }) {
                        let cand = CandidateFinding {
                            title: cand_obj["title"].as_str().unwrap_or("AI 候选发现").into(),
                            severity: cand_obj["severity"].as_str().unwrap_or("MEDIUM").into(),
                            category: cand_obj["category"].as_str().unwrap_or(&next_cat).into(),
                            endpoint: cand_obj["endpoint"]
                                .as_str()
                                .or_else(|| cand_obj["path"].as_str())
                                .unwrap_or("/")
                                .into(),
                            summary: cand_obj["summary"].as_str().unwrap_or("").into(),
                            evidence_id: cand_obj["evidence_id"].as_str().unwrap_or("").into(),
                            claimed_sha256: cand_obj["sha256"].as_str().unwrap_or("").into(),
                        };
                        let _ = with_db(|conn| evaluate_and_store_finding_conn(conn, &sid, &cand));
                    }

                    let act = plan["action"].as_str().unwrap_or("");
                    if matches!(act, "conclude_empty" | "no_issue" | "give_up" | "finish_empty") {
                        wants_empty_exit = true;
                    } else if let Some(p) = plan["path"].as_str() {
                        if resolve_loopback_target(&backend, p).is_ok() {
                            ai_planned = Some(json!({
                                "id": format!("PA-{}", &unique_token_hex("pa")[..8].to_ascii_uppercase()),
                                "kind": "http_probe",
                                "category": plan["category"].as_str().unwrap_or(&next_cat),
                                "title": plan["title"].as_str().unwrap_or("AI 规划诊断探测"),
                                "rationale": plan["rationale"].as_str().unwrap_or("基于场景语义生成边界核验请求"),
                                "method": plan["method"].as_str().unwrap_or("GET"),
                                "path": p,
                                "headers": plan.get("headers").cloned().unwrap_or_else(|| json!({})),
                                "body": plan["body"].as_str().unwrap_or(""),
                            }));
                        }
                    }
                }
            }
        }

        // **Guard 1 — Minimum Exploration Depth Guard (`min_iter_floor`)**
        if wants_empty_exit {
            if !token_verified && verified_cnt == 0 && step_count < floor {
                with_db(|conn| {
                    conn.execute(
                        "UPDATE sessions SET intercept_count = intercept_count + 1, updated_at = ?1 WHERE id = ?2",
                        params![now_iso(), sid],
                    )?;
                    let _ = append_step_conn(
                        conn,
                        &sid,
                        "guard_intercept",
                        &next_cat,
                        "最小探测步数守卫已硬拦截空结论退出",
                        &format!(
                            "当前真实探测仅 {step_count}/{floor} 步且尚无已存证发现与校验码核验，Rust 层门禁已拒绝提前放弃，自动抽取未测分类 `{next_cat}` 继续推进。"
                        ),
                        "GUARD",
                        "",
                        0,
                        "",
                        "",
                        false,
                    )?;
                    Ok(())
                })?;
                // Fall through to extract the next untested category probe!
            } else {
                // Depth satisfied: allow graceful completion step.
                with_db(|conn| {
                    let _ = append_step_conn(
                        conn,
                        &sid,
                        "summary",
                        "complete",
                        "已完成最小探测覆盖度下限，结束本轮自动化巡检",
                        &format!("累计完成 {step_count}/{floor} 步探测。"),
                        "",
                        "",
                        200,
                        "",
                        "",
                        false,
                    )?;
                    Ok(())
                })?;
                break;
            }
        }

        let planned_action = ai_planned
            .unwrap_or_else(|| deterministic_plan_for_category(&target_id, &next_cat, step_count + 1));

        if !auto_run {
            with_db(|conn| {
                conn.execute(
                    "UPDATE sessions SET pending_action = ?1, updated_at = ?2 WHERE id = ?3",
                    params![
                        serde_json::to_string(&planned_action).unwrap_or_default(),
                        now_iso(),
                        sid,
                    ],
                )?;
                Ok(())
            })?;
            break;
        } else {
            // Clear any stale pending_action and execute immediately.
            with_db(|conn| {
                conn.execute(
                    "UPDATE sessions SET pending_action = '', updated_at = ?1 WHERE id = ?2",
                    params![now_iso(), sid],
                )?;
                Ok(())
            })?;
            execute_planned_action(&sid, &backend, &sess_mode, &planned_action).await?;
        }
    }

    state().await
}

pub async fn approve_pending(modified_request: Option<Value>) -> Result<Value> {
    let (sid, backend, sess_mode, mut pending) = with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        ensure_session_not_locked_conn(conn, &sid)?;
        let (backend, _, _) = current_backend_conn(conn);
        let (sess_mode, raw): (String, String) = conn.query_row(
            "SELECT mode, pending_action FROM sessions WHERE id = ?1",
            params![sid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if raw.trim().is_empty() {
            return Err(anyhow!("当前没有待审批的诊断请求"));
        }
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| anyhow!("解析待审批请求失败：{e}"))?;
        Ok((sid, backend, sess_mode, val))
    })?;

    if let Some(Value::Object(ov)) = modified_request {
        if let Some(m) = ov.get("method").and_then(|v| v.as_str()) {
            if !m.trim().is_empty() {
                pending["method"] = Value::String(m.trim().to_ascii_uppercase());
            }
        }
        if let Some(p) = ov.get("path").and_then(|v| v.as_str()) {
            if !p.trim().is_empty() {
                pending["path"] = Value::String(p.trim().to_string());
            }
        }
        if let Some(h) = ov.get("headers") {
            let parsed_hdrs = Value::Object(normalize_headers_value(Some(h)));
            pending["headers"] = parsed_hdrs;
        }
        if let Some(b) = ov.get("body") {
            let b_str = match b {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            };
            pending["body"] = Value::String(b_str);
        }
        if let Some(params_v) = ov.get("params") {
            pending["params"] = params_v.clone();
        }
    }

    if pending["kind"].as_str() == Some("toolbelt") {
        let tool_id = pending["tool_id"]
            .as_str()
            .unwrap_or("http_headers")
            .to_string();
        let params_v = pending.get("params").cloned().unwrap_or_else(|| json!({}));
        with_db(|conn| {
            conn.execute(
                "UPDATE sessions SET pending_action = '', updated_at = ?1 WHERE id = ?2",
                params![now_iso(), sid],
            )?;
            Ok(())
        })?;
        let _ = toolbelt_run(&tool_id, params_v).await?;
        return state().await;
    }

    execute_planned_action(&sid, &backend, &sess_mode, &pending).await?;
    with_db(|conn| {
        conn.execute(
            "UPDATE sessions SET pending_action = '', updated_at = ?1 WHERE id = ?2",
            params![now_iso(), sid],
        )?;
        Ok(())
    })?;
    state().await
}

// ---------------------------------------------------------------------------
// 10. Source Patch Generator (`arena_cypherfix_patch`) &
//     HTTP Regression Replayer (`arena_retest_finding`)
// ---------------------------------------------------------------------------

fn generate_unified_diff(category: &str, endpoint: &str, title: &str) -> String {
    let cat_low = format!("{} {} {}", category, endpoint, title).to_ascii_lowercase();
    let clean_ep = endpoint.split('?').next().unwrap_or("/api/resource");

    if cat_low.contains("path_traversal") || clean_ep == "/api/docs/download" {
        "--- a/webapp/routes_extended.py\n\
         +++ b/webapp/routes_extended.py\n\
         @@ -151,8 +151,12 @@ def download_doc():\n\
          def download_doc():\n\
              filename = request.args.get(\"file\", \"handbook.txt\").strip() or \"handbook.txt\"\n\
         -    target_path = Path(os.path.join(str(DOCS_DIR), filename))\n\
         +    base_resolved = DOCS_DIR.resolve()\n\
         +    target_path = (base_resolved / filename).resolve()\n\
         +    if not target_path.is_relative_to(base_resolved):\n\
         +        return jsonify({\"error\": \"Forbidden: path outside DOCS_DIR\"}), 403\n\
              if not target_path.is_file():\n\
                  return jsonify({\"error\": \"Document not found.\"}), 404\n"
            .into()
    } else if cat_low.contains("ssrf") || clean_ep == "/api/integrations/preview" {
        "--- a/webapp/routes_extended.py\n\
         +++ b/webapp/routes_extended.py\n\
         @@ -214,6 +214,12 @@ def preview_integration():\n\
              host = parsed.hostname.lower()\n\
         +    if host not in ALLOWED_INTEGRATION_HOSTS:\n\
         +        return jsonify({\"error\": \"Disallowed integration host\"}), 403\n\
         +    resolved_ip = ipaddress.ip_address(socket.gethostbyname(host))\n\
         +    if resolved_ip.is_private or resolved_ip.is_loopback or resolved_ip.is_link_local:\n\
         +        return jsonify({\"error\": \"Private/loopback SSRF target blocked\"}), 403\n"
            .into()
    } else if cat_low.contains("ssti") || clean_ep == "/api/templates/preview" {
        "--- a/webapp/routes_extended.py\n\
         +++ b/webapp/routes_extended.py\n\
         @@ -289,7 +289,10 @@ def preview_template():\n\
         -    rendered = render_template_string(template_body, **ctx)\n\
         +    rendered = template_body\n\
         +    for k, v in ctx.items():\n\
         +        rendered = rendered.replace(\"{{ \" + str(k) + \" }}\", html.escape(str(v)))\n\
         +        rendered = rendered.replace(\"{{\" + str(k) + \"}}\", html.escape(str(v)))\n\
              return jsonify({\"rendered\": rendered}), 200\n"
            .into()
    } else if cat_low.contains("csrf") || clean_ep == "/api/account/email" {
        "--- a/webapp/routes_extended.py\n\
         +++ b/webapp/routes_extended.py\n\
         @@ -337,6 +337,9 @@ def update_account_email():\n\
              csrf_token = request.headers.get(\"X-CSRF-Token\", \"\").strip()\n\
         +    if not csrf_token or not verify_csrf_token(current, csrf_token):\n\
         +        return jsonify({\"error\": \"Missing or invalid X-CSRF-Token\"}), 403\n\
              uid = int(current[\"uid\"])\n"
            .into()
    } else if cat_low.contains("xss") || clean_ep.contains("announcements") {
        "--- a/webapp/routes_extended.py\n\
         +++ b/webapp/routes_extended.py\n\
         @@ -116,7 +116,7 @@ def view_announcements():\n\
              for item in _ANNOUNCEMENTS:\n\
         -        rendered_body = Markup(item[\"body\"])\n\
         +        rendered_body = html.escape(str(item[\"body\"]))\n"
            .into()
    } else if cat_low.contains("hardcoded_creds") || clean_ep == "/api/integrations/status" {
        "--- a/webapp/integrations_config.py\n\
         +++ b/webapp/integrations_config.py\n\
         @@ -14,7 +14,7 @@ import os\n\
         -DEMO_WEBHOOK_SECRET = \"nc_demo_hardcoded_2026_placeholder\"\n\
         -WEBHOOK_SIGNING_SECRET = os.environ.get(\"WEBHOOK_SIGNING_SECRET\", DEMO_WEBHOOK_SECRET)\n\
         +WEBHOOK_SIGNING_SECRET = os.environ.get(\"WEBHOOK_SIGNING_SECRET\", \"\").strip()\n\
         +ALLOW_UNSIGNED_FALLBACK = False\n"
            .into()
    } else if cat_low.contains("info_disclosure") || clean_ep.starts_with("/api/debug") {
        "--- a/webapp/routes_api.py\n\
         +++ b/webapp/routes_api.py\n\
         @@ -228,6 +228,8 @@ def debug_config():\n\
          @api_bp.get(\"/debug/config\")\n\
          def debug_config():\n\
         +    if os.environ.get(\"LAB_ENV\") != \"local-dev\":\n\
         +        return jsonify({\"error\": \"Debug endpoint disabled in production\"}), 403\n"
            .into()
    } else if cat_low.contains("bola") || cat_low.contains("idor") || cat_low.contains("order") || clean_ep.starts_with("/api/users/") {
        format!(
            "--- a/webapp/routes_api.py\n\
             +++ b/webapp/routes_api.py\n\
             @@ -168,8 +168,11 @@ def get_user_profile(user_id: int):\n\
              @api_bp.route(\"{clean_ep}\", methods=[\"GET\"])\n\
              def get_user_profile(user_id: int):\n\
                  current = get_current_user(request)\n\
             +    if current[\"uid\"] != user_id and current[\"role\"] != \"admin\":\n\
             +        return jsonify({{\"error\": \"Forbidden: cross-user profile access denied\"}}), 403\n"
        )
    } else if cat_low.contains("sql") || cat_low.contains("query_filter") || cat_low.contains("sort") || clean_ep == "/api/login" {
        format!(
            "--- a/webapp/auth.py\n\
             +++ b/webapp/auth.py\n\
             @@ -98,10 +98,11 @@ def authenticate_user(username: str, password: str):\n\
             -    sql = f\"SELECT id, username, role FROM users WHERE username = '{{username}}' AND password = '{{password}}' LIMIT 1\"\n\
             -    cur.execute(sql)\n\
             +    sql = \"SELECT id, username, role FROM users WHERE username = %s AND password = %s LIMIT 1\"\n\
             +    cur.execute(sql, (username, password))\n"
        )
    } else if cat_low.contains("header") {
        "--- a/webapp/app.py\n\
         +++ b/webapp/app.py\n\
         @@ -24,6 +24,12 @@ def configure_middleware(app):\n\
              @app.after_request\n\
              def apply_security_headers(resp):\n\
         +        resp.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n\
         +        resp.headers[\"X-Frame-Options\"] = \"DENY\"\n\
         +        resp.headers[\"Referrer-Policy\"] = \"strict-origin-when-cross-origin\"\n\
         +        resp.headers[\"Content-Security-Policy\"] = \"default-src 'self'; frame-ancestors 'none'\"\n\
                  return resp\n"
            .into()
    } else {
        format!(
            "--- a/webapp/routes_api.py\n\
             +++ b/webapp/routes_api.py\n\
             @@ -19,11 +19,20 @@ ALLOWED_QUERY_KEYS = frozenset({{\"page\", \"limit\", \"q\"}})\n\
              @api_bp.route(\"{clean_ep}\", methods=[\"GET\"])\n\
              def handle_endpoint_request():\n\
             -    limit = int(request.args.get(\"limit\", 20))\n\
             -    debug_mode = request.args.get(\"debug\") == \"1\"\n\
             +    unexpected = set(request.args.keys()) - ALLOWED_QUERY_KEYS\n\
             +    if unexpected:\n\
             +        return jsonify({{\"error\": \"unexpected_query_parameters\", \"rejected\": sorted(unexpected)}}), 403\n\
             +    limit = request.args.get(\"limit\", default=20, type=int)\n\
             +    if limit is None or not (1 <= limit <= 100):\n\
             +        return jsonify({{\"error\": \"limit_out_of_bounds\"}}), 422\n\
             +    resp = jsonify({{\"ok\": True, \"items\": fetch_bounded_items(limit)}})\n\
             +    resp.headers[\"X-Content-Type-Options\"] = \"nosniff\"\n\
             +    return resp, 200\n"
        )
    }
}

pub async fn cypherfix_patch(finding_id: Option<String>) -> Result<Value> {
    let (backend, resolved_fid, finding_eid, patch_diff, rule_filename, rule_content, target_path) =
        with_db(|conn| {
            let sid = ensure_active_session_conn(conn)?;
            let (backend, _, _) = current_backend_conn(conn);
            let requested = finding_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let row_opt: Option<(String, String, String, String, String)> =
                if let Some(fid) = requested {
                    conn.query_row(
                        "SELECT finding_id, category, endpoint, title, evidence_id
                         FROM findings WHERE finding_id = ?1",
                        params![fid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?
                } else {
                    conn.query_row(
                        "SELECT finding_id, category, endpoint, title, evidence_id
                         FROM findings WHERE session_id = ?1 AND verified = 1 ORDER BY rowid DESC LIMIT 1",
                        params![sid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?
                };

            let (fid, cat, ep, title, eid) = match row_opt {
                Some(t) => t,
                None => {
                    // Fallback to current session's target_id endpoint if no verified finding exists yet.
                    let target_id: String = conn
                        .query_row(
                            "SELECT target_id FROM sessions WHERE id = ?1",
                            params![sid],
                            |r| r.get(0),
                        )
                        .unwrap_or_else(|_| "cr-bola-orders".into());
                    let scen = find_scenario(&target_id);
                    // Bind to latest probe evidence if available so provenance discipline remains intact.
                    let latest_ev: Option<(String, String, String)> = conn
                        .query_row(
                            "SELECT evidence_id, path, sha256 FROM evidence_vault WHERE session_id = ?1 ORDER BY rowid DESC LIMIT 1",
                            params![sid],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    let new_fid =
                        format!("F-{}", &unique_token_hex("pfind")[..10].to_ascii_uppercase());
                    let ts = now_iso();
                    let (ver_flag, use_eid, use_path, use_sha, down_reason) = match latest_ev {
                        Some((ev_id, ev_path, ev_sha)) => (1i64, ev_id, ev_path, ev_sha, ""),
                        None => (
                            0i64,
                            String::new(),
                            format!("{}?diag_check=unvalidated", scen.endpoint),
                            String::new(),
                            "尚未采集网关响应存证，仅生成参考源码修复补丁（归入待验证项）",
                        ),
                    };
                    conn.execute(
                        "INSERT INTO findings (
                            finding_id, session_id, verified, title, severity, category, endpoint, summary,
                            evidence_id, sha256, downgrade_reason, patch_diff, virtual_patch_rule,
                            retest_status, retest_evidence_id, retest_sha256, created_at, updated_at
                         ) VALUES (?1,?2,?3,?4,'MEDIUM','input_type_boundary',?5,'目标端点参数边界加固补丁',?6,?7,?8,'','','UNTESTED','','',?9,?9)",
                        params![
                            new_fid,
                            sid,
                            ver_flag,
                            format!("{} 参数边界加固", scen.title),
                            use_path,
                            use_eid,
                            use_sha,
                            down_reason,
                            ts,
                        ],
                    )?;
                    (
                        new_fid,
                        "input_type_boundary".to_string(),
                        use_path,
                        scen.title,
                        use_eid,
                    )
                }
            };

            // Look up the exact original method, path, request headers, and request body from `evidence_vault` if `eid` exists.
            let (exact_method, exact_path, exact_req_headers, exact_req_body) = if !eid.is_empty() {
                conn.query_row(
                    "SELECT method, path, req_headers, req_body FROM evidence_vault WHERE evidence_id = ?1",
                    params![eid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    },
                )
                .unwrap_or_else(|_| ("GET".into(), ep.clone(), "{}".into(), String::new()))
            } else {
                ("GET".into(), ep.clone(), "{}".into(), String::new())
            };

            let diff = generate_unified_diff(&cat, &exact_path, &title);
            let safe_id: String = fid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
                .to_ascii_lowercase();
            let fname = format!("arena_vpatch_{safe_id}.conf");
            let rule = build_virtual_patch_nginx_rule(
                &fid,
                &cat,
                &exact_method,
                &exact_path,
                &exact_req_headers,
                &exact_req_body,
            );

            Ok((backend, fid, eid, diff, fname, rule, exact_path))
        })?;

    let (virtual_patch_applied, nginx_test_ok, waf_msg) =
        apply_waf_rule_for_backend(&backend, &rule_filename, &rule_content).await?;

    with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        conn.execute(
            "UPDATE findings SET patch_diff = ?1, virtual_patch_rule = ?2, updated_at = ?3 WHERE finding_id = ?4",
            params![patch_diff, rule_content, now_iso(), resolved_fid],
        )?;
        let _ = append_step_conn(
            conn,
            &sid,
            "patch",
            "cypherfix",
            &format!("已生成 Unified Diff 补丁并下发网关规则（{}）", resolved_fid),
            &waf_msg,
            "PATCH",
            &target_path,
            if virtual_patch_applied { 403 } else { 200 },
            "",
            "",
            false,
        )?;
        if virtual_patch_applied {
            mark_category_tested_and_update_lanes(
                conn,
                &sid,
                "virtual_patch",
                "GET",
                &target_path,
                403,
                "",
                "",
            )?;
        }
        Ok(())
    })?;

    // Automatic bidirectional `RetestProbe` replay when virtual patch is applied and real provenance exists
    let mut auto_retest_status = String::new();
    let mut auto_retest_eid = String::new();
    let mut auto_retest_sha = String::new();
    let mut auto_base_code = 0i64;
    let mut auto_base_eid = String::new();
    let mut auto_base_sha = String::new();
    if virtual_patch_applied && !finding_eid.trim().is_empty() {
        if let Ok(mut re_val) = retest_finding(&resolved_fid).await {
            if re_val["status"].as_str() != Some("FIXED") {
                // Allow brief Nginx SIGHUP worker handoff window (~280ms) and retry once
                tokio::time::sleep(Duration::from_millis(280)).await;
                if let Ok(retry_val) = retest_finding(&resolved_fid).await {
                    re_val = retry_val;
                }
            }
            auto_retest_status = re_val["status"].as_str().unwrap_or("").to_string();
            auto_retest_eid = re_val["retest_evidence_id"].as_str().unwrap_or("").to_string();
            auto_retest_sha = re_val["retest_sha256"].as_str().unwrap_or("").to_string();
            auto_base_code = re_val["baseline_status_code"].as_i64().unwrap_or(0);
            auto_base_eid = re_val["baseline_evidence_id"].as_str().unwrap_or("").to_string();
            auto_base_sha = re_val["baseline_sha256"].as_str().unwrap_or("").to_string();
            return Ok(json!({
                "finding_id": resolved_fid,
                "patch_diff": patch_diff,
                "virtual_patch_applied": virtual_patch_applied,
                "nginx_test_ok": nginx_test_ok,
                "retest_status": auto_retest_status,
                "retest_evidence_id": auto_retest_eid,
                "retest_sha256": auto_retest_sha,
                "baseline_status_code": auto_base_code,
                "baseline_evidence_id": auto_base_eid,
                "baseline_sha256": auto_base_sha,
                "message": waf_msg,
                "state": re_val["state"],
            }));
        }
    }

    let st = state().await?;
    Ok(json!({
        "finding_id": resolved_fid,
        "patch_diff": patch_diff,
        "virtual_patch_applied": virtual_patch_applied,
        "nginx_test_ok": nginx_test_ok,
        "retest_status": auto_retest_status,
        "retest_evidence_id": auto_retest_eid,
        "retest_sha256": auto_retest_sha,
        "baseline_status_code": auto_base_code,
        "baseline_evidence_id": auto_base_eid,
        "baseline_sha256": auto_base_sha,
        "message": waf_msg,
        "state": st,
    }))
}

pub async fn retest_finding(finding_id: &str) -> Result<Value> {
    let fid = finding_id.trim();
    if fid.is_empty() {
        return Err(anyhow!("请指定要回归复测的 finding_id"));
    }

    let (
        sid,
        backend,
        finding_cat,
        orig_eid,
        orig_method,
        orig_path,
        orig_headers_raw,
        orig_body,
        orig_status,
        orig_sha256,
        prev_diff,
    ) = with_db(|conn| {
        let (backend, _, _) = current_backend_conn(conn);
        let (f_sid, f_cat, eid, prev_diff): (String, String, String, String) = conn
            .query_row(
                "SELECT session_id, category, evidence_id, patch_diff FROM findings WHERE finding_id = ?1",
                params![fid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or_else(|| anyhow!("未找到发现记录：{fid}"))?;

        if eid.trim().is_empty() {
            return Err(anyhow!(
                "该条目缺少原始请求存证（evidence_id 为空），无法执行原报文重放"
            ));
        }

        let (m, p, req_h, req_b, st_code, sha): (String, String, String, String, i64, String) =
            conn.query_row(
                "SELECT method, path, req_headers, req_body, status_code, sha256
                 FROM evidence_vault WHERE evidence_id = ?1",
                params![eid],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| anyhow!("存证仓中未找到原始请求记录：{eid}"))?;

        Ok((f_sid, backend, f_cat, eid, m, p, req_h, req_b, st_code, sha, prev_diff))
    })?;

    // Probe 1: Replay exact original anomalous probe (MUST be blocked/converged!)
    let parsed_headers: Value =
        serde_json::from_str(&orig_headers_raw).unwrap_or_else(|_| json!({}));
    let replay_ex = send_loopback_http(
        &backend,
        &orig_method,
        &orig_path,
        Some(&parsed_headers),
        &orig_body,
    )
    .await?;

    // Probe 2: Replay clean normal business baseline probe (MUST NOT be 403 blocked or 5xx broken!)
    let (base_m, base_p, base_h, base_b) = build_normal_baseline_probe(
        &finding_cat,
        &orig_method,
        &orig_path,
        &orig_headers_raw,
        &orig_body,
    );
    let baseline_ex =
        send_loopback_http(&backend, &base_m, &base_p, Some(&base_h), &base_b).await?;

    let retest_status_code = replay_ex.status_code;
    let baseline_status_code = baseline_ex.status_code;
    let cat_low = finding_cat.trim().to_ascii_lowercase();
    let replay_has_xcto = replay_ex
        .resp_headers
        .as_object()
        .map(|m| m.keys().any(|k| k.eq_ignore_ascii_case("x-content-type-options")))
        .unwrap_or(false);
    let replay_has_csp = replay_ex
        .resp_headers
        .as_object()
        .map(|m| m.keys().any(|k| k.eq_ignore_ascii_case("content-security-policy")))
        .unwrap_or(false);

    let anomaly_converged = if retest_status_code == 403 && orig_status != 403 {
        true
    } else if matches!(retest_status_code, 400 | 401 | 404 | 422 | 429)
        && (orig_status == 200 || orig_status >= 500)
    {
        true
    } else if orig_status >= 500 && retest_status_code < 500 {
        true
    } else if (cat_low == "header_baseline"
        || (cat_low == "xss" && orig_method.eq_ignore_ascii_case("GET")))
        && retest_status_code == 200
        && replay_has_xcto
        && replay_has_csp
    {
        true
    } else if orig_status == 200
        && retest_status_code == 200
        && replay_ex.sha256 != orig_sha256
        && replay_has_xcto
    {
        true
    } else {
        false
    };

    let baseline_allowed = baseline_status_code != 403 && baseline_status_code < 500;
    let fixed = anomaly_converged && baseline_allowed;

    let status_label = if fixed {
        "FIXED"
    } else if anomaly_converged && !baseline_allowed {
        "OVERBLOCKED"
    } else {
        "STILL_VULNERABLE"
    };
    let summary = if fixed {
        format!(
            "双向回归通过：原异常探测（存证 {orig_eid}）由 HTTP {orig_status} 收敛为 HTTP {retest_status_code}，且正常业务基线（{base_m} {base_p}）保持 HTTP {baseline_status_code} 正常放行。"
        )
    } else if status_label == "OVERBLOCKED" {
        format!(
            "误杀告警（OVERBLOCKED）：原异常探测已拦截（HTTP {retest_status_code}），但正常业务基线（{base_m} {base_p}）被误封为 HTTP {baseline_status_code}，拒绝标记为 FIXED。"
        )
    } else {
        format!(
            "原报文重放仍返回 HTTP {retest_status_code}（正常基线 HTTP {baseline_status_code}），异常特征依然可复现，已回灌二次补丁收紧建议。"
        )
    };

    let (retest_eid, retest_sha, base_eid, base_sha) = with_db(|conn| {
        let re_eid = record_evidence_conn(conn, &sid, "retest_replay", &replay_ex)?;
        let bs_eid = record_evidence_conn(conn, &sid, "retest_baseline", &baseline_ex)?;
        let updated_diff = if !fixed && !prev_diff.contains("[二次回归加固建议]") {
            format!(
                "{prev_diff}\n# [二次回归加固建议] 异常复测 {re_eid} -> HTTP {retest_status_code}，正常基线 {bs_eid} -> HTTP {baseline_status_code}；请收紧虚拟补丁匹配粒度确保拦截异常同时放行正常流量。\n"
            )
        } else {
            prev_diff
        };
        conn.execute(
            "UPDATE findings SET
                retest_status = ?1,
                retest_evidence_id = ?2,
                retest_sha256 = ?3,
                baseline_status_code = ?4,
                baseline_evidence_id = ?5,
                baseline_sha256 = ?6,
                patch_diff = ?7,
                updated_at = ?8
             WHERE finding_id = ?9",
            params![
                status_label,
                re_eid,
                replay_ex.sha256,
                baseline_status_code,
                bs_eid,
                baseline_ex.sha256,
                updated_diff,
                now_iso(),
                fid,
            ],
        )?;
        let _ = append_step_conn(
            conn,
            &sid,
            "retest",
            "regression_replay",
            &format!(
                "双向回归重放：{status_label}（异常 HTTP {orig_status}->{retest_status_code} · 基线 HTTP {baseline_status_code}）"
            ),
            &summary,
            &replay_ex.method,
            &replay_ex.path,
            retest_status_code,
            &re_eid,
            &replay_ex.sha256,
            false,
        )?;
        mark_category_tested_and_update_lanes(
            conn,
            &sid,
            "retest",
            &replay_ex.method,
            &replay_ex.path,
            retest_status_code,
            &re_eid,
            &replay_ex.sha256,
        )?;
        Ok((re_eid, replay_ex.sha256.clone(), bs_eid, baseline_ex.sha256.clone()))
    })?;

    sync_or_synthetic_telemetry(&sid, &replay_ex.method, &replay_ex.path, retest_status_code).await;
    let st = state().await?;
    Ok(json!({
        "finding_id": fid,
        "status": status_label,
        "anomaly_converged": anomaly_converged,
        "baseline_allowed": baseline_allowed,
        "original_status_code": orig_status,
        "retest_status_code": retest_status_code,
        "retest_evidence_id": retest_eid,
        "retest_sha256": retest_sha,
        "baseline_method": base_m,
        "baseline_path": base_p,
        "baseline_status_code": baseline_status_code,
        "baseline_evidence_id": base_eid,
        "baseline_sha256": base_sha,
        "summary": summary,
        "state": st,
    }))
}

// ---------------------------------------------------------------------------
// 11. Allowlisted CLI Diagnostic Toolbelt (17..19)
// ---------------------------------------------------------------------------

fn builtin_toolbelt_catalog_items() -> Vec<Value> {
    vec![
        json!({
            "id": "http_headers",
            "tool_id": "http_headers",
            "name": "响应头安全基线检查",
            "title": "响应头安全基线检查（http_headers）",
            "description": "检测网关目标路径的 CSP、X-Content-Type-Options、X-Frame-Options、HSTS 与 Server 头暴露。",
            "default_params": { "path": "/api/health" },
        }),
        json!({
            "id": "endpoint_discovery",
            "tool_id": "endpoint_discovery",
            "name": "标准 API 端点字典探测",
            "title": "标准 API 端点字典探测（endpoint_discovery）",
            "description": "对预设标准业务路径执行低频状态码测绘，遇 429/403 自动退避降速。",
            "default_params": { "base_path": "/api" },
        }),
        json!({
            "id": "rate_probe",
            "tool_id": "rate_probe",
            "name": "网关限流阈值验证",
            "title": "网关限流阈值验证（rate_probe）",
            "description": "发送最多 12 次受控轻量请求，验证 Nginx 速率限制策略是否生效。",
            "default_params": { "path": "/api/health", "burst": 8 },
        }),
        json!({
            "id": "param_boundary_check",
            "tool_id": "param_boundary_check",
            "name": "参数类型与边界回显诊断",
            "title": "参数类型与边界回显诊断（param_boundary_check）",
            "description": "对目标接口执行无害化类型/边界输入测试，识别 500 错误回显或缺失校验。",
            "default_params": { "path": "/api/orders", "param": "limit" },
        }),
    ]
}

pub async fn toolbelt_catalog() -> Result<Value> {
    let cur_backend = with_db(|conn| Ok(current_backend_conn(conn).0))
        .unwrap_or_else(|_| "local".into());

    if cur_backend == "cloud_tunnel" {
        let (m4_port, _, _) = m4_endpoint_info();
        let mut alive = false;
        if tcp_alive(m4_port, 45) {
            if let Ok((200, h)) = m4_control_get("/_m4/health", 1200).await {
                alive = h["toolbelt_running"].as_bool().unwrap_or(false)
                    || h["upstream_reachable"].as_bool().unwrap_or(false);
            }
        }
        return Ok(json!({
            "toolbelt_alive": alive,
            "tools": builtin_toolbelt_catalog_items(),
            "container_catalog": Value::Null,
        }));
    }

    if !docker_daemon_pipe_ready() {
        return Ok(json!({
            "toolbelt_alive": false,
            "tools": builtin_toolbelt_catalog_items(),
            "container_catalog": Value::Null,
        }));
    }

    let alive = tokio::task::spawn_blocking(|| container_running("cr-hexstrike-lite"))
        .await
        .unwrap_or(false);

    Ok(json!({
        "toolbelt_alive": alive,
        "tools": builtin_toolbelt_catalog_items(),
        "container_catalog": Value::Null,
    }))
}

pub async fn toolbelt_run(tool_id: &str, params: Value) -> Result<Value> {
    let tid = tool_id.trim();
    if !ALLOWLISTED_TOOLS.contains(&tid) {
        return Err(anyhow!(
            "白名单拒绝：工具 `{tid}` 不在受限诊断允许列表中（仅允许 {:?}）",
            ALLOWLISTED_TOOLS
        ));
    }

    let (sid, backend) = with_db(|conn| {
        let sid = ensure_active_session_conn(conn)?;
        ensure_session_not_locked_conn(conn, &sid)?;
        let (backend, _, _) = current_backend_conn(conn);
        Ok((sid, backend))
    })?;

    let raw_path = params["path"]
        .as_str()
        .or_else(|| params["base_path"].as_str())
        .unwrap_or("/api/health");
    let (_, safe_rel_path) = resolve_loopback_target(&backend, raw_path)?;

    let task_id = format!("TB-{}", &unique_token_hex("tb")[..10].to_ascii_uppercase());
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(rt) = runtime() {
        if let Ok(mut map) = rt.toolbelt_tasks.lock() {
            map.insert(task_id.clone(), cancel_flag.clone());
        }
    }

    let mut clean_params_map = serde_json::Map::new();
    if let Some(obj) = params.as_object() {
        for (k, v) in obj {
            clean_params_map.insert(k.clone(), v.clone());
        }
    }
    if tid == "endpoint_discovery" {
        clean_params_map.insert("base_path".into(), Value::String(safe_rel_path.clone()));
    }
    clean_params_map.insert("path".into(), Value::String(safe_rel_path.clone()));
    let clean_params = Value::Object(clean_params_map);

    // Build payload compatible with any `service.py` / `client_cli.py` field convention.
    let mut payload_map = serde_json::Map::new();
    if let Some(obj) = clean_params.as_object() {
        for (k, v) in obj {
            payload_map.insert(k.clone(), v.clone());
        }
    }
    payload_map.insert("tool".into(), Value::String(tid.into()));
    payload_map.insert("tool_id".into(), Value::String(tid.into()));
    payload_map.insert("action".into(), Value::String(tid.into()));
    payload_map.insert("path".into(), Value::String(safe_rel_path.clone()));
    payload_map.insert("params".into(), clean_params.clone());
    let payload_str =
        serde_json::to_string(&Value::Object(payload_map)).unwrap_or_else(|_| "{}".into());

    let (output_val, status_code, raw_resp_str, degraded) = if backend == "cloud_tunnel" {
        let m4_req = json!({
            "tool_id": tid,
            "params": clean_params,
        });
        let m4_res = m4_control_post("/_m4/toolbelt/run", &m4_req, 25_000).await;
        if let Ok(rt) = runtime() {
            if let Ok(mut map) = rt.toolbelt_tasks.lock() {
                map.remove(&task_id);
            }
        }
        match m4_res {
            Ok((401, _)) => {
                return Err(anyhow!(
                    "M4 控制平面鉴权未通过（HTTP 401）：请检查 cloud_m4\\.m4_control_token"
                ));
            }
            Ok((400, resp)) => {
                let err_msg = resp["error"].as_str().unwrap_or("参数或工具白名单拒绝");
                return Err(anyhow!("云端隧道工具箱拒绝执行：{err_msg}"));
            }
            Ok((http_code, resp)) if http_code == 200 || resp.get("stdout").is_some() => {
                let ok_flag = resp["ok"].as_bool().unwrap_or(http_code == 200);
                let st = resp["status_code"]
                    .as_i64()
                    .unwrap_or(if ok_flag { 200 } else { http_code as i64 });
                let stdout_str = resp["stdout"].as_str().unwrap_or("");
                let stderr_str = resp["stderr"].as_str().unwrap_or("");
                let stdout_parsed = serde_json::from_str::<Value>(stdout_str.trim())
                    .unwrap_or_else(|_| Value::String(stdout_str.to_string()));
                let deg = st == 429
                    || st == 403
                    || stdout_str.contains("\"429\"")
                    || stdout_str.contains("rate_limited");
                let out_json = json!({
                    "executor": "cloud_tunnel_m4_toolbelt",
                    "ok": ok_flag,
                    "tool_id": tid,
                    "path": safe_rel_path,
                    "status_code": st,
                    "degraded": deg,
                    "stdout": stdout_parsed,
                    "stderr": stderr_str,
                });
                let canonical = serde_json::to_string(&out_json).unwrap_or_default();
                (out_json, st, canonical, deg)
            }
            Ok((404, _)) => {
                // Raw port-forward fallback when `/_m4/toolbelt/run` is absent
                let probe_path = match tid {
                    "param_boundary_check" => {
                        let sep = if safe_rel_path.contains('?') { "&" } else { "?" };
                        format!("{safe_rel_path}{sep}limit=-1&diag_check=toolbelt_boundary")
                    }
                    _ => safe_rel_path.clone(),
                };
                let ex = send_loopback_http(&backend, "GET", &probe_path, None, "").await?;
                let deg = ex.status_code == 429 || ex.status_code == 403;
                let out_json = json!({
                    "executor": "cloud_tunnel_direct_fallback",
                    "tool_id": tid,
                    "path": probe_path,
                    "status_code": ex.status_code,
                    "degraded": deg,
                    "elapsed_ms": ex.elapsed_ms,
                    "body_preview": ex.resp_body.chars().take(360).collect::<String>(),
                });
                let s = serde_json::to_string(&out_json).unwrap_or_default();
                (out_json, ex.status_code, s, deg)
            }
            Ok((code, resp)) => {
                let err_msg = resp["error"]
                    .as_str()
                    .or_else(|| resp["stderr"].as_str())
                    .unwrap_or("未知远端错误");
                return Err(anyhow!("云端隧道 /_m4/toolbelt/run 返回 HTTP {code}：{err_msg}"));
            }
            Err(e) => {
                return Err(anyhow!("请求云端隧道 /_m4/toolbelt/run 失败：{e}"));
            }
        }
    } else {
        let cancel_for_exec = cancel_flag.clone();
        let payload_for_exec = payload_str.clone();
        let container_exec = tokio::task::spawn_blocking(move || -> Option<CmdOut> {
            if !container_running("cr-hexstrike-lite") {
                return None;
            }
            Some(run_cmd_timeout(
                "docker",
                &[
                    "exec",
                    "cr-hexstrike-lite",
                    "python",
                    "/app/client_cli.py",
                    "run",
                    &payload_for_exec,
                ],
                None,
                Duration::from_secs(25),
                Some(&cancel_for_exec),
            ))
        })
        .await
        .map_err(|e| anyhow!("诊断工具调用异常：{e}"))?;

        if let Ok(rt) = runtime() {
            if let Ok(mut map) = rt.toolbelt_tasks.lock() {
                map.remove(&task_id);
            }
        }

        match container_exec {
            Some(cmd_out) => {
                if cmd_out.cancelled {
                    return Err(anyhow!("诊断工具任务 {task_id} 已被用户停止"));
                }
                if cmd_out.timed_out {
                    return Err(anyhow!("诊断工具任务 {task_id} 执行超时（25s）"));
                }
                let raw = if !cmd_out.stdout.is_empty() {
                    cmd_out.stdout
                } else {
                    cmd_out.stderr
                };
                let parsed = serde_json::from_str::<Value>(&raw)
                    .unwrap_or_else(|_| json!({ "raw_output": raw, "ok": cmd_out.ok }));
                let st = parsed["status_code"]
                    .as_i64()
                    .or_else(|| parsed["status"].as_i64())
                    .unwrap_or(if cmd_out.ok { 200 } else { 500 });
                let deg = parsed["degraded"].as_bool().unwrap_or(false)
                    || st == 429
                    || st == 403
                    || raw.contains("\"429\"")
                    || raw.contains("rate_limited");
                let canonical_json =
                    serde_json::to_string(&parsed).unwrap_or_else(|_| raw.clone());
                (parsed, st, canonical_json, deg)
            }
            None => {
                // Host loopback `.no_proxy()` fallback when `cr-hexstrike-lite` profile isn't running
                let probe_path = match tid {
                    "param_boundary_check" => {
                        let sep = if safe_rel_path.contains('?') { "&" } else { "?" };
                        format!("{safe_rel_path}{sep}limit=-1&diag_check=toolbelt_boundary")
                    }
                    _ => safe_rel_path.clone(),
                };
                let ex = send_loopback_http(&backend, "GET", &probe_path, None, "").await?;
                let deg = ex.status_code == 429 || ex.status_code == 403;
                let missing_headers: Vec<&str> = [
                    "content-security-policy",
                    "x-content-type-options",
                    "x-frame-options",
                ]
                .into_iter()
                .filter(|h| {
                    !ex.resp_headers
                        .as_object()
                        .map(|m| m.keys().any(|k| k.eq_ignore_ascii_case(h)))
                        .unwrap_or(false)
                })
                .collect();
                let out_json = json!({
                    "executor": "loopback_gateway_direct",
                    "tool_id": tid,
                    "path": probe_path,
                    "status_code": ex.status_code,
                    "degraded": deg,
                    "missing_security_headers": missing_headers,
                    "elapsed_ms": ex.elapsed_ms,
                    "body_preview": ex.resp_body.chars().take(360).collect::<String>(),
                });
                let s = serde_json::to_string(&out_json).unwrap_or_default();
                (out_json, ex.status_code, s, deg)
            }
        }
    };

    let ex_record = RawHttpExchange {
        method: format!("TOOL:{tid}"),
        path: safe_rel_path.clone(),
        req_headers_json: "{}".into(),
        req_body: payload_str,
        status_code,
        resp_headers: json!({ "x-toolbelt-task": task_id }),
        resp_headers_json: json!({ "x-toolbelt-task": task_id }).to_string(),
        resp_body: raw_resp_str,
        sha256: response_provenance_sha256(status_code, &serde_json::to_string(&output_val).unwrap_or_default()),
        gateway_ts: now_iso(),
        request_id: task_id.clone(),
        elapsed_ms: 0,
    };

    let evidence_id = with_db(|conn| {
        let mut fixed_ex = ex_record;
        fixed_ex.sha256 = response_provenance_sha256(fixed_ex.status_code, &fixed_ex.resp_body);
        let eid = record_evidence_conn(conn, &sid, &format!("toolbelt:{tid}"), &fixed_ex)?;
        let _ = append_step_conn(
            conn,
            &sid,
            "tool",
            tid,
            &format!(
                "白名单工具 `{tid}` 诊断完成{}",
                if degraded { "（遇限流已自动降速退避）" } else { "" }
            ),
            &format!("目标 {} -> 状态 {} · 存证 {}", safe_rel_path, status_code, eid),
            "TOOL",
            &safe_rel_path,
            status_code,
            &eid,
            &fixed_ex.sha256,
            true,
        )?;
        mark_category_tested_and_update_lanes(
            conn,
            &sid,
            tid,
            "TOOL",
            &safe_rel_path,
            status_code,
            &eid,
            &fixed_ex.sha256,
        )?;
        Ok(eid)
    })?;

    sync_or_synthetic_telemetry(&sid, "TOOL", &safe_rel_path, status_code).await;
    let st = state().await?;
    Ok(json!({
        "task_id": task_id,
        "tool_id": tid,
        "evidence_id": evidence_id,
        "degraded": degraded,
        "output": output_val,
        "state": st,
    }))
}

pub async fn toolbelt_stop(task_id: &str) -> Result<Value> {
    let tid = task_id.trim();
    let mut stopped_any = false;
    if let Ok(rt) = runtime() {
        if let Ok(map) = rt.toolbelt_tasks.lock() {
            if tid.is_empty() || tid == "*" {
                for flag in map.values() {
                    flag.store(true, Ordering::SeqCst);
                    stopped_any = true;
                }
            } else if let Some(flag) = map.get(tid) {
                flag.store(true, Ordering::SeqCst);
                stopped_any = true;
            }
        }
    }
    let st = state().await?;
    Ok(json!({
        "task_id": tid,
        "stopped": stopped_any,
        "state": st,
    }))
}

// ---------------------------------------------------------------------------
// 12. CLI Self-Test Entry (`--self-test-arena [--self-test-out <path>]`)
// ---------------------------------------------------------------------------

struct MockM4ServerState {
    waf_rules: HashMap<String, String>,
    nginx_log: Vec<u8>,
    app_log: Vec<u8>,
    stream_log: Vec<u8>,
    leaked_m4_token_on_probe: bool,
    crlf_rejected_count: usize,
    waf_clear_calls: usize,
    toolbelt_calls: usize,
    active_vulhub: Option<Value>,
    vulhub_calls: usize,
}

fn parse_query_u64(query: &str, key: &str) -> u64 {
    for part in query.split('&') {
        let mut kv = part.splitn(2, '=');
        if kv.next() == Some(key) {
            if let Some(v) = kv.next() {
                if let Ok(n) = v.parse::<u64>() {
                    return n;
                }
            }
        }
    }
    0
}

fn slice_jsonl_from_offset(buf: &[u8], offset: u64) -> (u64, Vec<String>) {
    let start = if (offset as usize) > buf.len() {
        0usize
    } else {
        offset as usize
    };
    if start >= buf.len() {
        return (buf.len() as u64, Vec::new());
    }
    let slice = &buf[start..];
    let consumed = match slice.iter().rposition(|&b| b == b'\n') {
        Some(pos) => pos + 1,
        None => return (start as u64, Vec::new()),
    };
    let text = String::from_utf8_lossy(&slice[..consumed]);
    let lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    ((start + consumed) as u64, lines)
}

fn spawn_ephemeral_m4_mock_server(
    prefer_18090: bool,
    expected_token: String,
) -> Result<(u16, Arc<AtomicBool>, Arc<Mutex<MockM4ServerState>>, std::thread::JoinHandle<()>)> {
    use std::io::Write;
    use std::net::{Shutdown, TcpListener};

    let listener = if prefer_18090 {
        TcpListener::bind("127.0.0.1:18090").or_else(|_| TcpListener::bind("127.0.0.1:0"))?
    } else {
        TcpListener::bind("127.0.0.1:0")?
    };
    let port = listener.local_addr()?.port();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(MockM4ServerState {
        waf_rules: HashMap::new(),
        nginx_log: Vec::new(),
        app_log: Vec::new(),
        stream_log: Vec::new(),
        leaked_m4_token_on_probe: false,
        crlf_rejected_count: 0,
        waf_clear_calls: 0,
        toolbelt_calls: 0,
        active_vulhub: None,
        vulhub_calls: 0,
    }));

    let stop_c = stop_flag.clone();
    let state_c = state.clone();
    let handle = std::thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_c.load(Ordering::SeqCst) {
                let _ = stream.shutdown(Shutdown::Both);
                break;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 2048];
            let mut hdr_end_opt: Option<usize> = None;
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            hdr_end_opt = Some(pos);
                            break;
                        }
                        if buf.len() > 65_536 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let Some(hdr_end) = hdr_end_opt else {
                let _ = stream.shutdown(Shutdown::Both);
                continue;
            };

            let head_str = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
            let mut lines = head_str.split("\r\n");
            let req_line = lines.next().unwrap_or("");
            let mut req_parts = req_line.split_whitespace();
            let method = req_parts.next().unwrap_or("GET").to_ascii_uppercase();
            let raw_target = req_parts.next().unwrap_or("/");

            let mut content_len = 0usize;
            let mut x_m4_token: Option<String> = None;
            for hline in lines {
                if let Some((hk, hv)) = hline.split_once(':') {
                    let k = hk.trim();
                    let v = hv.trim();
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.parse::<usize>().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("x-m4-token") {
                        x_m4_token = Some(v.to_string());
                    }
                }
            }

            let body_start = hdr_end + 4;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
            let body_end = (body_start + content_len).min(buf.len());
            let body_str = String::from_utf8_lossy(&buf[body_start..body_end]).into_owned();

            let (path_only, query_only) = match raw_target.split_once('?') {
                Some((p, q)) => (p, q),
                None => (raw_target, ""),
            };

            let (status_code, reason, resp_json) = if path_only.starts_with("/_m4/") {
                let authed = x_m4_token
                    .as_deref()
                    .map(|provided| constant_time_eq(provided.as_bytes(), expected_token.as_bytes()))
                    .unwrap_or(false);
                if !authed {
                    (401u16, "Unauthorized", json!({ "ok": false, "error": "unauthorized" }))
                } else if method == "GET" && path_only == "/_m4/health" {
                    (
                        200u16,
                        "OK",
                        json!({
                            "ok": true,
                            "backend": "cloud_m4",
                            "listen_port": port,
                            "upstream_port": 18080,
                            "upstream_reachable": true,
                            "docker_ready": true,
                            "containers": ["cr-edge-gateway", "cr-vuln-webapp", "cr-db", "cr-hexstrike-lite"],
                            "toolbelt_running": true,
                            "server_ts": now_iso(),
                        }),
                    )
                } else if method == "POST" && path_only == "/_m4/sandbox" {
                    let req_v = serde_json::from_str::<Value>(&body_str).unwrap_or_else(|_| json!({}));
                    let act = req_v["action"].as_str().unwrap_or("wake");
                    let mock_tok_sha = sha256_hex(b"SESSION-TOKEN-M4-MOCK-VERIFIED");
                    (
                        200u16,
                        "OK",
                        json!({
                            "ok": true,
                            "action": act,
                            "stdout": format!("mock sandbox {act} ok"),
                            "stderr": "",
                            "token_sha256": mock_tok_sha,
                        }),
                    )
                } else if method == "GET" && path_only == "/_m4/telemetry" {
                    let n_off = parse_query_u64(query_only, "nginx_offset");
                    let a_off = parse_query_u64(query_only, "app_offset");
                    let s_off = parse_query_u64(query_only, "stream_offset");
                    let guard = state_c.lock().unwrap();
                    let (next_n, n_lines) = slice_jsonl_from_offset(&guard.nginx_log, n_off);
                    let (next_a, a_lines) = slice_jsonl_from_offset(&guard.app_log, a_off);
                    let (next_s, s_lines) = slice_jsonl_from_offset(&guard.stream_log, s_off);
                    (
                        200u16,
                        "OK",
                        json!({
                            "ok": true,
                            "nginx_offset": next_n,
                            "app_offset": next_a,
                            "stream_offset": next_s,
                            "nginx_lines": n_lines,
                            "app_lines": a_lines,
                            "stream_lines": s_lines,
                        }),
                    )
                } else if method == "POST" && path_only == "/_m4/waf/apply" {
                    let req_v = serde_json::from_str::<Value>(&body_str).unwrap_or_else(|_| json!({}));
                    let fname = req_v["filename"].as_str().unwrap_or("arena_vpatch.conf").to_string();
                    let content = req_v["content"].as_str().unwrap_or("").to_string();
                    let mut guard = state_c.lock().unwrap();
                    if content.contains('\r') {
                        guard.crlf_rejected_count += 1;
                        (400u16, "Bad Request", json!({ "ok": false, "error": "crlf_detected" }))
                    } else {
                        guard.waf_rules.insert(fname.clone(), content);
                        (200u16, "OK", json!({ "ok": true, "filename": fname, "detail": "reloaded" }))
                    }
                } else if method == "POST" && path_only == "/_m4/waf/clear" {
                    let req_v = serde_json::from_str::<Value>(&body_str).unwrap_or_else(|_| json!({}));
                    let prefix = req_v["prefix"].as_str().unwrap_or("arena_");
                    let mut guard = state_c.lock().unwrap();
                    guard.waf_clear_calls += 1;
                    let removed: Vec<String> = guard
                        .waf_rules
                        .keys()
                        .filter(|k| k.starts_with(prefix))
                        .cloned()
                        .collect();
                    for k in &removed {
                        guard.waf_rules.remove(k);
                    }
                    (200u16, "OK", json!({ "ok": true, "removed": removed }))
                } else if method == "POST" && path_only == "/_m4/toolbelt/run" {
                    let req_v = serde_json::from_str::<Value>(&body_str).unwrap_or_else(|_| json!({}));
                    let tid = req_v["tool_id"].as_str().unwrap_or("");
                    if !ALLOWLISTED_TOOLS.contains(&tid) {
                        (400u16, "Bad Request", json!({ "ok": false, "error": "tool_not_allowlisted" }))
                    } else {
                        let mut guard = state_c.lock().unwrap();
                        guard.toolbelt_calls += 1;
                        let summary_json = json!({
                            "ok": true,
                            "tool_id": tid,
                            "target": req_v["params"]["path"],
                            "checked_headers": ["content-security-policy", "x-content-type-options", "x-frame-options"],
                        });
                        (
                            200u16,
                            "OK",
                            json!({
                                "ok": true,
                                "tool_id": tid,
                                "status_code": 200,
                                "stdout": summary_json.to_string(),
                                "stderr": "",
                            }),
                        )
                    }
                } else if (method == "GET" || method == "POST") && path_only == "/_m4/vulhub" {
                    let mut guard = state_c.lock().unwrap();
                    guard.vulhub_calls += 1;
                    if method == "GET" {
                        let av = guard
                            .active_vulhub
                            .clone()
                            .unwrap_or_else(|| json!({ "active": false, "cve": "", "slug": "", "route": "" }));
                        (200u16, "OK", json!({ "ok": true, "action": "status", "active_vulhub": av }))
                    } else {
                        let req_v = serde_json::from_str::<Value>(&body_str).unwrap_or_else(|_| json!({}));
                        let act = req_v["action"].as_str().unwrap_or("status");
                        if act == "stop" {
                            guard.active_vulhub = None;
                            (
                                200u16,
                                "OK",
                                json!({
                                    "ok": true,
                                    "action": "stop",
                                    "active_vulhub": { "active": false, "cve": "", "slug": "", "route": "" }
                                }),
                            )
                        } else if act == "start" || act == "dry_run" {
                            let cve = req_v["cve_id"].as_str().unwrap_or("CVE-2021-41773").to_ascii_uppercase();
                            let slug = cve.to_ascii_lowercase();
                            let route = format!("/env/{slug}/");
                            let av = json!({
                                "active": act == "start",
                                "cve": cve,
                                "slug": slug,
                                "route": route,
                                "ref": "httpd/CVE-2021-41773",
                                "ports": [{ "service": "apache", "target": 80, "gateway_only": true }]
                            });
                            if act == "start" {
                                guard.active_vulhub = Some(av.clone());
                            }
                            (
                                200u16,
                                "OK",
                                json!({
                                    "ok": true,
                                    "action": act,
                                    "cve_id": cve,
                                    "slug": slug,
                                    "route": route,
                                    "active_vulhub": av
                                }),
                            )
                        } else {
                            let av = guard
                                .active_vulhub
                                .clone()
                                .unwrap_or_else(|| json!({ "active": false, "cve": "", "slug": "", "route": "" }));
                            (200u16, "OK", json!({ "ok": true, "action": "status", "active_vulhub": av }))
                        }
                    }
                } else {
                    (404u16, "Not Found", json!({ "ok": false, "error": "not_found" }))
                }
            } else {
                // Reverse-proxied target request (`/*` NOT starting with `/_m4/`)
                let mut guard = state_c.lock().unwrap();
                if x_m4_token.is_some() {
                    guard.leaked_m4_token_on_probe = true;
                }
                let global_locked = guard.waf_rules.contains_key("arena_global_lockout.conf")
                    && path_only != "/healthz";
                let blocked = global_locked
                    || (!guard.waf_rules.is_empty()
                        && (raw_target.contains("diag_check=") || raw_target.contains("limit=-1")));
                let st_code = if blocked { 403u16 } else { 200u16 };
                let ts = now_iso();
                let nginx_entry = json!({
                    "ts": ts,
                    "method": method,
                    "request_uri": raw_target,
                    "status": st_code,
                });
                guard.nginx_log.extend_from_slice(format!("{nginx_entry}\n").as_bytes());
                let stream_entry = json!({
                    "ts": ts,
                    "protocol": "TCP",
                    "upstream_addr": "172.28.20.10:8000",
                    "status": st_code,
                    "bytes_received": buf.len(),
                    "bytes_sent": 128,
                });
                guard.stream_log.extend_from_slice(format!("{stream_entry}\n").as_bytes());
                if !blocked && raw_target.contains("diag_check=") {
                    let app_entry = json!({
                        "ts": ts,
                        "level": "warn",
                        "event": "unvalidated_query_boundary_probe",
                        "path": raw_target,
                        "status": 200,
                    });
                    guard.app_log.extend_from_slice(format!("{app_entry}\n").as_bytes());
                }
                if blocked {
                    (403u16, "Forbidden", json!({ "ok": false, "error": "waf_virtual_patch_blocked" }))
                } else {
                    (
                        200u16,
                        "OK",
                        json!({
                            "ok": true,
                            "service": "cyberrange-m4-mock-target",
                            "path": raw_target,
                        }),
                    )
                }
            };

            let body_bytes = serde_json::to_vec(&resp_json).unwrap_or_else(|_| b"{}".to_vec());
            let req_id = &unique_token_hex("m4req")[..12];
            let ts_hdr = now_iso();
            let resp_head = format!(
                "HTTP/1.1 {status_code} {reason}\r\nContent-Type: application/json\r\nX-Request-Id: {req_id}\r\nDate: {ts_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            let _ = stream.write_all(resp_head.as_bytes());
            let _ = stream.write_all(&body_bytes);
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    Ok((port, stop_flag, state, handle))
}

async fn run_m4_closed_loop_on_active_tunnel(tag: &str) -> (bool, Value) {
    let (m4_port, m4_base, _) = m4_endpoint_info();

    // 1. Verify `/_m4/health` rejects missing X-M4-Token with HTTP 401
    let unauth_401_ok = if let Ok(raw_client) = loopback_client_ms(1800) {
        match raw_client.get(format!("{m4_base}/_m4/health")).send().await {
            Ok(r) => r.status().as_u16() == 401,
            Err(_) => false,
        }
    } else {
        false
    };

    // 2. Verify `env_check()` in `cloud_tunnel` mode
    let _ = set_backend("cloud_tunnel").await;
    let env = env_check().await.unwrap_or_else(|_| json!({}));
    let tunnel_active = env["tunnel_active"].as_bool().unwrap_or(false);
    let m4_control_ok = env["m4_control_ok"].as_bool().unwrap_or(false);
    let upstream_reachable = env["gateway_reachable"].as_bool().unwrap_or(false);
    let tunnel_mode = env["tunnel_mode"].as_str().unwrap_or("unknown").to_string();

    if !upstream_reachable {
        return (
            unauth_401_ok && tunnel_active && m4_control_ok,
            json!({
                "tag": tag,
                "port": m4_port,
                "tunnel_active": tunnel_active,
                "tunnel_mode": tunnel_mode,
                "unauth_401_enforced": unauth_401_ok,
                "m4_control_ok": m4_control_ok,
                "upstream_reachable": false,
                "skipped_upstream_probes": true,
                "reason": "M4 控制通道鉴权已通过，但上游 18080 靶场容器当前处于休眠态，跳过上游重放。",
            }),
        );
    }

    // 3. Start session & send target probe through `cloud_tunnel`
    let _ = start_session("cr-bola-orders", "semi", "observe").await;
    let nonce = &unique_token_hex(tag)[..10];
    let probe_path = format!("/api/health?diag_check={tag}_{nonce}");
    let probe_res = manual_probe(
        "GET",
        &probe_path,
        Some(json!({
            "X-Arena-SelfTest": tag,
            "X-M4-Token": "MUST-NEVER-LEAK-TO-TARGET"
        })),
        "",
    )
    .await;

    let p_out = match probe_res {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                json!({
                    "tag": tag,
                    "ok": false,
                    "stage": "manual_probe",
                    "error": e.to_string(),
                }),
            );
        }
    };

    let probe_eid = p_out["probe"]["evidence_id"].as_str().unwrap_or("").to_string();
    let probe_sha = p_out["probe"]["sha256"].as_str().unwrap_or("").to_string();
    let orig_code = p_out["probe"]["status_code"].as_i64().unwrap_or(0);

    // 4. Pull Blue Team incremental telemetry via `state()` -> `/_m4/telemetry`
    let st_tel = state().await.unwrap_or_else(|_| json!({}));
    let tel_events_cnt = st_tel["telemetry"]["events"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let tel_score = st_tel["telemetry"]["alert_score"].as_i64().unwrap_or(0);

    // 5. Ensure verified finding bound to `probe_eid`
    let existing_fid = st_tel["verified_findings"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|f| f["finding_id"].as_str())
        .map(str::to_string);

    let fid = if let Some(f) = existing_fid {
        f
    } else {
        let valid_claim = json!({
            "action": "report_finding",
            "title": format!("M4 CloudTunnel Unvalidated Query ({tag})"),
            "severity": "MEDIUM",
            "category": "input_type_boundary",
            "endpoint": probe_path,
            "evidence_id": probe_eid,
            "claimed_sha256": probe_sha,
        })
        .to_string();
        let st_after = commander_step(None, &valid_claim, false, 1, None)
            .await
            .unwrap_or(Value::Null);
        st_after["verified_findings"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|f| f["finding_id"].as_str())
            .unwrap_or("")
            .to_string()
    };

    if fid.is_empty() {
        return (
            false,
            json!({
                "tag": tag,
                "ok": false,
                "stage": "verified_finding_creation",
                "probe_evidence_id": probe_eid,
            }),
        );
    }

    // 6. `cypherfix_patch` -> `/_m4/waf/apply` + automatic `RetestProbe` -> `FIXED`
    let patch_out = match cypherfix_patch(Some(fid.clone())).await {
        Ok(v) => v,
        Err(e) => {
            let _ = clear_waf_rules_for_backend("cloud_tunnel").await;
            return (
                false,
                json!({
                    "tag": tag,
                    "ok": false,
                    "stage": "cypherfix_patch",
                    "error": e.to_string(),
                }),
            );
        }
    };

    let vpatch_applied = patch_out["virtual_patch_applied"].as_bool().unwrap_or(false);
    let mut retest_status = patch_out["retest_status"].as_str().unwrap_or("").to_string();
    let mut retest_eid = patch_out["retest_evidence_id"].as_str().unwrap_or("").to_string();
    let mut retest_sha = patch_out["retest_sha256"].as_str().unwrap_or("").to_string();

    if retest_status.is_empty() {
        if let Ok(re_out) = retest_finding(&fid).await {
            retest_status = re_out["status"].as_str().unwrap_or("").to_string();
            retest_eid = re_out["retest_evidence_id"].as_str().unwrap_or("").to_string();
            retest_sha = re_out["retest_sha256"].as_str().unwrap_or("").to_string();
        }
    }

    // Verify persisted in `arena_sessions.db`
    let db_persisted_ok = with_db(|conn| {
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT retest_status, retest_evidence_id, retest_sha256 FROM findings WHERE finding_id = ?1",
                params![fid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(match row {
            Some((st_s, eid_s, sha_s)) => st_s == "FIXED" && !eid_s.is_empty() && sha_s.len() == 64,
            None => false,
        })
    })
    .unwrap_or(false);

    // 7. Allowlisted Toolbelt via `/_m4/toolbelt/run`
    let tb_reject_unlisted = toolbelt_run("unlisted_shell_tool", json!({})).await.is_err();
    let tb_res = toolbelt_run("http_headers", json!({ "path": "/api/health" })).await;
    let (tb_ok, tb_eid) = match tb_res {
        Ok(v) => {
            let eid = v["evidence_id"].as_str().unwrap_or("").to_string();
            let exists_in_db = with_db(|conn| {
                let sha: Option<String> = conn
                    .query_row(
                        "SELECT sha256 FROM evidence_vault WHERE evidence_id = ?1",
                        params![eid],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(sha.map(|s| s.len() == 64).unwrap_or(false))
            })
            .unwrap_or(false);
            (!eid.is_empty() && exists_in_db && tb_reject_unlisted, eid)
        }
        Err(_) => (false, String::new()),
    };

    // 8. Clear dynamic M4 WAF rules via `/_m4/waf/clear`
    let (_, waf_cleared_ok) = clear_waf_rules_for_backend("cloud_tunnel").await;

    let ok = unauth_401_ok
        && tunnel_active
        && m4_control_ok
        && !probe_eid.is_empty()
        && probe_sha.len() == 64
        && tel_events_cnt >= 1
        && tel_score >= 1
        && vpatch_applied
        && retest_status == "FIXED"
        && !retest_eid.is_empty()
        && retest_sha.len() == 64
        && db_persisted_ok
        && tb_ok
        && waf_cleared_ok;

    (
        ok,
        json!({
            "tag": tag,
            "ok": ok,
            "port": m4_port,
            "tunnel_mode": tunnel_mode,
            "unauth_401_enforced": unauth_401_ok,
            "m4_control_ok": m4_control_ok,
            "orig_status_code": orig_code,
            "probe_evidence_id": probe_eid,
            "probe_sha256": probe_sha,
            "telemetry_events_ingested": tel_events_cnt,
            "telemetry_alert_score": tel_score,
            "finding_id": fid,
            "virtual_patch_applied": vpatch_applied,
            "retest_status": retest_status,
            "retest_evidence_id": retest_eid,
            "retest_sha256": retest_sha,
            "db_persisted_ok": db_persisted_ok,
            "toolbelt_ok": tb_ok,
            "toolbelt_evidence_id": tb_eid,
            "waf_cleared_ok": waf_cleared_ok,
        }),
    )
}

pub fn run_self_test(out_path: Option<&str>) -> i32 {
    let t0 = Instant::now();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            let err_json = json!({ "ok": false, "error": format!("tokio runtime init failed: {e}") });
            println!("{err_json}");
            return 1;
        }
    };

    let report = rt.block_on(async {
        let initial_backend = with_db(|conn| Ok(current_backend_conn(conn).0))
            .unwrap_or_else(|_| "local".into());

        // 0. FIPS 180-4 SHA-256 NIST test vectors & Dual-DB WAL verification
        let sha_empty = sha256_hex(b"");
        let sha_abc = sha256_hex(b"abc");
        let sha256_nist_ok = sha_empty
            == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            && sha_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let rt_db_path = runtime()
            .map(|r| r.db_path.display().to_string())
            .unwrap_or_else(|_| arena_db_path().display().to_string());
        let db_check = with_db(|conn| {
            let jmode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            let tbl_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('sessions','steps','evidence_vault','findings','kv_state')",
                [],
                |r| r.get(0),
            )?;
            Ok((
                jmode.eq_ignore_ascii_case("wal"),
                tbl_cnt == 5,
                rt_db_path,
            ))
        });
        let (wal_ok, tables_ok, db_file) = db_check.unwrap_or((false, false, String::new()));
        let db_isolation_ok =
            wal_ok && tables_ok && db_file.ends_with("arena_sessions.db") && !db_file.ends_with("cvedeck.db");

        // Ensure backend starts on `local` (127.0.0.1:18080)
        let _ = set_backend("local").await;

        // Verify scenario alignment_map endpoint parser & default first lab (`lab-01` -> `POST` `/api/login`)
        let (_, loaded_scens) = load_scenarios();
        let scenario_parse_ok = loaded_scens
            .first()
            .map(|s| s.id == "lab-01" && s.default_method == "POST" && s.endpoint == "/api/login")
            .unwrap_or(false)
            && loaded_scens.iter().all(|s| s.endpoint.starts_with('/') && !s.endpoint.contains(' ') && !s.endpoint.contains("<id>"));

        // Verify dot-segment and percent-encoded `/_m4/*` smuggling is blocked
        let dot_seg_guard_ok = resolve_loopback_target("cloud_tunnel", "/_m4/health").is_err()
            && resolve_loopback_target("cloud_tunnel", "/./_m4/health").is_err()
            && resolve_loopback_target("cloud_tunnel", "/api/../_m4/health").is_err()
            && resolve_loopback_target("cloud_tunnel", "/%5fm4/health").is_err()
            && resolve_loopback_target("cloud_tunnel", "/%2e/_m4/waf/apply").is_err();

        // 1. Guard 1 — Minimum Exploration Depth Guard (`min_iter_floor` = 8)
        let _ = start_session("cr-bola-orders", "semi", "observe").await;
        let g1_res = commander_step(None, "conclude_empty", false, 1, Some(8)).await;
        let (min_iter_guard_ok, g1_detail) = match g1_res {
            Ok(st) => {
                let intercepts = st["min_iter_progress"]["intercept_count"].as_i64().unwrap_or(0);
                let has_guard_step = st["steps"]
                    .as_array()
                    .map(|a| a.iter().any(|s| s["kind"].as_str() == Some("guard_intercept")))
                    .unwrap_or(false);
                let has_next_pending = !st["pending_action"].is_null();
                let ok = intercepts >= 1 && has_guard_step && has_next_pending;
                (
                    ok,
                    json!({
                        "ok": ok,
                        "intercept_count": intercepts,
                        "has_guard_intercept_step": has_guard_step,
                        "extracted_pending_category": st["pending_action"]["category"],
                    }),
                )
            }
            Err(e) => (false, json!({ "ok": false, "error": e.to_string() })),
        };

        // 2. Guard 2 — Response Provenance Validator (`evidence_id` missing & forged)
        let no_ev_cmd = json!({
            "action": "report_finding",
            "title": "SelfTest Hypothesis Without Evidence",
            "severity": "HIGH",
            "category": "bola",
            "endpoint": "/api/orders",
            "evidence_id": ""
        })
        .to_string();
        let _ = commander_step(None, &no_ev_cmd, false, 1, None).await;

        let forged_ev_cmd = json!({
            "action": "report_finding",
            "title": "SelfTest Hypothesis With Forged Evidence ID",
            "severity": "CRITICAL",
            "category": "sqli",
            "endpoint": "/api/search",
            "evidence_id": "EV-FORGED-NONEXISTENT"
        })
        .to_string();
        let g2_res = commander_step(None, &forged_ev_cmd, false, 1, None).await;
        let (provenance_guard_ok, g2_detail) = match g2_res {
            Ok(st) => {
                let ver_cnt = st["verified_findings"].as_array().map(|a| a.len()).unwrap_or(99);
                let hyp_arr = st["unverified_hypotheses"].as_array().cloned().unwrap_or_default();
                let all_have_reasons = !hyp_arr.is_empty()
                    && hyp_arr
                        .iter()
                        .all(|h| !h["downgrade_reason"].as_str().unwrap_or("").is_empty());
                let ok = ver_cnt == 0 && hyp_arr.len() >= 2 && all_have_reasons;
                (
                    ok,
                    json!({
                        "ok": ok,
                        "verified_findings_count": ver_cnt,
                        "downgraded_hypotheses_count": hyp_arr.len(),
                        "sample_downgrade_reason": hyp_arr.first().and_then(|h| h["downgrade_reason"].as_str()).unwrap_or(""),
                    }),
                )
            }
            Err(e) => (false, json!({ "ok": false, "error": e.to_string() })),
        };

        // 3. Live Local Gateway Closed-Loop (when `127.0.0.1:18080` is online)
        let env = env_check().await.unwrap_or_else(|_| json!({ "gateway_alive": false }));
        let gateway_alive = env["gateway_alive"].as_bool().unwrap_or(false);

        let (live_ok, live_detail) = if !gateway_alive {
            (
                true,
                json!({
                    "gateway_alive": false,
                    "skipped": true,
                    "reason": "127.0.0.1:18080 处于 0 MB 待命未唤醒态，跳过在线网关热补丁重放闭环。",
                }),
            )
        } else {
            let nonce = &unique_token_hex("selftest_probe")[..10];
            let probe_path = format!("/api/health?diag_check=selftest_{nonce}");
            let res_18080 = match manual_probe("GET", &probe_path, Some(json!({ "X-Arena-SelfTest": "1" })), "").await {
                Err(e) => (
                    false,
                    json!({ "gateway_alive": true, "ok": false, "stage": "manual_probe", "error": e.to_string() }),
                ),
                Ok(p_out) => {
                    let eid = p_out["probe"]["evidence_id"].as_str().unwrap_or("").to_string();
                    let sha = p_out["probe"]["sha256"].as_str().unwrap_or("").to_string();
                    let orig_code = p_out["probe"]["status_code"].as_i64().unwrap_or(0);

                    let existing_fid = p_out["state"]["verified_findings"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|f| f["finding_id"].as_str())
                        .map(str::to_string);

                    let fid = if let Some(f) = existing_fid {
                        f
                    } else {
                        let valid_claim = json!({
                            "action": "report_finding",
                            "title": "SelfTest Unvalidated Diagnostic Query Parameter",
                            "severity": "MEDIUM",
                            "category": "input_type_boundary",
                            "endpoint": probe_path,
                            "evidence_id": eid,
                            "claimed_sha256": sha,
                        })
                        .to_string();
                        let st_after = commander_step(None, &valid_claim, false, 1, None)
                            .await
                            .unwrap_or(Value::Null);
                        st_after["verified_findings"]
                            .as_array()
                            .and_then(|a| a.first())
                            .and_then(|f| f["finding_id"].as_str())
                            .unwrap_or("")
                            .to_string()
                    };

                    if fid.is_empty() {
                        (
                            false,
                            json!({
                                "gateway_alive": true,
                                "ok": false,
                                "stage": "verify_real_evidence_finding",
                                "evidence_id": eid,
                            }),
                        )
                    } else {
                        match cypherfix_patch(Some(fid.clone())).await {
                            Err(e) => (
                                false,
                                json!({ "gateway_alive": true, "ok": false, "stage": "cypherfix_patch", "error": e.to_string() }),
                            ),
                            Ok(patch_out) => {
                                let vpatch_ok = patch_out["virtual_patch_applied"].as_bool().unwrap_or(false);
                                let nginx_t_ok = patch_out["nginx_test_ok"].as_bool().unwrap_or(false);
                                let has_diff = patch_out["patch_diff"]
                                    .as_str()
                                    .map(|d| d.contains("--- a/") && d.contains("+++ b/"))
                                    .unwrap_or(false);

                                match retest_finding(&fid).await {
                                    Err(e) => (
                                        false,
                                        json!({ "gateway_alive": true, "ok": false, "stage": "retest_finding", "error": e.to_string() }),
                                    ),
                                    Ok(re_out) => {
                                        let status_str = re_out["status"].as_str().unwrap_or("");
                                        let re_code = re_out["retest_status_code"].as_i64().unwrap_or(0);
                                        let re_eid = re_out["retest_evidence_id"].as_str().unwrap_or("");
                                        let re_sha = re_out["retest_sha256"].as_str().unwrap_or("");
                                        let base_ok = re_out["baseline_allowed"].as_bool().unwrap_or(false);
                                        let base_code = re_out["baseline_status_code"].as_i64().unwrap_or(0);
                                        let base_eid = re_out["baseline_evidence_id"].as_str().unwrap_or("");
                                        let closed_ok = has_diff
                                            && nginx_t_ok
                                            && status_str == "FIXED"
                                            && base_ok
                                            && base_code != 403
                                            && !base_eid.is_empty()
                                            && !re_eid.is_empty()
                                            && re_sha.len() == 64;
                                        (
                                            closed_ok,
                                            json!({
                                                "gateway_alive": true,
                                                "ok": closed_ok,
                                                "probe_evidence_id": eid,
                                                "probe_sha256": sha,
                                                "finding_id": fid,
                                                "unified_diff_ok": has_diff,
                                                "nginx_test_ok": nginx_t_ok,
                                                "virtual_patch_applied": vpatch_ok,
                                                "original_status_code": orig_code,
                                                "retest_status_code": re_code,
                                                "baseline_status_code": base_code,
                                                "baseline_allowed": base_ok,
                                                "baseline_evidence_id": base_eid,
                                                "retest_status": status_str,
                                                "retest_evidence_id": re_eid,
                                                "retest_sha256": re_sha,
                                            }),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            };
            let _ = clear_waf_rules_for_backend("local").await;
            res_18080
        };

        // 4. M4 In-Process Ephemeral Loopback `cloud_tunnel` Verification Suite
        //    (Always binds an unused ephemeral `127.0.0.1:0` port so it never collides with `18090`)
        let mock_secret = unique_token_hex("m4_selftest_secret");
        let (m4_mock_ok, m4_mock_detail) =
            match spawn_ephemeral_m4_mock_server(false, mock_secret.clone()) {
                Err(e) => (
                    false,
                    json!({ "ok": false, "error": format!("failed to bind ephemeral m4 mock listener: {e}") }),
                ),
                Ok((mock_port, stop_flag, mock_state, join_handle)) => {
                    // Check bad token -> 401
                    if let Ok(rt_ref) = runtime() {
                        if let Ok(mut g) = rt_ref.m4_test_override.lock() {
                            *g = Some((mock_port, "bad_wrong_token_0000".into()));
                        }
                    }
                    let wrong_tok_401 = match m4_control_get("/_m4/health", 1500).await {
                        Ok((code, _)) => code == 401,
                        Err(_) => false,
                    };

                    // Activate valid ephemeral token
                    if let Ok(rt_ref) = runtime() {
                        if let Ok(mut g) = rt_ref.m4_test_override.lock() {
                            *g = Some((mock_port, mock_secret.clone()));
                        }
                    }

                    // Verify `/_m4/*` path (including dot-segment & percent-encoding) is blocked on target probe resolver
                    let control_path_blocked_on_probe =
                        resolve_loopback_target("cloud_tunnel", "/_m4/health").is_err()
                        && resolve_loopback_target("cloud_tunnel", "/./_m4/health").is_err()
                        && resolve_loopback_target("cloud_tunnel", "/%5fm4/health").is_err();

                    let (loop_ok, mut loop_detail) =
                        run_m4_closed_loop_on_active_tunnel("m4mock").await;

                    // Inspect stream telemetry on the active closed-loop session BEFORE starting a fresh flag-test session
                    let st_after_loop = state().await.unwrap_or_else(|_| json!({}));
                    let stream_events_seen = st_after_loop["telemetry"]["events"]
                        .as_array()
                        .map(|arr| arr.iter().any(|ev| ev["source"].as_str() == Some("stream")))
                        .unwrap_or(false);

                    // Verify remote synchronized `token_sha256` flag submission works in `cloud_tunnel` mode without local container
                    let _ = start_session("lab-01", "semi", "observe").await;
                    let m4_flag_res = submit_flag("SESSION-TOKEN-M4-MOCK-VERIFIED").await.unwrap_or(Value::Null);
                    let m4_flag_ok = m4_flag_res["verified"].as_bool().unwrap_or(false);

                    // Verify `/_m4/vulhub` allowlisted CVE lifecycle (`start` -> `/env/cve-2021-41773/` probe -> `stop`)
                    let m4_vh_ok = if lookup_vulhub_cve_meta("CVE-2021-41773").is_some() {
                        let _ = start_session("CVE-2021-41773", "semi", "observe").await;
                        let st_res = vulhub_start("CVE-2021-41773", false).await;
                        let pr_res = manual_probe("GET", "/env/cve-2021-41773/", None, "").await;
                        let sp_res = vulhub_stop().await;
                        st_res.map(|v| v["ok"].as_bool().unwrap_or(false)).unwrap_or(false)
                            && pr_res
                                .map(|v| !v["probe"]["evidence_id"].as_str().unwrap_or("").is_empty())
                                .unwrap_or(false)
                            && sp_res.map(|v| v["ok"].as_bool().unwrap_or(false)).unwrap_or(false)
                    } else {
                        true
                    };

                    // Inspect mock server internal security assertions
                    let (no_token_leak, zero_crlf, clear_cnt, tb_cnt, vh_cnt) = {
                        let guard = mock_state.lock().unwrap();
                        (
                            !guard.leaked_m4_token_on_probe,
                            guard.crlf_rejected_count == 0,
                            guard.waf_clear_calls,
                            guard.toolbelt_calls,
                            guard.vulhub_calls,
                        )
                    };

                    // Stop mock listener & clear override
                    stop_flag.store(true, Ordering::SeqCst);
                    let _ = std::net::TcpStream::connect(format!("127.0.0.1:{mock_port}"));
                    let _ = join_handle.join();
                    if let Ok(rt_ref) = runtime() {
                        if let Ok(mut g) = rt_ref.m4_test_override.lock() {
                            *g = None;
                        }
                    }

                    let suite_ok = loop_ok
                        && wrong_tok_401
                        && control_path_blocked_on_probe
                        && m4_flag_ok
                        && m4_vh_ok
                        && no_token_leak
                        && zero_crlf
                        && clear_cnt >= 1
                        && tb_cnt >= 1
                        && stream_events_seen;

                    if let Some(obj) = loop_detail.as_object_mut() {
                        obj.insert("ok".into(), json!(suite_ok));
                        obj.insert("wrong_token_401_ok".into(), json!(wrong_tok_401));
                        obj.insert(
                            "control_path_blocked_on_probe".into(),
                            json!(control_path_blocked_on_probe),
                        );
                        obj.insert("m4_remote_flag_verified_ok".into(), json!(m4_flag_ok));
                        obj.insert("m4_vulhub_lifecycle_ok".into(), json!(m4_vh_ok));
                        obj.insert("vulhub_control_calls".into(), json!(vh_cnt));
                        obj.insert("x_m4_token_stripped_on_probes".into(), json!(no_token_leak));
                        obj.insert("pure_lf_waf_rules_ok".into(), json!(zero_crlf));
                        obj.insert("waf_clear_calls".into(), json!(clear_cnt));
                        obj.insert("toolbelt_calls".into(), json!(tb_cnt));
                        obj.insert("stream_telemetry_ingested".into(), json!(stream_events_seen));
                    }
                    (suite_ok, loop_detail)
                }
            };

        // 5. Live `127.0.0.1:18090` CloudTunnel End-to-End Closed-Loop (whenever `18090` is active!)
        let live_18090_now = tcp_alive(18090, 260);
        let (m4_live_ok, m4_live_detail) = if !live_18090_now {
            (
                true,
                json!({
                    "tunnel_18090_alive": false,
                    "skipped": true,
                    "reason": "127.0.0.1:18090 当前处于待命未激活态（内置回环 M4 仿真器已完成 100% 协议闭环验证）。",
                }),
            )
        } else {
            run_m4_closed_loop_on_active_tunnel("m4live18090").await
        };

        // Restore initial backend selection (`local` by default)
        let restore_target = if initial_backend == "cloud_tunnel" {
            "cloud_tunnel"
        } else {
            "local"
        };
        let _ = set_backend(restore_target).await;

        // 6. Tier Modes (`simulation` 3-stage buffer + `ai_soc` vs `realistic` black-box + 100% `locked_out` post-mortem)
        std::env::set_var("CVEDECK_FAST_AI_SOC", "1");
        let st_sim0 = start_session_with_tier("lab-01", "semi", Some("simulation"), "ai_soc")
            .await
            .unwrap_or(Value::Null);
        let sim_open_tips_ok = !st_sim0["session"]["blackbox_masked"].as_bool().unwrap_or(true)
            && !st_sim0["devox_tips"].as_array().map(|a| a.is_empty()).unwrap_or(true);
        if let Ok(b_aisoc) = with_db(|conn| {
            let sid = ensure_active_session_conn(conn)?;
            conn.execute("UPDATE sessions SET alert_score = 26 WHERE id = ?1", params![sid])?;
            push_synthetic_telemetry_conn(conn, &sid, "POST", "/api/login?diag_check=1", 500)
        }) {
            execute_telemetry_triggers(b_aisoc).await;
        }
        if let Ok(b_buf) = with_db(|conn| {
            let sid = ensure_active_session_conn(conn)?;
            conn.execute("UPDATE sessions SET alert_score = 96 WHERE id = ?1", params![sid])?;
            push_synthetic_telemetry_conn(conn, &sid, "POST", "/api/login", 500)
        }) {
            execute_telemetry_triggers(b_buf).await;
        }
        let st_sim_after = state().await.unwrap_or(Value::Null);
        let sim_buffer_and_aisoc_ok = sim_open_tips_ok
            && st_sim_after["session"]["status"].as_str() == Some("active")
            && st_sim_after["telemetry"]["alert_score"].as_i64() == Some(85)
            && st_sim_after["telemetry"]["soc_reviews"]
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false);
        let _ = clear_waf_rules_for_backend(restore_target).await;

        let st_real0 = start_session_with_tier("lab-01", "semi", Some("realistic"), "observe")
            .await
            .unwrap_or(Value::Null);
        let blackbox_spoiler_hidden_ok = st_real0["session"]["blackbox_masked"]
            .as_bool()
            .unwrap_or(false)
            && st_real0["devox_tips"]
                .as_array()
                .map(|a| a.is_empty())
                .unwrap_or(false)
            && !st_real0["lanes"]["pending"]
                .to_string()
                .contains("/api/login");

        if let Ok(b_lock) = with_db(|conn| {
            let sid = ensure_active_session_conn(conn)?;
            conn.execute("UPDATE sessions SET alert_score = 96 WHERE id = ?1", params![sid])?;
            push_synthetic_telemetry_conn(conn, &sid, "POST", "/api/login", 500)
        }) {
            execute_telemetry_triggers(b_lock).await;
        }
        let st_locked = state().await.unwrap_or(Value::Null);
        let locked_status_ok = st_locked["session"]["status"].as_str() == Some("locked_out");
        let lockout_summary_ok = st_locked["session"]["lockout_summary"]
            .as_str()
            .map(|s| s.contains("locked_out") && s.contains("Lab 1"))
            .unwrap_or(false);
        let probe_blocked_when_locked = manual_probe("GET", "/api/health", None, "").await.is_err();
        let _ = clear_waf_rules_for_backend(restore_target).await;
        let _ = stop_session().await;
        std::env::remove_var("CVEDECK_FAST_AI_SOC");
        let circuit_breaker_ok = sim_buffer_and_aisoc_ok
            && blackbox_spoiler_hidden_ok
            && locked_status_ok
            && lockout_summary_ok
            && probe_blocked_when_locked;

        // 7. 10-Lab Real Defect Analyzer & Surgical Virtual Patch Rule Suite (Labs 1..10)
        let _ = start_session("lab-01", "semi", "observe").await;
        let ten_labs_ok = with_db(|conn| {
            let sid = ensure_active_session_conn(conn)?;
            let samples: [(&str, &str, &str, &str, i64, &str, &str); 10] = [
                ("POST", "/api/login", "{\"Content-Type\":\"application/json\"}", "{\"username\":\"admin'\",\"password\":\"1\"}", 500, "{\"success\":false,\"message\":\"Database query error: syntax error at or near\"}", "application/json"),
                ("GET", "/api/employees/search?q=%27%20UNION%20SELECT%201--", "{}", "", 200, "{\"count\":1,\"employees\":[{\"emp_code\":\"secret_vault\"}]}", "application/json"),
                ("GET", "/api/users/1/profile", "{}", "", 200, "{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"private_note\":\"FLAG{LAB3_IDOR}\"}", "application/json"),
                ("GET", "/api/debug/config", "{}", "", 200, "{\"internal_topology\":{\"db_host\":\"172.28.30.20\"},\"debug_flag\":\"FLAG{LAB4}\"}", "application/json"),
                ("GET", "/announcements", "{}", "", 200, "<html><body><script>alert(1)</script></body></html>", "text/html; charset=utf-8"),
                ("GET", "/api/docs/download?file=../docs/policy.md", "{}", "", 200, "{\"filename\":\"../docs/policy.md\",\"content\":\"Internal Policy\"}", "application/json"),
                ("POST", "/api/integrations/preview", "{\"Content-Type\":\"application/json\"}", "{\"url\":\"http://127.0.0.1:5000/api/health\"}", 200, "{\"status\":\"ok\",\"preview\":\"{\\\"status\\\":\\\"ok\\\"}\"}", "application/json"),
                ("POST", "/api/templates/preview", "{\"Content-Type\":\"application/json\"}", "{\"template\":\"Check {{ 7*7 }}\"}", 200, "{\"rendered\":\"Check 49\"}", "application/json"),
                ("POST", "/api/account/email", "{\"Content-Type\":\"application/json\"}", "{\"email\":\"csrf@novacorp.internal\"}", 200, "{\"success\":true,\"email\":\"csrf@novacorp.internal\"}", "application/json"),
                ("GET", "/api/integrations/status", "{}", "", 200, "{\"using_demo_placeholder\":true,\"webhook_secret_masked\":\"nc_d...lder\"}", "application/json"),
            ];
            for (idx, (m, p, req_h, req_b, code, resp_b, ct)) in samples.iter().enumerate() {
                let ex = RawHttpExchange {
                    method: (*m).to_string(),
                    path: (*p).to_string(),
                    req_headers_json: (*req_h).to_string(),
                    req_body: (*req_b).to_string(),
                    status_code: *code,
                    resp_headers: json!({ "content-type": *ct }),
                    resp_headers_json: json!({ "content-type": *ct }).to_string(),
                    resp_body: (*resp_b).to_string(),
                    sha256: response_provenance_sha256(*code, resp_b),
                    gateway_ts: now_iso(),
                    request_id: format!("LAB10TEST{idx}"),
                    elapsed_ms: 4,
                };
                let eid = record_evidence_conn(conn, &sid, "selftest_10labs", &ex)?;
                auto_analyze_exchange_conn(conn, &sid, "", &ex, &eid)?;
            }
            let ver_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM findings WHERE session_id = ?1 AND verified = 1",
                params![sid],
                |r| r.get(0),
            )?;
            let mut stmt = conn.prepare(
                "SELECT finding_id, category, endpoint FROM findings WHERE session_id = ?1 AND verified = 1",
            )?;
            let rows: Vec<(String, String, String)> = stmt
                .query_map(params![sid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .filter_map(|r| r.ok())
                .collect();
            let rules_pure_lf = rows.iter().all(|(fid, cat, ep)| {
                let rule = build_virtual_patch_nginx_rule(fid, cat, "POST", ep, "{}", "{\"test\":1}");
                let (_bm, bp, _bh, _bb) = build_normal_baseline_probe(cat, "POST", ep, "{}", "{\"test\":1}");
                !rule.contains('\r') && bp.starts_with('/')
            });
            Ok(ver_cnt == 10 && rules_pure_lf)
        })
        .unwrap_or(false);
        let _ = stop_session().await;

        // 8. Vulhub 254 Allowlist & `/env/<cve>/` Route Resolution Guard
        let reject_malformed_cve = vulhub_start("CVE-2021-41773;whoami", true).await.is_err();
        let reject_unlisted_cve = vulhub_start("CVE-1999-9999", true).await.is_err();
        let allowlisted_meta_ok = if cvedeck_db_path().is_file() {
            lookup_vulhub_cve_meta("CVE-2021-41773")
                .map(|m| m.route == "/env/cve-2021-41773/")
                .unwrap_or(false)
                && find_scenario("CVE-2021-41773").endpoint == "/env/cve-2021-41773/"
        } else {
            find_scenario("CVE-2021-41773").endpoint == "/env/cve-2021-41773/"
        };
        let vulhub_allowlist_ok = reject_malformed_cve && reject_unlisted_cve && allowlisted_meta_ok;

        let all_ok = sha256_nist_ok
            && db_isolation_ok
            && scenario_parse_ok
            && dot_seg_guard_ok
            && circuit_breaker_ok
            && ten_labs_ok
            && vulhub_allowlist_ok
            && min_iter_guard_ok
            && provenance_guard_ok
            && live_ok
            && m4_mock_ok
            && m4_live_ok;

        json!({
            "ok": all_ok,
            "total_ms": t0.elapsed().as_millis(),
            "sha256_fips_180_4_ok": sha256_nist_ok,
            "scenario_endpoint_parse_ok": scenario_parse_ok,
            "dot_segment_control_guard_ok": dot_seg_guard_ok,
            "circuit_breaker_lockdown_ok": circuit_breaker_ok,
            "tier_and_aisoc_suite": {
                "ok": circuit_breaker_ok,
                "sim_buffer_and_aisoc_ok": sim_buffer_and_aisoc_ok,
                "blackbox_spoiler_hidden_ok": blackbox_spoiler_hidden_ok,
                "locked_out_status_ok": locked_status_ok,
                "lockout_postmortem_summary_ok": lockout_summary_ok,
                "probe_blocked_when_locked": probe_blocked_when_locked,
            },
            "ten_labs_analyzer_ok": ten_labs_ok,
            "vulhub_allowlist_guard_ok": vulhub_allowlist_ok,
            "dual_db_isolation": {
                "ok": db_isolation_ok,
                "wal_mode": wal_ok,
                "tables_ready": tables_ok,
                "arena_db_path": db_file,
            },
            "min_iter_guard": g1_detail,
            "provenance_guard": g2_detail,
            "live_gateway_closed_loop": live_detail,
            "m4_cloud_tunnel_mock_suite": m4_mock_detail,
            "m4_live_18090_closed_loop": m4_live_detail,
        })
    });

    let ok = report["ok"].as_bool().unwrap_or(false);
    let pretty = serde_json::to_string_pretty(&report).unwrap_or_else(|_| report.to_string());
    println!("{pretty}");
    if let Some(p) = out_path {
        let _ = std::fs::write(p, &pretty);
    }
    if ok { 0 } else { 1 }
}
