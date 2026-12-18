//! Read-only offline retrieval for DevoxKnowledge (H1 reports, method skills,
//! Stage-2 RAG extractions, attack packs, and CyberRange tool exercises).

use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

fn cyberrange_root() -> PathBuf {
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
}

fn tool_exercises_path() -> PathBuf {
    cyberrange_root().join("curriculum").join("TOOL_EXERCISES.md")
}

fn devox_root() -> PathBuf {
    if let Some(env_dir) = std::env::var_os("DEVOX_KNOWLEDGE_DIR") {
        let pb = PathBuf::from(env_dir);
        if !pb.as_os_str().is_empty() {
            return pb;
        }
    }
    let primary = directories::BaseDirs::new()
        .map(|b| b.data_local_dir().to_path_buf())
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DevoxKnowledge");
    if primary.is_dir() {
        return primary;
    }
    #[cfg(not(target_os = "windows"))]
    if let Some(base) = directories::BaseDirs::new() {
        let home = base.home_dir();
        for alt in [
            home.join(".local/share/DevoxKnowledge"),
            home.join("DevoxKnowledge"),
        ] {
            if alt.is_dir() {
                return alt;
            }
        }
    }
    primary
}

fn h1_db_path() -> PathBuf {
    devox_root().join("devox_h1_index.db")
}

fn rag_db_path() -> PathBuf {
    devox_root()
        .join("repo")
        .join("harness")
        .join("knowledge-stage2")
        .join("vuln_knowledge_base_stage2.db")
}

fn attack_packs_path() -> PathBuf {
    devox_root().join("attack_packs.json")
}

fn open_ro(path: &Path) -> Result<Connection> {
    if !path.exists() {
        return Err(anyhow!("离线知识库不存在：{}", path.display()));
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let _ = conn.execute_batch(
        "PRAGMA cache_size=-16000; PRAGMA mmap_size=268435456; PRAGMA temp_store=MEMORY; PRAGMA query_only=ON;",
    );
    Ok(conn)
}

struct RoDbPool {
    path: PathBuf,
    conns: Mutex<Vec<Connection>>,
}

struct PooledConn<'a> {
    pool: &'a RoDbPool,
    conn: Option<Connection>,
}

impl std::ops::Deref for PooledConn<'_> {
    type Target = Connection;
    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("pooled conn")
    }
}

impl Drop for PooledConn<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            if let Ok(mut list) = self.pool.conns.lock() {
                if list.len() < 4 {
                    list.push(c);
                }
            }
        }
    }
}

impl RoDbPool {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            conns: Mutex::new(Vec::new()),
        }
    }

    fn get(&self) -> Result<PooledConn<'_>> {
        if let Ok(mut list) = self.conns.lock() {
            if let Some(c) = list.pop() {
                return Ok(PooledConn {
                    pool: self,
                    conn: Some(c),
                });
            }
        }
        let c = open_ro(&self.path)?;
        Ok(PooledConn {
            pool: self,
            conn: Some(c),
        })
    }
}

fn h1_pool() -> &'static RoDbPool {
    static P: OnceLock<RoDbPool> = OnceLock::new();
    P.get_or_init(|| RoDbPool::new(h1_db_path()))
}

fn rag_pool() -> &'static RoDbPool {
    static P: OnceLock<RoDbPool> = OnceLock::new();
    P.get_or_init(|| RoDbPool::new(rag_db_path()))
}

pub(crate) fn extract_search_keywords(query: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut push_uniq = |s: &str| {
        let clean = s.replace('"', "").trim_matches(|c: char| c == '.' || c == '-' || c == '_').to_string();
        if clean.len() >= 2 && !tokens.iter().any(|t| t.eq_ignore_ascii_case(&clean)) {
            tokens.push(clean);
        }
    };

    // 1. Extract contiguous ASCII alphanumeric / CVE / CWE / GHSA / tech tokens even inside spaceless Chinese text.
    let mut cur = String::new();
    for ch in query.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            cur.push(ch);
        } else if !cur.is_empty() {
            push_uniq(&cur);
            cur.clear();
        }
    }
    if !cur.is_empty() {
        push_uniq(&cur);
    }

    // 2. Map common Chinese security phrases to English FTS5 terms when CJK is present.
    if !query.is_ascii() {
        const ZH_MAP: &[(&str, &[&str])] = &[
            ("越权", &["IDOR", "BOLA", "authorization"]),
            ("对象级", &["BOLA", "IDOR"]),
            ("功能级", &["BFLA"]),
            ("sql注入", &["SQL", "injection"]),
            ("注入", &["injection", "SQL"]),
            ("跨站脚本", &["XSS"]),
            ("跨站请求", &["CSRF"]),
            ("跨站", &["XSS"]),
            ("请求伪造", &["SSRF"]),
            ("服务端请求", &["SSRF"]),
            ("反序列化", &["deserialization"]),
            ("目录遍历", &["path", "traversal"]),
            ("路径遍历", &["path", "traversal"]),
            ("任意文件读取", &["path", "traversal"]),
            ("文件上传", &["file", "upload"]),
            ("远程代码", &["RCE", "remote"]),
            ("命令执行", &["command", "injection"]),
            ("模板注入", &["SSTI", "template"]),
            ("条件竞争", &["race", "condition"]),
            ("权限提升", &["privilege", "escalation"]),
            ("提权", &["privilege", "escalation"]),
            ("认证绕过", &["authentication", "bypass"]),
            ("鉴权绕过", &["authorization", "bypass"]),
            ("身份认证", &["authentication"]),
            ("硬编码", &["hardcoded", "credentials"]),
            ("信息泄露", &["information", "disclosure"]),
        ];
        let lower_q = query.to_lowercase();
        for (zh, en_list) in ZH_MAP {
            if lower_q.contains(zh) {
                for en in *en_list {
                    push_uniq(en);
                }
            }
        }
    }

    // 3. Fallback to whitespace tokens if query is pure CJK without dictionary hits.
    if tokens.is_empty() {
        for part in query.split_whitespace() {
            let clean = part.replace('"', "").trim().to_string();
            if !clean.is_empty() {
                tokens.push(clean);
            }
        }
    }

    tokens
}

fn fts_tokens(query: &str) -> Vec<String> {
    extract_search_keywords(query)
        .into_iter()
        .map(|t| {
            if t.len() >= 4 && t.chars().all(|c| c.is_ascii_alphanumeric()) {
                format!("\"{t}\"*")
            } else {
                format!("\"{t}\"")
            }
        })
        .collect()
}

/// Escape user input into safe FTS5 quoted tokens (AND) so characters like `-`, `:`, `"`
/// never trigger FTS5 syntax errors.
fn fts_escape(query: &str) -> String {
    fts_tokens(query).join(" ")
}

/// Escape user input into safe FTS5 quoted tokens joined by OR.
fn fts_escape_or(query: &str) -> String {
    fts_tokens(query).join(" OR ")
}

fn read_attack_packs() -> (usize, Vec<Value>) {
    static PACKS: OnceLock<(usize, Vec<Value>)> = OnceLock::new();
    if let Some(cached) = PACKS.get() {
        return cached.clone();
    }
    let path = attack_packs_path();
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (0, Vec::new());
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return (0, Vec::new());
    };
    let packs = val["attackPacks"].as_array().cloned().unwrap_or_default();
    let count = val["count"].as_u64().map(|n| n as usize).unwrap_or(packs.len());
    let res = (count, packs);
    if !res.1.is_empty() {
        let _ = PACKS.set(res.clone());
    }
    res
}

fn count_table(conn: &Connection, table: &str) -> usize {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    conn.query_row(&sql, [], |r| r.get::<_, i64>(0))
        .map(|n| n.max(0) as usize)
        .unwrap_or(0)
}

/// Overview of local DevoxKnowledge assets and attack packs (memoized in memory once available).
pub fn overview() -> Value {
    static OV_CACHE: OnceLock<Value> = OnceLock::new();
    if let Some(cached) = OV_CACHE.get() {
        return cached.clone();
    }

    let (packs_count, packs) = read_attack_packs();
    let h1_conn = h1_pool().get().ok();
    let rag_conn = rag_pool().get().ok();

    let h1_count = h1_conn.as_ref().map(|c| count_table(c, "h1_reports")).unwrap_or(0);
    let skills = list_skills().unwrap_or_default();
    let skills_count = if !skills.is_empty() {
        skills.len()
    } else {
        h1_conn.as_ref().map(|c| count_table(c, "method_skills")).unwrap_or(0)
    };
    let extractions_count = rag_conn
        .as_ref()
        .map(|c| count_table(c, "knowledge_extractions"))
        .unwrap_or(0);

    let tool_exercises_md = std::fs::read_to_string(tool_exercises_path()).unwrap_or_default();
    let available = h1_conn.is_some() || rag_conn.is_some() || !packs.is_empty();

    let res = json!({
        "available": available,
        "packs_count": packs_count,
        "h1_count": h1_count,
        "skills_count": skills_count,
        "extractions_count": extractions_count,
        "packs": packs,
        "skills": skills,
        "tool_exercises_md": tool_exercises_md,
    });
    if available {
        let _ = OV_CACHE.set(res.clone());
    }
    res
}

/// List all offline Devox method skills (memoized in memory).
pub fn list_skills() -> Result<Vec<Value>> {
    static SKILLS_CACHE: OnceLock<Vec<Value>> = OnceLock::new();
    if let Some(cached) = SKILLS_CACHE.get() {
        return Ok(cached.clone());
    }
    let conn = h1_pool().get()?;
    let mut stmt = conn.prepare_cached(
        "SELECT skill_id, slug, origin, title, vuln_class, status, applicability, steps, verification, false_positives, stop_conditions, source_reports
         FROM method_skills ORDER BY rowid ASC",
    )?;
    let rows = stmt.query_map([], map_skill_full_row)?;
    let out: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
    if !out.is_empty() {
        let _ = SKILLS_CACHE.set(out.clone());
    }
    Ok(out)
}

/// Full detail for a single method skill (matched by slug or skill_id) plus related H1 reports.
pub fn skill_detail(id_or_slug: &str) -> Result<Value> {
    static SKILL_DETAIL_CACHE: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    let key = id_or_slug.trim().to_lowercase();
    let cache = SKILL_DETAIL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(&key) {
            return Ok(hit.clone());
        }
    }

    let skill = {
        let conn = h1_pool().get()?;
        let mut stmt = conn.prepare_cached(
            "SELECT skill_id, slug, origin, title, vuln_class, status, applicability, steps, verification, false_positives, stop_conditions, source_reports, markdown_body
             FROM method_skills
             WHERE LOWER(slug) = ?1 OR LOWER(skill_id) = ?1
             LIMIT 1",
        )?;
        stmt.query_row(params![key], |r| {
            let mut v = map_skill_full_row(r)?;
            if let Some(obj) = v.as_object_mut() {
                obj.insert(
                    "markdown_body".into(),
                    json!(r.get::<_, Option<String>>(12)?.unwrap_or_default()),
                );
            }
            Ok(v)
        })
        .map_err(|_| anyhow!("未找到实战技能：{id_or_slug}"))?
    };

    let search_q = [
        skill["vuln_class"].as_str().unwrap_or(""),
        skill["title"].as_str().unwrap_or(""),
    ]
    .join(" ");
    let related_h1 = search_h1(&search_q, None, 6).unwrap_or_default();

    let res = json!({
        "skill": skill,
        "related_h1": related_h1,
    });
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, res.clone());
    }
    Ok(res)
}

fn map_skill_full_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let src_raw = r.get::<_, Option<String>>(11)?.unwrap_or_default();
    let source_reports: Value = serde_json::from_str(&src_raw).unwrap_or_else(|_| {
        if src_raw.trim().is_empty() {
            Value::Array(vec![])
        } else {
            json!(src_raw)
        }
    });
    Ok(json!({
        "skill_id": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
        "slug": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        "origin": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        "title": r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        "vuln_class": r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        "status": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        "applicability": r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        "steps": r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        "verification": r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        "false_positives": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        "stop_conditions": r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        "source_reports": source_reports,
    }))
}

/// Full detail for a single Stage-2 RAG knowledge extraction entry.
pub fn rag_detail(extraction_id: &str) -> Result<Value> {
    let conn = rag_pool().get()?;
    let mut stmt = conn.prepare_cached(
        "SELECT ke.extraction_id, ke.cwe_id, ke.vuln_class, ke.target_technology, ke.affected_versions,
                ke.root_cause, ke.preconditions, ke.discovery_method, ke.false_positive_conditions, ke.bypass_technique,
                COALESCE(ci.title, ''), COALESCE(ci.url, ''), COALESCE(ci.published_date, ''),
                COALESCE(s.name, ''), COALESCE(s.publisher, '')
         FROM knowledge_extractions ke
         LEFT JOIN catalog_items ci ON ci.item_id = ke.item_id
         LEFT JOIN sources s ON s.source_id = ke.source_id
         WHERE ke.extraction_id = ?1
         LIMIT 1",
    )?;
    let item = stmt
        .query_row(params![extraction_id.trim()], |r| {
            Ok(json!({
                "extraction_id": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                "cwe_id": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                "vuln_class": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                "target_technology": r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                "affected_versions": r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                "root_cause": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                "preconditions": r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                "discovery_method": r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                "false_positive_conditions": r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                "bypass_technique": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
                "title": r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                "url": r.get::<_, Option<String>>(11)?.unwrap_or_default(),
                "published_date": r.get::<_, Option<String>>(12)?.unwrap_or_default(),
                "source_name": r.get::<_, Option<String>>(13)?.unwrap_or_default(),
                "publisher": r.get::<_, Option<String>>(14)?.unwrap_or_default(),
            }))
        })
        .map_err(|_| anyhow!("未找到根因知识条目：{extraction_id}"))?;
    Ok(item)
}

/// Detailed view of a single attack pack with related method skills and sample H1 reports.
pub fn pack(id: &str) -> Result<Value> {
    static PACK_CACHE: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    let id_lower = id.trim().to_lowercase();
    let cache = PACK_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(&id_lower) {
            return Ok(hit.clone());
        }
    }

    let (_, packs) = read_attack_packs();
    let pack = packs
        .into_iter()
        .find(|p| p["id"].as_str().unwrap_or("").to_lowercase() == id_lower)
        .ok_or_else(|| anyhow!("未找到攻击包：{id}"))?;

    let mut terms: Vec<String> = Vec::new();
    if let Some(title) = pack["title"].as_str() {
        terms.push(title.to_string());
    }
    if let Some(arr) = pack["vulnerabilityClasses"].as_array() {
        for v in arr {
            if let Some(s) = v.as_str() {
                terms.push(s.to_string());
            }
        }
    }
    if let Some(arr) = pack["signals"]["pathTokens"].as_array() {
        for v in arr.iter().take(4) {
            if let Some(s) = v.as_str() {
                terms.push(s.to_string());
            }
        }
    }
    let search_q = if terms.is_empty() {
        id.to_string()
    } else {
        terms.into_iter().take(3).collect::<Vec<_>>().join(" ")
    };

    let related_skills = if let Ok(conn) = h1_pool().get() {
        search_skills_conn(&conn, &search_q, 6).unwrap_or_default()
    } else {
        Vec::new()
    };

    let sample_h1 = search_h1(&search_q, None, 8).unwrap_or_default();

    let res = json!({
        "pack": pack,
        "related_skills": related_skills,
        "sample_h1": sample_h1,
    });
    if let Ok(mut guard) = cache.lock() {
        guard.insert(id_lower, res.clone());
    }
    Ok(res)
}

fn search_skills_conn(conn: &Connection, query: &str, limit: usize) -> Result<Vec<Value>> {
    let lim = limit.clamp(1, 30) as i64;
    let fts_and = fts_escape(query);
    let fts_or = fts_escape_or(query);
    let sql = "SELECT m.skill_id, m.slug, m.origin, m.title, m.vuln_class, m.status, m.applicability, m.steps, m.verification, m.false_positives
               FROM (
                   SELECT skill_id, bm25(method_skills_fts) AS rk
                   FROM method_skills_fts
                   WHERE method_skills_fts MATCH ?1
                   ORDER BY rk
                   LIMIT ?2
               ) f
               JOIN method_skills m ON m.skill_id = f.skill_id
               ORDER BY f.rk";
    for fts_q in [fts_and.as_str(), fts_or.as_str()] {
        if fts_q.is_empty() {
            continue;
        }
        if let Ok(mut stmt) = conn.prepare_cached(sql) {
            if let Ok(rows) = stmt.query_map(params![fts_q, lim], map_skill_row) {
                let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
                if !items.is_empty() {
                    return Ok(items);
                }
            }
        }
        if fts_and == fts_or {
            break;
        }
    }

    let like_q = query.trim().to_string();
    let mut stmt = conn.prepare_cached(
        "SELECT skill_id, slug, origin, title, vuln_class, status, applicability, steps, verification, false_positives
         FROM method_skills
         WHERE title LIKE '%' || ?1 || '%' OR vuln_class LIKE '%' || ?1 || '%' OR applicability LIKE '%' || ?1 || '%'
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![like_q, lim], map_skill_row)?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

fn map_skill_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "skill_id": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
        "slug": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        "origin": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        "title": r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        "vuln_class": r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        "status": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        "applicability": r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        "steps": r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        "verification": r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        "false_positives": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
    }))
}

fn map_rag_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "extraction_id": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
        "cwe_id": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        "vuln_class": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        "root_cause": r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        "preconditions": r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        "discovery_method": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        "false_positive_conditions": r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        "bypass_technique": r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        "title": r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        "url": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
    }))
}

/// Search Stage-2 RAG knowledge extractions via subquery-first FTS5 + memoized LRU cache.
pub fn search_rag(query: &str, limit: usize) -> Result<Vec<Value>> {
    static RAG_SEARCH_CACHE: OnceLock<Mutex<HashMap<String, Vec<Value>>>> = OnceLock::new();
    let lim = limit.clamp(1, 100) as i64;
    let q = query.trim();
    let cache_key = format!("{lim}:{q}");
    let cache = RAG_SEARCH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(&cache_key) {
            return Ok(hit.clone());
        }
    }

    let conn = rag_pool().get()?;
    let store_and_ret = |items: Vec<Value>| -> Result<Vec<Value>> {
        if let Ok(mut guard) = cache.lock() {
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(cache_key, items.clone());
        }
        Ok(items)
    };

    if q.is_empty() {
        let mut stmt = conn.prepare_cached(
            "SELECT ke.extraction_id, ke.cwe_id, ke.vuln_class, ke.root_cause, ke.preconditions,
                    ke.discovery_method, ke.false_positive_conditions, ke.bypass_technique,
                    COALESCE(ci.title, ''), COALESCE(ci.url, '')
             FROM knowledge_extractions ke
             LEFT JOIN catalog_items ci ON ci.item_id = ke.item_id
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], map_rag_row)?;
        return store_and_ret(rows.filter_map(|r| r.ok()).collect());
    }

    // Fast exact CWE match if a CWE-xxx token is present
    let kw = extract_search_keywords(q);
    let cwe_tok = kw
        .iter()
        .find(|t| t.to_ascii_uppercase().starts_with("CWE-"))
        .map(|t| t.to_ascii_uppercase());

    let fts_and = fts_escape(q);
    let fts_or = fts_escape_or(q);
    let sql = "SELECT ke.extraction_id, ke.cwe_id, ke.vuln_class, ke.root_cause, ke.preconditions,
                      ke.discovery_method, ke.false_positive_conditions, ke.bypass_technique,
                      COALESCE(ci.title, ''), COALESCE(ci.url, '')
               FROM (
                   SELECT extraction_id, bm25(extractions_fts) AS rk
                   FROM extractions_fts
                   WHERE extractions_fts MATCH ?1
                   ORDER BY rk
                   LIMIT ?2
               ) f
               JOIN knowledge_extractions ke ON ke.extraction_id = f.extraction_id
               LEFT JOIN catalog_items ci ON ci.item_id = ke.item_id
               ORDER BY f.rk";
    let mut ran_ascii_fts = false;
    for fts_q in [fts_and.as_str(), fts_or.as_str()] {
        if fts_q.is_empty() {
            continue;
        }
        if fts_q.is_ascii() {
            ran_ascii_fts = true;
        }
        if let Ok(mut stmt) = conn.prepare_cached(sql) {
            if let Ok(rows) = stmt.query_map(params![fts_q, lim], map_rag_row) {
                let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
                if !items.is_empty() {
                    return store_and_ret(items);
                }
            }
        }
        if fts_and == fts_or {
            break;
        }
    }

    // Secondary fast FTS5 lookup on `catalog_items_fts` (titles) before giving up
    if !fts_or.is_empty() {
        let ci_sql = "SELECT ke.extraction_id, ke.cwe_id, ke.vuln_class, ke.root_cause, ke.preconditions,
                             ke.discovery_method, ke.false_positive_conditions, ke.bypass_technique,
                             COALESCE(ci.title, ''), COALESCE(ci.url, '')
                      FROM (
                          SELECT item_id, bm25(catalog_items_fts) AS rk
                          FROM catalog_items_fts
                          WHERE catalog_items_fts MATCH ?1
                          ORDER BY rk
                          LIMIT ?2
                      ) f
                      JOIN knowledge_extractions ke ON ke.item_id = f.item_id
                      LEFT JOIN catalog_items ci ON ci.item_id = ke.item_id
                      ORDER BY f.rk
                      LIMIT ?2";
        if let Ok(mut stmt) = conn.prepare_cached(ci_sql) {
            if let Ok(rows) = stmt.query_map(params![fts_or, lim], map_rag_row) {
                let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
                if !items.is_empty() {
                    return store_and_ret(items);
                }
            }
        }
    }

    if let Some(cwe) = cwe_tok {
        let mut stmt = conn.prepare_cached(
            "SELECT ke.extraction_id, ke.cwe_id, ke.vuln_class, ke.root_cause, ke.preconditions,
                    ke.discovery_method, ke.false_positive_conditions, ke.bypass_technique,
                    COALESCE(ci.title, ''), COALESCE(ci.url, '')
             FROM knowledge_extractions ke
             LEFT JOIN catalog_items ci ON ci.item_id = ke.item_id
             WHERE UPPER(ke.cwe_id) = ?1
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![cwe, lim], map_rag_row)?;
        let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
        if !items.is_empty() {
            return store_and_ret(items);
        }
    }

    // Avoid ~1,000ms 155MB full-table LIKE scan when ASCII FTS5 already searched all English columns!
    if ran_ascii_fts {
        return store_and_ret(Vec::new());
    }

    let mut stmt = conn.prepare_cached(
        "SELECT ke.extraction_id, ke.cwe_id, ke.vuln_class, ke.root_cause, ke.preconditions,
                ke.discovery_method, ke.false_positive_conditions, ke.bypass_technique,
                COALESCE(ci.title, ''), COALESCE(ci.url, '')
         FROM knowledge_extractions ke
         LEFT JOIN catalog_items ci ON ci.item_id = ke.item_id
         WHERE ke.vuln_class LIKE '%' || ?1 || '%'
            OR ke.cwe_id LIKE '%' || ?1 || '%'
            OR COALESCE(ci.title, '') LIKE '%' || ?1 || '%'
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![q, lim], map_rag_row)?;
    store_and_ret(rows.filter_map(|r| r.ok()).collect())
}

fn map_h1_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "report_id": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
        "title": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        "headline": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        "program": r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        "severity": r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        "weakness": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        "disclosed_at": r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        "vuln_family": r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        "affected_component": r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        "url": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
    }))
}

/// Search HackerOne disclosed reports via subquery-first FTS5 + memoized cache.
pub fn search_h1(query: &str, category: Option<&str>, limit: usize) -> Result<Vec<Value>> {
    static H1_SEARCH_CACHE: OnceLock<Mutex<HashMap<String, Vec<Value>>>> = OnceLock::new();
    let lim = limit.clamp(1, 100) as i64;
    let q = query.trim();
    let cat = category.map(str::trim).unwrap_or("");
    let cache_key = format!("{lim}:{cat}:{q}");
    let cache = H1_SEARCH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(&cache_key) {
            return Ok(hit.clone());
        }
    }

    let conn = h1_pool().get()?;
    let store_and_ret = |items: Vec<Value>| -> Result<Vec<Value>> {
        if let Ok(mut guard) = cache.lock() {
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(cache_key, items.clone());
        }
        Ok(items)
    };

    if q.is_empty() {
        let mut stmt = conn.prepare_cached(
            "SELECT report_id, title, headline, program, severity, weakness, disclosed_at, vuln_family, affected_component, url
             FROM h1_reports
             WHERE (?1 = '' OR LOWER(vuln_family) LIKE '%' || LOWER(?1) || '%' OR LOWER(weakness) LIKE '%' || LOWER(?1) || '%')
             ORDER BY disclosed_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![cat, lim], map_h1_row)?;
        return store_and_ret(rows.filter_map(|r| r.ok()).collect());
    }

    let fts_and = fts_escape(q);
    let fts_or = fts_escape_or(q);
    let mut ran_ascii_fts = false;
    if cat.is_empty() {
        let sql = "SELECT h.report_id, h.title, h.headline, h.program, h.severity, h.weakness, h.disclosed_at, h.vuln_family, h.affected_component, h.url
                   FROM (
                       SELECT report_id, bm25(h1_reports_fts) AS rk
                       FROM h1_reports_fts
                       WHERE h1_reports_fts MATCH ?1
                       ORDER BY rk
                       LIMIT ?2
                   ) f
                   JOIN h1_reports h ON h.report_id = f.report_id
                   ORDER BY f.rk";
        for fts_q in [fts_and.as_str(), fts_or.as_str()] {
            if fts_q.is_empty() {
                continue;
            }
            if fts_q.is_ascii() {
                ran_ascii_fts = true;
            }
            if let Ok(mut stmt) = conn.prepare_cached(sql) {
                if let Ok(rows) = stmt.query_map(params![fts_q, lim], map_h1_row) {
                    let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
                    if !items.is_empty() {
                        return store_and_ret(items);
                    }
                }
            }
            if fts_and == fts_or {
                break;
            }
        }
    } else {
        let sql = "SELECT h.report_id, h.title, h.headline, h.program, h.severity, h.weakness, h.disclosed_at, h.vuln_family, h.affected_component, h.url
                   FROM h1_reports_fts
                   JOIN h1_reports h ON h.report_id = h1_reports_fts.report_id
                   WHERE h1_reports_fts MATCH ?1
                     AND (LOWER(h.vuln_family) LIKE '%' || LOWER(?2) || '%' OR LOWER(h.weakness) LIKE '%' || LOWER(?2) || '%')
                   ORDER BY bm25(h1_reports_fts)
                   LIMIT ?3";
        for fts_q in [fts_and.as_str(), fts_or.as_str()] {
            if fts_q.is_empty() {
                continue;
            }
            if fts_q.is_ascii() {
                ran_ascii_fts = true;
            }
            if let Ok(mut stmt) = conn.prepare_cached(sql) {
                if let Ok(rows) = stmt.query_map(params![fts_q, cat, lim], map_h1_row) {
                    let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
                    if !items.is_empty() {
                        return store_and_ret(items);
                    }
                }
            }
            if fts_and == fts_or {
                break;
            }
        }
    }

    if ran_ascii_fts {
        return store_and_ret(Vec::new());
    }

    let mut stmt = conn.prepare_cached(
        "SELECT report_id, title, headline, program, severity, weakness, disclosed_at, vuln_family, affected_component, url
         FROM h1_reports
         WHERE (title LIKE '%' || ?1 || '%' OR headline LIKE '%' || ?1 || '%' OR weakness LIKE '%' || ?1 || '%' OR vuln_family LIKE '%' || ?1 || '%')
           AND (?2 = '' OR LOWER(vuln_family) LIKE '%' || LOWER(?2) || '%' OR LOWER(weakness) LIKE '%' || LOWER(?2) || '%')
         ORDER BY disclosed_at DESC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![q, cat, lim], map_h1_row)?;
    store_and_ret(rows.filter_map(|r| r.ok()).collect())
}

/// Full detail for a single HackerOne report.
pub fn h1_detail(report_id: &str) -> Result<Value> {
    let conn = h1_pool().get()?;
    let mut stmt = conn.prepare_cached(
        "SELECT report_id, url, title, headline, program, severity, weakness, disclosed_at,
                analysis_status, keywords_json, vuln_family, affected_component, affected_versions,
                summary, root_cause, preconditions, actors, operation, discovery_method,
                reproduction, proof, impact, mitigation, false_positive_notes, trust_boundary, excerpts_text
         FROM h1_reports WHERE report_id = ?1",
    )?;
    let val = stmt
        .query_row(params![report_id.trim()], |r| {
            let kw_raw = r.get::<_, Option<String>>(9)?.unwrap_or_default();
            let keywords: Value = serde_json::from_str(&kw_raw).unwrap_or(Value::Array(vec![]));
            Ok(json!({
                "report_id": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                "url": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                "title": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                "headline": r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                "program": r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                "severity": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                "weakness": r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                "disclosed_at": r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                "analysis_status": r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                "keywords": keywords,
                "vuln_family": r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                "affected_component": r.get::<_, Option<String>>(11)?.unwrap_or_default(),
                "affected_versions": r.get::<_, Option<String>>(12)?.unwrap_or_default(),
                "summary": r.get::<_, Option<String>>(13)?.unwrap_or_default(),
                "root_cause": r.get::<_, Option<String>>(14)?.unwrap_or_default(),
                "preconditions": r.get::<_, Option<String>>(15)?.unwrap_or_default(),
                "actors": r.get::<_, Option<String>>(16)?.unwrap_or_default(),
                "operation": r.get::<_, Option<String>>(17)?.unwrap_or_default(),
                "discovery_method": r.get::<_, Option<String>>(18)?.unwrap_or_default(),
                "reproduction": r.get::<_, Option<String>>(19)?.unwrap_or_default(),
                "proof": r.get::<_, Option<String>>(20)?.unwrap_or_default(),
                "impact": r.get::<_, Option<String>>(21)?.unwrap_or_default(),
                "mitigation": r.get::<_, Option<String>>(22)?.unwrap_or_default(),
                "false_positive_notes": r.get::<_, Option<String>>(23)?.unwrap_or_default(),
                "trust_boundary": r.get::<_, Option<String>>(24)?.unwrap_or_default(),
                "excerpts_text": r.get::<_, Option<String>>(25)?.unwrap_or_default(),
            }))
        })
        .map_err(|_| anyhow!("未找到 HackerOne 报告：{report_id}"))?;
    Ok(val)
}

/// Correlate a CVE from cvedeck.db with DevoxKnowledge attack packs, H1 reports, and RAG extractions.
pub fn for_cve(conn: &Connection, cve_id: &str) -> Result<Value> {
    static CVE_DEVOX_CACHE: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    let norm_key = cve_id.trim().to_uppercase();
    let cache = CVE_DEVOX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(hit) = guard.get(&norm_key) {
            return Ok(hit.clone());
        }
    }

    let v = crate::db::vuln_full(conn, &norm_key)
        .ok()
        .flatten()
        .or_else(|| crate::db::vuln_full(conn, cve_id.trim()).ok().flatten())
        .ok_or_else(|| anyhow!("本地漏洞库中未找到 {cve_id}"))?;

    let mut query_terms: Vec<String> = Vec::new();
    for cwe in &v.cwes {
        query_terms.push(cwe.clone());
        if let Some(num) = cwe.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()) {
            if let Some(name) = crate::db::cwe_name(conn, num) {
                query_terms.push(name);
            }
        }
    }
    if !v.card.product.is_empty() {
        query_terms.push(v.card.product.clone());
    }
    for cat in &v.card.cats {
        query_terms.push(cat.clone());
    }

    let (_, packs) = read_attack_packs();
    let haystack = format!(
        "{} {} {} {} {}",
        v.card.title,
        v.description,
        v.cwes.join(" "),
        v.card.cats.join(" "),
        query_terms.join(" ")
    )
    .to_lowercase();

    let matched_packs: Vec<Value> = packs
        .into_iter()
        .filter(|p| {
            let id = p["id"].as_str().unwrap_or("").to_lowercase();
            let title = p["title"].as_str().unwrap_or("").to_lowercase();
            let mut hit = (!id.is_empty() && haystack.contains(&id))
                || (!title.is_empty() && title.split_whitespace().any(|w| w.len() > 3 && haystack.contains(w)));
            if !hit {
                if let Some(classes) = p["vulnerabilityClasses"].as_array() {
                    hit = classes.iter().any(|c| {
                        c.as_str()
                            .map(|s| haystack.contains(&s.to_lowercase()))
                            .unwrap_or(false)
                    });
                }
            }
            hit
        })
        .take(5)
        .collect();

    let search_q = if !query_terms.is_empty() {
        query_terms.iter().take(3).cloned().collect::<Vec<_>>().join(" ")
    } else {
        v.card
            .title
            .split_whitespace()
            .take(4)
            .collect::<Vec<_>>()
            .join(" ")
    };

    let related_h1 = search_h1(&search_q, None, 6).unwrap_or_default();
    let related_rag = search_rag(&search_q, 6).unwrap_or_default();

    let res = json!({
        "cve_id": v.card.id,
        "matched_packs": matched_packs,
        "related_h1": related_h1,
        "related_rag": related_rag,
    });
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(norm_key, res.clone());
    }
    Ok(res)
}

/// CLI self-test (`--self-test-devox [--self-test-out <file>]`).
pub fn run_self_test(out_path: Option<&str>) -> i32 {
    let t0 = Instant::now();
    let ov = overview();
    let t_ov = t0.elapsed().as_millis();

    let t1 = Instant::now();
    let h1_res = search_h1("SSRF CWE-918", None, 3);
    let t_h1 = t1.elapsed().as_millis();

    let t2 = Instant::now();
    let rag_res = search_rag("SQL injection CWE-89", 3);
    let t_rag = t2.elapsed().as_millis();

    let t3 = Instant::now();
    let pack_res = pack("bola");
    let t_pack = t3.elapsed().as_millis();

    let zh_h1_res = search_h1("如何排查SSRF和CWE-918绕过案例", None, 3);
    let zh_rag_res = search_rag("剖析CWE-89的SQL注入漏洞根因", 3);
    let zh_fts_ok = zh_h1_res.as_ref().map(|r| !r.is_empty()).unwrap_or(false)
        && zh_rag_res.as_ref().map(|r| !r.is_empty()).unwrap_or(false);

    let ok = ov["available"].as_bool().unwrap_or(false)
        && h1_res.as_ref().map(|r| !r.is_empty()).unwrap_or(false)
        && rag_res.as_ref().map(|r| !r.is_empty()).unwrap_or(false)
        && pack_res.is_ok()
        && zh_fts_ok;

    let summary = json!({
        "ok": ok,
        "total_ms": t0.elapsed().as_millis(),
        "overview": {
            "ms": t_ov,
            "packs_count": ov["packs_count"],
            "h1_count": ov["h1_count"],
            "skills_count": ov["skills_count"],
            "extractions_count": ov["extractions_count"],
        },
        "h1_search": {
            "ms": t_h1,
            "count": h1_res.as_ref().map(|r| r.len()).unwrap_or(0),
            "error": h1_res.as_ref().err().map(|e| e.to_string()),
        },
        "rag_search": {
            "ms": t_rag,
            "count": rag_res.as_ref().map(|r| r.len()).unwrap_or(0),
            "error": rag_res.as_ref().err().map(|e| e.to_string()),
        },
        "pack_lookup": {
            "ms": t_pack,
            "ok": pack_res.is_ok(),
            "error": pack_res.as_ref().err().map(|e| e.to_string()),
        },
        "zh_spaceless_fts": {
            "ok": zh_fts_ok,
            "h1_count": zh_h1_res.as_ref().map(|r| r.len()).unwrap_or(0),
            "rag_count": zh_rag_res.as_ref().map(|r| r.len()).unwrap_or(0),
        }
    });

    let pretty = serde_json::to_string_pretty(&summary).unwrap_or_else(|_| summary.to_string());
    println!("{pretty}");
    if let Some(p) = out_path {
        let _ = std::fs::write(p, &pretty);
    }
    if ok { 0 } else { 1 }
}
