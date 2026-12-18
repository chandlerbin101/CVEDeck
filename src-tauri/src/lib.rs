//! CVEDeck — Tauri wiring: state, commands, background sync, theme bridge.

mod ai;
mod arena;
mod chat;
mod db;
mod devox;
mod enrich;
mod feeds;
mod playbook;
mod sync;
mod taxonomy;
mod versions;

use db::{Card, Filters};
use rusqlite::{params, Connection};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;
use tauri::{Emitter, Manager, State};

struct RoPool {
    path: PathBuf,
    conns: Mutex<Vec<Connection>>,
}

struct RoGuard<'a> {
    pool: &'a RoPool,
    conn: Option<Connection>,
}

impl std::ops::Deref for RoGuard<'_> {
    type Target = Connection;
    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("ro conn present")
    }
}

impl Drop for RoGuard<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            if let Ok(mut list) = self.pool.conns.lock() {
                if list.len() < 6 {
                    list.push(c);
                }
            }
        }
    }
}

impl RoPool {
    fn new(path: PathBuf) -> Self {
        let mut initial = Vec::with_capacity(2);
        if path.is_file() {
            for _ in 0..2 {
                if let Ok(c) = db::open_readonly(&path) {
                    initial.push(c);
                }
            }
        }
        Self {
            path,
            conns: Mutex::new(initial),
        }
    }

    fn get(&self) -> anyhow::Result<RoGuard<'_>> {
        if let Ok(mut list) = self.conns.lock() {
            if let Some(c) = list.pop() {
                return Ok(RoGuard {
                    pool: self,
                    conn: Some(c),
                });
            }
        }
        let c = db::open_readonly(&self.path)?;
        Ok(RoGuard {
            pool: self,
            conn: Some(c),
        })
    }
}

struct AppInner {
    db: Mutex<Connection>,
    ro: RoPool,
    db_path: PathBuf,
    cache_dir: PathBuf,
    sync: sync::Shared,
    cancel: Arc<AtomicBool>,
    mem_cache: Mutex<HashMap<String, Value>>,
}

struct AppState {
    inner: Arc<AppInner>,
}

impl AppInner {
    fn clear_caches(&self) {
        if let Ok(mut m) = self.mem_cache.lock() {
            m.clear();
        }
        db::clear_list_count_cache();
    }

    /// Fast two-tier cache: in-memory HashMap (0.002 ms) backed by `settings` table (`cache:{key}` tagged with `last_sync`).
    fn persisted_cached<T: Serialize + serde::de::DeserializeOwned>(
        &self,
        key: &str,
        compute: impl FnOnce(&Connection) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        if let Ok(guard) = self.mem_cache.lock() {
            if let Some(v) = guard.get(key) {
                if let Ok(parsed) = serde_json::from_value::<T>(v.clone()) {
                    return Ok(parsed);
                }
            }
        }

        let ro_conn = self.ro.get()?;
        let stamp = db::get_setting(&ro_conn, "last_sync");
        let raw = db::get_setting(&ro_conn, &format!("cache:{key}"));
        if let Ok((s, v)) = serde_json::from_str::<(String, T)>(&raw) {
            if s == stamp && !stamp.is_empty() {
                if let Ok(val) = serde_json::to_value(&v) {
                    if let Ok(mut guard) = self.mem_cache.lock() {
                        guard.insert(key.to_string(), val);
                    }
                }
                return Ok(v);
            }
        }

        let v = compute(&ro_conn)?;
        drop(ro_conn);

        if let Ok(val) = serde_json::to_value(&v) {
            if let Ok(mut guard) = self.mem_cache.lock() {
                if guard.len() > 256 {
                    guard.clear();
                }
                guard.insert(key.to_string(), val);
            }
        }
        if !stamp.is_empty() {
            if let Ok(serialized) = serde_json::to_string(&(&stamp, &v)) {
                if let Ok(wconn) = self.db.lock() {
                    let _ = db::set_setting(&wconn, &format!("cache:{key}"), &serialized);
                }
            }
        }
        Ok(v)
    }
}

type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct CategoryView {
    #[serde(flatten)]
    cat: taxonomy::Category,
    count: i64,
    kev: i64,
}

#[tauri::command]
async fn categories(state: State<'_, AppState>) -> Res<Vec<CategoryView>> {
    let st = state.inner.clone();
    blocking(move || {
        let counts_vec: Vec<(String, i64, i64)> = st
            .persisted_cached("category_counts", |conn| db::category_counts(conn))
            .map_err(err)?;
        let counts: HashMap<String, (i64, i64)> = counts_vec
            .into_iter()
            .map(|(s, c, k)| (s, (c, k)))
            .collect();
        Ok(taxonomy::categories()
            .iter()
            .map(|c| {
                let (count, kev) = counts.get(c.slug).copied().unwrap_or((0, 0));
                CategoryView { cat: *c, count, kev }
            })
            .collect())
    })
    .await
}

#[derive(Serialize)]
struct Shelf {
    key: String,
    title: String,
    subtitle: String,
    style: String, // "cards" | "wide" | "category"
    filters: Value,
    items: Vec<Card>,
}

fn shelf(
    conn: &Connection,
    key: &str,
    title: &str,
    subtitle: &str,
    style: &str,
    filters: Value,
    tail: &str,
    p: &[&dyn rusqlite::ToSql],
) -> Option<Shelf> {
    let items = db::cards(conn, tail, p).ok()?;
    if items.len() < 3 {
        return None;
    }
    Some(Shelf {
        key: key.into(),
        title: title.into(),
        subtitle: subtitle.into(),
        style: style.into(),
        filters,
        items,
    })
}

/// Featured categories on the home page, in order.
const HOME_CATEGORIES: &[&str] = &[
    "pwn", "web", "active-directory", "linux-privesc", "windows-privesc", "kernel", "browser",
    "vpn-edge", "cloud", "containers", "ai-ml", "crypto", "mobile-android", "mobile-ios",
    "hardware-iot", "ics-scada", "supply-chain", "cms", "deserialization", "lang-python",
    "lang-javascript", "lang-java", "lang-go", "lang-rust", "lang-php", "lang-c",
];

#[tauri::command]
async fn home(state: State<'_, AppState>) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let mut v: Value = st
            .persisted_cached("home:zh-CN", |conn| home_compute(conn))
            .map_err(err)?;
        let ro = st.ro.get().map_err(err)?;
        let history = db::cards(&ro, "JOIN history h ON h.vuln_id = v.id ORDER BY h.seen DESC LIMIT 8", &[]).unwrap_or_default();
        v["history"] = json!(history);
        Ok(v)
    })
    .await
}

fn home_compute(conn: &Connection) -> anyhow::Result<Value> {
    let conn = conn;
    let mut shelves: Vec<Shelf> = Vec::new();
    let lim = 24i64;
    let ticker = db::cards(
        &conn,
        "WHERE v.description <> '' ORDER BY v.published DESC LIMIT 48",
        &[],
    )?;
    let mut push = |s: Option<Shelf>| {
        if let Some(s) = s {
            shelves.push(s)
        }
    };
    push(shelf(&conn, "kev", "已在野利用", "CISA 已知在野利用漏洞目录（KEV）最新收录", "cards",
        json!({"kev": true, "sort": "kev"}), "WHERE v.kev = 1 ORDER BY v.kev_added DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "trending", "近期风向", "近 120 天披露的漏洞中，利用概率（EPSS）居于前列", "cards",
        json!({"sort": "epss", "min_epss": 0.01}),
        "WHERE v.published >= date('now','-120 day') AND v.epss IS NOT NULL ORDER BY v.epss DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "critical", "本月严重漏洞", "近 30 天披露的 CVSS 9.0+ 高危焦点，按热度排序", "cards",
        json!({"severity": ["CRITICAL"], "sort": "heat"}),
        "WHERE v.severity = 'CRITICAL' AND v.published >= date('now','-30 day') ORDER BY v.heat DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "poc", "新晋 PoC", "近期已有 GitHub 公开概念验证代码的漏洞", "cards",
        json!({"poc": true, "sort": "new"}), "WHERE v.n_poc > 0 ORDER BY v.published DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "msf", "Metasploit 开箱即用", "一行 `use` 直达——已收录现成 Metasploit 利用模块", "cards",
        json!({"msf": true, "sort": "new"}), "WHERE v.n_msf > 0 ORDER BY v.published DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "ransomware", "勒索组织常客", "CISA 确认已被用于真实勒索攻击活动的漏洞", "cards",
        json!({"kev": true, "sort": "kev"}), "WHERE v.kev_ransomware = 'Known' ORDER BY v.kev_added DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "nuclei", "Nuclei 一键扫描", "已配备 ProjectDiscovery 官方自动化检测模板", "cards",
        json!({"nuclei": true, "sort": "new"}), "WHERE v.n_nuclei > 0 ORDER BY v.published DESC LIMIT ?1", &[&lim]));
    push(shelf(&conn, "classics", "经典殿堂", "每位 CTF 选手与渗透测试工程师都绕不开的传奇漏洞", "cards",
        json!({"sort": "heat"}), "WHERE v.published < date('now','-2 year') ORDER BY v.heat DESC LIMIT ?1", &[&lim]));
    let cats = taxonomy::categories();
    for slug in HOME_CATEGORIES {
        let Some(c) = cats.iter().find(|c| c.slug == *slug) else { continue };
        push(shelf(
            &conn,
            &format!("cat:{slug}"),
            c.name,
            c.tagline,
            "category",
            json!({"category": slug, "sort": "heat"}),
            "JOIN vuln_cats vc ON vc.vuln_id = v.id WHERE vc.slug = ?1 AND v.published >= date('now','-3 year')
             ORDER BY v.heat DESC LIMIT ?2",
            &[slug, &lim],
        ));
    }
    let stats = db::stats(&conn)?;
    Ok(json!({ "ticker": ticker, "shelves": shelves, "stats": stats }))
}

#[tauri::command]
async fn list(state: State<'_, AppState>, filters: Filters, offset: i64, limit: i64) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        let (rows, total) = db::list(&conn, &filters, offset, limit.clamp(1, 500)).map_err(err)?;
        Ok(json!({ "rows": rows, "total": total }))
    })
    .await
}

#[tauri::command]
async fn category(state: State<'_, AppState>, slug: String) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let Some(c) = taxonomy::categories().iter().find(|c| c.slug == slug).copied() else {
            return Err(format!("未知分类：{slug}"));
        };
        let cache_key = format!("cat:v2:{slug}");
        st.persisted_cached(&cache_key, |conn| {
            let (total, kev, exploits, critical, msf, this_year): (i64, i64, i64, i64, i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(v.kev), 0),
                            COALESCE(SUM(CASE WHEN v.n_edb + v.n_msf + v.n_nuclei + v.n_poc > 0 THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.severity = 'CRITICAL' THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.n_msf > 0 THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(CASE WHEN v.published >= strftime('%Y-01-01','now') THEN 1 ELSE 0 END), 0)
                     FROM vuln_cats vc JOIN vulns v ON v.id = vc.vuln_id WHERE vc.slug = ?1",
                    [&slug],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .unwrap_or((0, 0, 0, 0, 0, 0));
            let stats = json!({
                "total": total,
                "kev": kev,
                "exploits": exploits,
                "critical": critical,
                "msf": msf,
                "this_year": this_year,
            });
            let mut st_prod = conn.prepare(
                "SELECT v.vendor, v.product, COUNT(*) n
                 FROM vuln_cats vc JOIN vulns v ON v.id = vc.vuln_id
                 WHERE vc.slug = ?1 AND v.product <> ''
                 GROUP BY v.vendor, v.product ORDER BY n DESC LIMIT 12",
            )?;
            let products: Vec<Value> = st_prod
                .query_map([&slug], |r| {
                    Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "count": r.get::<_, i64>(2)? }))
                })?
                .filter_map(|r| r.ok())
                .collect();
            let featured = if total >= 20_000 {
                db::cards(
                    conn,
                    "WHERE EXISTS (SELECT 1 FROM vuln_cats vc WHERE vc.slug = ?1 AND vc.vuln_id = v.id)
                     ORDER BY v.heat DESC, v.published DESC LIMIT 12",
                    &[&slug],
                )?
            } else {
                db::cards(
                    conn,
                    "JOIN vuln_cats vc ON vc.vuln_id = v.id WHERE vc.slug = ?1 ORDER BY v.heat DESC LIMIT 12",
                    &[&slug],
                )?
            };
            let primer = playbook::class_primer(&slug);
            Ok(json!({ "category": c, "stats": stats, "products": products, "featured": featured, "primer": primer }))
        })
        .map_err(err)
    })
    .await
}

#[tauri::command]
async fn search(state: State<'_, AppState>, query: String, filters: Filters, limit: i64) -> Res<Vec<Card>> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        db::search(&conn, &query, &filters, limit.clamp(1, 500)).map_err(err)
    })
    .await
}

// ---------------------------------------------------------------------------
// Products & versions
// ---------------------------------------------------------------------------

#[tauri::command]
async fn products(state: State<'_, AppState>, query: String, limit: i64) -> Res<Vec<Value>> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        let q = query.trim().to_lowercase().replace(' ', "_");
        let lim = limit.clamp(1, 500);
        let rows: Vec<Value> = if q.is_empty() {
            let mut stmt = conn
                .prepare_cached("SELECT vendor, product, part, n, kev, crit, latest FROM products ORDER BY n DESC LIMIT ?1")
                .map_err(err)?;
            let mapped = stmt
                .query_map(params![lim], |r| {
                    Ok(json!({
                        "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "part": r.get::<_, String>(2)?,
                        "count": r.get::<_, i64>(3)?, "kev": r.get::<_, i64>(4)?, "critical": r.get::<_, i64>(5)?, "latest": r.get::<_, String>(6)?,
                    }))
                })
                .map_err(err)?;
            mapped.filter_map(|r| r.ok()).collect()
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT vendor, product, part, n, kev, crit, latest FROM products
                     WHERE product LIKE '%' || ?1 || '%' OR vendor LIKE '%' || ?1 || '%'
                     ORDER BY (product = ?1) DESC, n DESC LIMIT ?2",
                )
                .map_err(err)?;
            let mapped = stmt
                .query_map(params![q, lim], |r| {
                    Ok(json!({
                        "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "part": r.get::<_, String>(2)?,
                        "count": r.get::<_, i64>(3)?, "kev": r.get::<_, i64>(4)?, "critical": r.get::<_, i64>(5)?, "latest": r.get::<_, String>(6)?,
                    }))
                })
                .map_err(err)?;
            mapped.filter_map(|r| r.ok()).collect()
        };
        Ok(rows)
    })
    .await
}

#[tauri::command]
async fn product(state: State<'_, AppState>, vendor: String, product: String) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let cache_key = format!("prod:v1:{vendor}:{product}");
        if let Ok(guard) = st.mem_cache.lock() {
            if let Some(cached) = guard.get(&cache_key) {
                return Ok(cached.clone());
            }
        }
        let conn = st.ro.get().map_err(err)?;
        let idx = versions::load(&conn, &vendor, &product).map_err(err)?;
        let table = idx.table(&conn, 600).map_err(err)?;
        let branches: Vec<Value> = versions::branches(&table)
            .into_iter()
            .map(|(b, rows)| json!({ "branch": b, "versions": rows }))
            .collect();
        let hot = db::cards(
            &conn,
            "WHERE v.id IN (SELECT DISTINCT vuln_id FROM cpe_match WHERE vendor = ?1 AND product = ?2) ORDER BY v.heat DESC LIMIT 24",
            &[&vendor, &product],
        )
        .map_err(err)?;
        let summary = conn
            .query_row(
                "SELECT n, kev, crit, latest, part FROM products WHERE vendor = ?1 AND product = ?2",
                params![vendor, product],
                |r| Ok(json!({ "count": r.get::<_, i64>(0)?, "kev": r.get::<_, i64>(1)?, "critical": r.get::<_, i64>(2)?, "latest": r.get::<_, String>(3)?, "part": r.get::<_, String>(4)? })),
            )
            .unwrap_or(Value::Null);
        let val = json!({ "vendor": vendor, "product": product, "summary": summary, "branches": branches, "hot": hot, "versions": table.len() });
        if let Ok(mut guard) = st.mem_cache.lock() {
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(cache_key, val.clone());
        }
        Ok(val)
    })
    .await
}

#[tauri::command]
async fn product_version(state: State<'_, AppState>, vendor: String, product: String, version: String, filters: Filters) -> Res<Vec<Card>> {
    let st = state.inner.clone();
    blocking(move || {
        let ids = {
            let ro = st.ro.get().map_err(err)?;
            let idx = versions::load(&ro, &vendor, &product).map_err(err)?;
            idx.affecting(&version)
        };
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let conn = st.db.lock().map_err(err)?;
        conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS pick (id TEXT PRIMARY KEY); DELETE FROM pick;").map_err(err)?;
        {
            let mut stmt = conn.prepare_cached("INSERT OR IGNORE INTO pick (id) VALUES (?1)").map_err(err)?;
            for id in &ids {
                stmt.execute([id]).map_err(err)?;
            }
        }
        let mut f = filters;
        if f.sort.is_empty() {
            f.sort = "heat".into();
        }
        let (rows, _) = db::list_where(&conn, &f, "v.id IN (SELECT id FROM pick)", 0, 5000).map_err(err)?;
        Ok(rows)
    })
    .await
}

// ---------------------------------------------------------------------------
// Vulnerability page
// ---------------------------------------------------------------------------

#[tauri::command]
async fn vuln(state: State<'_, AppState>, id: String) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let norm_id = id.trim().to_string();
        let conn = st.ro.get().map_err(err)?;
        let Some(full) = db::vuln_full(&conn, &norm_id).map_err(err)? else {
            return Err(format!("本地数据库暂未收录 {norm_id}"));
        };
        let real_id = full.card.id.clone();

        // Update browsing history asynchronously off the critical card-click path.
        let st_bg = st.clone();
        let hist_id = real_id.clone();
        tauri::async_runtime::spawn_blocking(move || {
            if let Ok(wconn) = st_bg.db.lock() {
                let _ = db::touch_history(&wconn, &hist_id);
            }
        });

        let exploits = db::exploits_for(&conn, &real_id).map_err(err)?;
        let packages = db::packages_for(&conn, &real_id).map_err(err)?;
        let mut cwes = Vec::new();
        for c in &full.cwes {
            if let Some(n) = c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()) {
                if let Some(row) = db::cwe(&conn, n, 4).map_err(err)? {
                    cwes.push(row);
                }
            }
        }
        let all = taxonomy::categories();
        let cats: Vec<&taxonomy::Category> = full
            .card
            .cats
            .iter()
            .filter_map(|s| all.iter().find(|c| c.slug == s))
            .collect();
        let slugs: Vec<&str> = full.card.cats.iter().map(|s| s.as_str()).collect();
        let msf = exploits.iter().find(|e| e.source == "metasploit").map(|e| e.reference.clone());
        let nuc = exploits.iter().find(|e| e.source == "nuclei").map(|e| e.reference.clone());
        let edb_ids: Vec<i64> = exploits
            .iter()
            .filter(|e| e.source == "exploitdb")
            .filter_map(|e| e.reference.parse().ok())
            .collect();
        let pk: Vec<(String, String, String)> = packages
            .iter()
            .map(|p| (p.ecosystem.clone(), p.name.clone(), p.fixed.clone()))
            .collect();
        let pin = playbook::PlaybookInput {
            cve: &real_id,
            slugs: &slugs,
            cwes: &full.cwes,
            has_msf: msf.as_deref(),
            has_nuclei: nuc.as_deref(),
            edb_ids: &edb_ids,
            packages: &pk,
        };
        let tools = playbook::tools_for(&pin);
        let fix = playbook::fix_steps(&pin);
        let primers: Vec<playbook::ClassPrimer> = slugs.iter().filter_map(|s| playbook::class_primer(s)).take(4).collect();
        let related = if !full.card.product.is_empty() {
            db::cards(
                &conn,
                "WHERE v.product = ?1 AND v.vendor = ?2 AND v.id <> ?3 ORDER BY v.heat DESC LIMIT 16",
                &[&full.card.product, &full.card.vendor, &real_id],
            )
            .unwrap_or_default()
        } else {
            vec![]
        };
        let similar = match full.cwes.first() {
            Some(cwe) if cwe.starts_with("CWE-") => db::cards(
                &conn,
                "WHERE (' ' || v.cwes || ' ') LIKE ?1 AND v.id <> ?2 AND (v.kev = 1 OR v.n_msf > 0 OR v.n_edb > 0)
                 ORDER BY v.heat DESC LIMIT 16",
                &[&format!("% {cwe} %"), &real_id],
            )
            .unwrap_or_default(),
            _ => vec![],
        };
        let attack = db::attack_for(&conn, &real_id, &full.cwes).unwrap_or_default();
        let cpe_products: Vec<Value> = conn
            .prepare_cached("SELECT DISTINCT vendor, product FROM cpe_match WHERE vuln_id = ?1 LIMIT 12")
            .and_then(|mut st_cpe| {
                st_cpe
                    .query_map(params![real_id], |r| Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)? })))
                    .map(|it| it.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        // Bundle cached translation & cached enrichments so frame-0 paint needs zero extra round-trips.
        let cached_tr = db::enrich_get(&conn, &format!("zh:cve:{real_id}"), "zh", i64::MAX / 2).unwrap_or(Value::Null);
        let cached_ai = db::enrich_get(&conn, &real_id, "ai", i64::MAX / 2).unwrap_or(Value::Null);
        let mut cached_enrich = serde_json::Map::new();
        for s in ["cve", "epss", "github", "osv", "cvedetails", "virustotal"] {
            if let Some(v) = db::enrich_get(&conn, &real_id, s, enrich::max_age(s)) {
                cached_enrich.insert(s.into(), v);
            }
        }

        Ok(json!({
            "vuln": full,
            "attack": attack,
            "cpe_products": cpe_products,
            "exploits": exploits,
            "packages": packages,
            "cwes": cwes,
            "categories": cats,
            "tools": tools,
            "fix": fix,
            "primers": primers,
            "note": db::note(&conn, &real_id),
            "saved": db::is_saved(&conn, &real_id),
            "related": related,
            "similar": similar,
            "cached_tr": cached_tr,
            "cached_ai": cached_ai,
            "cached_enrich": if cached_enrich.is_empty() { Value::Null } else { Value::Object(cached_enrich) },
        }))
    })
    .await
}

#[tauri::command]
async fn enrich(state: State<'_, AppState>, id: String, force: bool) -> Res<Value> {
    let st = state.inner.clone();
    let id_cl = id.clone();
    let (mut have, need, keys): (serde_json::Map<String, Value>, Vec<&'static str>, enrich::Keys) = blocking(move || {
        let sources = ["cve", "epss", "github", "osv", "cvedetails", "virustotal"];
        let conn = st.ro.get().map_err(err)?;
        let mut have = serde_json::Map::new();
        let mut need = Vec::new();
        for s in sources {
            match (!force).then(|| db::enrich_get(&conn, &id_cl, s, enrich::max_age(s))).flatten() {
                Some(v) => {
                    have.insert(s.into(), v);
                }
                None => need.push(s),
            }
        }
        let keys = enrich::Keys {
            github: db::get_setting(&conn, "github_token"),
            cvedetails: db::get_setting(&conn, "cvedetails_key"),
            virustotal: db::get_setting(&conn, "vt_key"),
        };
        Ok((have, need, keys))
    })
    .await?;

    let mut errors = Vec::new();
    let mut updated = false;
    if !need.is_empty() {
        let (got, errs) = enrich::fetch(&id, &need, &keys).await;
        errors = errs;
        let to_save = vec![
            ("cve", got.cve),
            ("epss", got.epss),
            ("github", got.github),
            ("osv", got.osv),
            ("cvedetails", got.cvedetails),
            ("virustotal", got.virustotal),
        ];
        for (k, v) in &to_save {
            if let Some(val) = v {
                updated = true;
                have.insert((*k).into(), val.clone());
            }
        }
        if updated {
            let st2 = state.inner.clone();
            let id2 = id.clone();
            let _ = blocking(move || {
                let conn = st2.db.lock().map_err(err)?;
                for (k, v) in to_save {
                    if let Some(val) = v {
                        let _ = db::enrich_put(&conn, &id2, k, &val);
                    }
                }
                Ok(())
            })
            .await;
        }
    }
    have.insert("updated".into(), json!(updated));
    have.insert("errors".into(), json!(errors));
    Ok(Value::Object(have))
}

/// Fetch exploit / module / template source to display it in the app.
/// Restricted to the code hosts our feeds point to; cached for a week.
#[tauri::command]
async fn source_code(state: State<'_, AppState>, url: String) -> Res<String> {
    const ALLOWED: &[&str] = &[
        "https://raw.githubusercontent.com/",
        "https://gitlab.com/exploit-database/exploitdb/-/raw/",
    ];
    if !ALLOWED.iter().any(|p| url.starts_with(p)) {
        return Err("不支持从该来源主机拉取源码".into());
    }
    let key = format!("src:{url}");
    let st = state.inner.clone();
    let key_cl = key.clone();
    if let Ok(Some(cached)) = blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        Ok(match db::enrich_get(&conn, &key_cl, "src", 7 * 86_400) {
            Some(Value::String(s)) => Some(s),
            _ => None,
        })
    })
    .await
    {
        return Ok(cached);
    }
    let c = reqwest::Client::builder()
        .user_agent(feeds::UA)
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(err)?;
    let resp = c.get(&url).send().await.map_err(err)?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(err)?;
    let mut text = String::from_utf8_lossy(&bytes[..bytes.len().min(600_000)]).to_string();
    if bytes.len() > 600_000 {
        text.push_str("\n\n[… 文件过长已截断 — 请点击右上角打开原页查看完整源码 …]");
    }
    let st2 = state.inner.clone();
    let text_cl = text.clone();
    let _ = blocking(move || {
        let conn = st2.db.lock().map_err(err)?;
        let _ = db::enrich_put(&conn, &key, "src", &Value::String(text_cl));
        Ok(())
    })
    .await;
    Ok(text)
}

#[tauri::command]
async fn save_note(state: State<'_, AppState>, id: String, body: String) -> Res<()> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.db.lock().map_err(err)?;
        db::save_note(&conn, &id, &body).map_err(err)
    })
    .await
}

#[tauri::command]
async fn toggle_saved(state: State<'_, AppState>, id: String) -> Res<bool> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.db.lock().map_err(err)?;
        db::toggle_saved(&conn, &id).map_err(err)
    })
    .await
}

#[tauri::command]
async fn library(state: State<'_, AppState>) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        let saved = db::cards(&conn, "JOIN saved s ON s.vuln_id = v.id ORDER BY s.added DESC LIMIT 1000", &[]).map_err(err)?;
        let history = db::cards(&conn, "JOIN history h ON h.vuln_id = v.id ORDER BY h.seen DESC LIMIT 200", &[]).map_err(err)?;
        let notes = db::cards(&conn, "JOIN notes n ON n.vuln_id = v.id ORDER BY n.updated DESC LIMIT 500", &[]).map_err(err)?;
        Ok(json!({ "saved": saved, "history": history, "notes": notes }))
    })
    .await
}

#[tauri::command]
async fn stats(state: State<'_, AppState>) -> Res<db::Stats> {
    let st = state.inner.clone();
    blocking(move || {
        st.persisted_cached("stats:v2", |conn| db::stats(conn))
            .map_err(err)
    })
    .await
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

fn start_sync(app: &tauri::AppHandle, full: bool) -> Res<()> {
    let st = app.state::<AppState>().inner.clone();
    if st.sync.lock().map_err(err)?.running {
        return Ok(());
    }
    let opts = {
        let conn = st.ro.get().map_err(err)?;
        sync::options_from_settings(&conn, full)
    };
    st.cancel.store(false, Ordering::Relaxed);
    st.sync.lock().map_err(err)?.running = true;
    let db_path = st.db_path.clone();
    let cache = st.cache_dir.clone();
    let shared = st.sync.clone();
    let cancel = st.cancel.clone();
    let app2 = app.clone();
    std::thread::Builder::new()
        .name("cvedeck-sync".into())
        .spawn(move || {
            let last_emit = Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
            let emit = |s: &sync::Status| {
                // Throttle UI events; always deliver the final one.
                let mut t = last_emit.lock().unwrap();
                if s.running && t.elapsed().as_millis() < 120 {
                    return;
                }
                *t = std::time::Instant::now();
                let _ = app2.emit("sync", s);
            };
            if let Err(e) = sync::run(&db_path, &cache, opts, &shared, &cancel, &emit) {
                let mut s = shared.lock().unwrap();
                s.running = false;
                s.errors.push(e.to_string());
                s.stage = "同步失败".into();
                let _ = app2.emit("sync", &*s);
            }
            if let Ok(c) = db::open(&db_path) {
                let _ = db::ensure_perf_indexes(&c);
            }
            if let Some(app_st) = app2.try_state::<AppState>() {
                app_st.inner.clear_caches();
            }
            let _ = app2.emit("sync-done", ());
        })
        .map_err(err)?;
    Ok(())
}

#[tauri::command]
fn sync_start(app: tauri::AppHandle, full: bool) -> Res<()> {
    start_sync(&app, full)
}

#[tauri::command]
fn sync_cancel(state: State<'_, AppState>) {
    state.inner.cancel.store(true, Ordering::Relaxed);
}

#[tauri::command]
fn sync_status(state: State<'_, AppState>) -> Res<sync::Status> {
    Ok(state.inner.sync.lock().map_err(err)?.clone())
}

// ---------------------------------------------------------------------------
// Settings, AI, theme, misc
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SettingsView {
    ai_provider: String,
    ai_model: String,
    ai_base_url: String,
    ai_key_set: bool,
    github_token_set: bool,
    vt_key_set: bool,
    cvedetails_key_set: bool,
    ai_auto: bool,
    ai_auto_count: i64,
    osv_ecosystems: Vec<String>,
    osv_all: Vec<String>,
    auto_sync_hours: i64,
    data_dir: String,
}

#[tauri::command]
async fn get_settings(state: State<'_, AppState>) -> Res<SettingsView> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        let opts = sync::options_from_settings(&conn, false);
        let cfg = ai::endpoint_config(&conn);
        Ok(SettingsView {
            ai_provider: cfg.provider,
            ai_model: cfg.model,
            ai_base_url: cfg.base_url,
            ai_key_set: !cfg.api_key.is_empty(),
            github_token_set: !db::get_setting(&conn, "github_token").is_empty(),
            vt_key_set: !db::get_setting(&conn, "vt_key").is_empty(),
            cvedetails_key_set: !db::get_setting(&conn, "cvedetails_key").is_empty(),
            ai_auto: db::get_setting(&conn, "ai_auto") != "0",
            ai_auto_count: db::get_setting(&conn, "ai_auto_count").parse().unwrap_or(12),
            osv_ecosystems: opts.osv,
            osv_all: feeds::osv::ECOSYSTEMS.iter().map(|s| s.to_string()).collect(),
            auto_sync_hours: db::get_setting(&conn, "auto_sync_hours").parse().unwrap_or(12),
            data_dir: st.db_path.parent().map(|p| p.display().to_string()).unwrap_or_default(),
        })
    })
    .await
}

#[tauri::command]
async fn set_setting(state: State<'_, AppState>, key: String, value: String) -> Res<()> {
    const KEYS: &[&str] = &["ai_provider", "ai_model", "ai_key", "ai_base_url", "github_token", "osv_ecosystems", "auto_sync_hours", "ai_auto", "ai_auto_count", "vt_key", "cvedetails_key"];
    if !KEYS.contains(&key.as_str()) {
        return Err(format!("未知设置项：{key}"));
    }
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.db.lock().map_err(err)?;
        db::set_setting(&conn, &key, value.trim()).map_err(err)
    })
    .await
}

#[tauri::command]
async fn ai_explain(state: State<'_, AppState>, id: String, question: String) -> Res<String> {
    let st = state.inner.clone();
    let id_cl = id.clone();
    let (cfg, context) = blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        let Some(ctx) = ai::context(&conn, &id_cl) else {
            return Err("未找到该漏洞记录".into());
        };
        Ok((ai::endpoint_config(&conn), ctx))
    })
    .await?;
    let text = ai::explain(&cfg, &context, &question).await.map_err(err)?;
    if question.trim().is_empty() {
        let st2 = state.inner.clone();
        let text_cl = text.clone();
        let _ = blocking(move || {
            let conn = st2.db.lock().map_err(err)?;
            let _ = db::enrich_put(&conn, &id, "ai", &json!({ "text": text_cl, "model": cfg.model, "provider": cfg.provider, "at": db::now() }));
            Ok(())
        })
        .await;
    }
    Ok(text)
}

#[tauri::command]
async fn ai_probe_local_cli() -> Value {
    ai::probe_local_cli().await
}

// ---------------------------------------------------------------------------
// DevoxKnowledge & CyberRange Standby Arena
// ---------------------------------------------------------------------------

#[tauri::command]
async fn devox_overview() -> Res<Value> {
    blocking(|| Ok(devox::overview())).await
}

#[tauri::command]
async fn devox_pack(id: String) -> Res<Value> {
    blocking(move || devox::pack(&id).map_err(err)).await
}

#[tauri::command]
async fn devox_skills() -> Res<Vec<Value>> {
    blocking(|| devox::list_skills().map_err(err)).await
}

#[tauri::command]
async fn devox_skill(id: String) -> Res<Value> {
    blocking(move || devox::skill_detail(&id).map_err(err)).await
}

#[tauri::command]
async fn devox_rag_detail(id: String) -> Res<Value> {
    blocking(move || devox::rag_detail(&id).map_err(err)).await
}

#[tauri::command]
async fn devox_search_rag(query: String, limit: Option<usize>) -> Res<Vec<Value>> {
    blocking(move || devox::search_rag(&query, limit.unwrap_or(20)).map_err(err)).await
}

#[tauri::command]
async fn devox_search_h1(query: String, category: Option<String>, limit: Option<usize>) -> Res<Vec<Value>> {
    blocking(move || devox::search_h1(&query, category.as_deref(), limit.unwrap_or(20)).map_err(err)).await
}

#[tauri::command]
async fn devox_h1_detail(report_id: String) -> Res<Value> {
    blocking(move || devox::h1_detail(&report_id).map_err(err)).await
}

#[tauri::command]
async fn devox_for_cve(state: State<'_, AppState>, cve_id: String) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        devox::for_cve(&conn, &cve_id).map_err(err)
    })
    .await
}

/// Read permanently cached Chinese translation for any item (`cve:CVE-...`, `h1:1234`, `rag:ext_...`).
#[tauri::command]
async fn translate_cached(state: State<'_, AppState>, key: String) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        let cache_id = format!("zh:{}", key.trim());
        Ok(db::enrich_get(&conn, &cache_id, "zh", i64::MAX / 2).unwrap_or(Value::Null))
    })
    .await
}

/// Translate structured fields into Simplified Chinese via configured AI provider and cache permanently in cvedeck.db.
#[tauri::command]
async fn translate_content(
    state: State<'_, AppState>,
    key: String,
    kind: String,
    fields: Value,
    force: Option<bool>,
) -> Res<Value> {
    let clean_key = key.trim().to_string();
    if clean_key.is_empty() {
        return Err("翻译缓存键不能为空".into());
    }
    let cache_id = format!("zh:{clean_key}");
    let st = state.inner.clone();
    let cache_id_cl = cache_id.clone();
    let force_flag = force.unwrap_or(false);
    let (hit_opt, cfg) = blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        if !force_flag {
            if let Some(hit) = db::enrich_get(&conn, &cache_id_cl, "zh", i64::MAX / 2) {
                return Ok((Some(hit), ai::endpoint_config(&conn)));
            }
        }
        Ok((None, ai::endpoint_config(&conn)))
    })
    .await?;
    if let Some(hit) = hit_opt {
        return Ok(hit);
    }
    let Some(map) = fields.as_object() else {
        return Err("待翻译字段必须是对象".into());
    };
    let mut filtered = serde_json::Map::new();
    for (k, v) in map {
        if let Some(s) = v.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                filtered.insert(k.clone(), Value::String(trimmed.chars().take(6000).collect()));
            }
        }
    }
    if filtered.is_empty() {
        return Err("没有可翻译的文本内容".into());
    }
    let translated = ai::translate_fields(&cfg, &kind, &filtered).await.map_err(err)?;
    let payload = json!({
        "fields": translated,
        "provider": cfg.provider,
        "model": cfg.model,
        "at": db::now(),
    });
    let st2 = state.inner.clone();
    let payload_cl = payload.clone();
    let _ = blocking(move || {
        let conn = st2.db.lock().map_err(err)?;
        let _ = db::enrich_put(&conn, &cache_id, "zh", &payload_cl);
        Ok(())
    })
    .await;
    Ok(payload)
}

#[tauri::command]
async fn arena_env_check() -> Res<Value> {
    arena::env_check().await.map_err(err)
}

#[tauri::command]
async fn arena_wake_sandbox(with_toolbelt: Option<bool>) -> Res<Value> {
    arena::wake_sandbox(with_toolbelt.unwrap_or(false))
        .await
        .map_err(err)
}

#[tauri::command]
async fn arena_hibernate_sandbox(shutdown_wsl: Option<bool>) -> Res<Value> {
    arena::hibernate_sandbox(shutdown_wsl.unwrap_or(false))
        .await
        .map_err(err)
}

#[tauri::command]
async fn arena_set_backend(backend: String) -> Res<Value> {
    arena::set_backend(&backend).await.map_err(err)
}

#[tauri::command]
async fn arena_update_session(
    mode: Option<String>,
    tier: Option<String>,
    blue_engine: Option<String>,
) -> Res<Value> {
    arena::update_session_config(mode.as_deref(), tier.as_deref(), blue_engine.as_deref())
        .await
        .map_err(err)
}

#[tauri::command]
async fn arena_catalog() -> Res<Value> {
    blocking(|| arena::catalog().map_err(err)).await
}

#[tauri::command]
async fn arena_start_session(
    target_id: String,
    mode: Option<String>,
    tier: Option<String>,
    blue_engine: Option<String>,
) -> Res<Value> {
    arena::start_session_with_tier(
        &target_id,
        mode.as_deref().unwrap_or("semi"),
        tier.as_deref(),
        blue_engine.as_deref().unwrap_or("observe"),
    )
    .await
    .map_err(err)
}

#[tauri::command]
async fn arena_vulhub_status() -> Res<Value> {
    arena::vulhub_status().await.map_err(err)
}

#[tauri::command]
async fn arena_vulhub_start(cve_id: String, dry_run: Option<bool>) -> Res<Value> {
    arena::vulhub_start(&cve_id, dry_run.unwrap_or(false))
        .await
        .map_err(err)
}

#[tauri::command]
async fn arena_vulhub_stop() -> Res<Value> {
    arena::vulhub_stop().await.map_err(err)
}

#[tauri::command]
async fn arena_stop_session() -> Res<Value> {
    arena::stop_session().await.map_err(err)
}

#[tauri::command]
async fn arena_reset_session() -> Res<Value> {
    arena::reset_session().await.map_err(err)
}

#[tauri::command]
async fn arena_state() -> Res<Value> {
    arena::state().await.map_err(err)
}

#[tauri::command]
async fn arena_manual_probe(
    method: String,
    path: String,
    headers: Option<Value>,
    body: Option<String>,
) -> Res<Value> {
    arena::manual_probe(&method, &path, headers, body.as_deref().unwrap_or(""))
        .await
        .map_err(err)
}

#[tauri::command]
async fn arena_commander_step(
    state: State<'_, AppState>,
    directive: Option<String>,
    auto_run: Option<bool>,
    max_steps: Option<u32>,
    min_iter_floor: Option<u32>,
) -> Res<Value> {
    let ai_cfg = {
        let st = state.inner.clone();
        blocking(move || {
            let ro = st.ro.get().map_err(err)?;
            Ok(ai::endpoint_config(&ro))
        })
        .await
        .ok()
    };
    let steps_u8 = max_steps.unwrap_or(1).clamp(1, 12) as u8;
    let floor_u8 = min_iter_floor.map(|f| f.clamp(1, 32) as u8);
    arena::commander_step(
        ai_cfg,
        directive.as_deref().unwrap_or(""),
        auto_run.unwrap_or(false),
        steps_u8,
        floor_u8,
    )
    .await
    .map_err(err)
}

#[tauri::command]
async fn arena_approve_pending(modified_request: Option<Value>) -> Res<Value> {
    arena::approve_pending(modified_request).await.map_err(err)
}

#[tauri::command]
fn arena_pause_auto() -> Res<()> {
    arena::pause_auto().map_err(err)
}

#[tauri::command]
async fn arena_submit_flag(flag: String) -> Res<Value> {
    arena::submit_flag(&flag).await.map_err(err)
}

#[tauri::command]
async fn arena_cypherfix_patch(finding_id: Option<String>) -> Res<Value> {
    arena::cypherfix_patch(finding_id).await.map_err(err)
}

#[tauri::command]
async fn arena_retest_finding(finding_id: String) -> Res<Value> {
    arena::retest_finding(&finding_id).await.map_err(err)
}

#[tauri::command]
async fn arena_toolbelt_catalog() -> Res<Value> {
    arena::toolbelt_catalog().await.map_err(err)
}

#[tauri::command]
async fn arena_toolbelt_run(tool_id: String, params: Option<Value>) -> Res<Value> {
    arena::toolbelt_run(&tool_id, params.unwrap_or_else(|| json!({})))
        .await
        .map_err(err)
}

#[tauri::command]
async fn arena_toolbelt_stop(task_id: Option<String>) -> Res<Value> {
    arena::toolbelt_stop(task_id.as_deref().unwrap_or(""))
        .await
        .map_err(err)
}

/// "Ask CVEDeck" assistant: one turn, tool calls reported as "chat-step" events.
#[tauri::command]
async fn chat_turn(app: tauri::AppHandle, state: State<'_, AppState>, history: Vec<Value>) -> Res<String> {
    chat::turn(&state.inner.db, history, |name, input| {
        let _ = app.emit("chat-step", json!({ "tool": name, "input": input }));
    })
    .await
    .map_err(err)
}

/// Optional start page (CVEDECK_ROUTE=/v/CVE-2021-44228), used for docs screenshots.
#[tauri::command]
fn startup_route() -> Option<String> {
    std::env::var("CVEDECK_ROUTE").ok().filter(|r| r.starts_with('/'))
}

/// Cached AI write-up (auto-generated after syncs or on demand).
#[tauri::command]
async fn ai_cached(state: State<'_, AppState>, id: String) -> Res<Value> {
    let st = state.inner.clone();
    blocking(move || {
        let conn = st.ro.get().map_err(err)?;
        Ok(db::enrich_get(&conn, &id, "ai", i64::MAX / 2).unwrap_or(Value::Null))
    })
    .await
}

/// The desktop's current theme (~/.config/themes/current.json), so the app
/// follows the user's setup. Returns null when absent. Cached by mtime so polling is O(1).
#[tauri::command]
async fn desktop_theme() -> Res<Value> {
    static THEME_CACHE: OnceLock<Mutex<(Option<SystemTime>, Value)>> = OnceLock::new();
    blocking(|| {
        let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) else {
            return Ok(Value::Null);
        };
        let path = home.join(".config/themes/current.json");
        let mtime = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok());
        let cache = THEME_CACHE.get_or_init(|| Mutex::new((None, Value::Null)));
        if let Ok(guard) = cache.lock() {
            if guard.0 == mtime {
                return Ok(guard.1.clone());
            }
        }
        let val = if mtime.is_some() {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        if let Ok(mut guard) = cache.lock() {
            *guard = (mtime, val.clone());
        }
        Ok(val)
    })
    .await
}

#[tauri::command]
async fn open_url(url: String) -> Res<()> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("仅允许打开 http(s) 链接".into());
    }
    blocking(move || {
        #[cfg(target_os = "windows")]
        let cmd = {
            use std::os::windows::process::CommandExt;
            std::process::Command::new("rundll32")
                .creation_flags(0x08000000)
                .args(["url.dll,FileProtocolHandler", &url])
                .spawn()
        };
        #[cfg(target_os = "macos")]
        let cmd = std::process::Command::new("open").arg(&url).spawn();
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let cmd = std::process::Command::new("xdg-open").arg(&url).spawn();
        cmd.map_err(err)?;
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

fn data_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
        .join("io.github.hacker2025998.cvedeck")
}

/// `cvedeck --sync [--full]`: headless sync with progress on stderr.
fn run_sync_cli(full: bool) -> i32 {
    let dir = data_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cvedeck: cannot create {}: {e}", dir.display());
        return 1;
    }
    let db_path = dir.join("cvedeck.db");
    let opts = match db::open(&db_path) {
        Ok(c) => sync::options_from_settings(&c, full),
        Err(e) => {
            eprintln!("cvedeck: cannot open database: {e}");
            return 1;
        }
    };
    let shared: sync::Shared = Arc::new(Mutex::new(sync::Status::default()));
    let cancel = AtomicBool::new(false);
    let last = Mutex::new((String::new(), std::time::Instant::now()));
    let emit = |s: &sync::Status| {
        let mut l = last.lock().unwrap();
        let line = format!("[{}/{}] {} — {}", s.step, s.steps, s.stage, s.detail);
        if line != l.0 && (l.1.elapsed().as_millis() > 1000 || s.stage != l.0.split(" — ").next().unwrap_or("")) {
            eprintln!("{line}");
            *l = (line, std::time::Instant::now());
        }
    };
    if let Err(e) = sync::run(&db_path, &dir.join("cache"), opts, &shared, &cancel, &emit) {
        eprintln!("cvedeck: sync failed: {e}");
        return 1;
    }
    let s = shared.lock().unwrap();
    for l in &s.log {
        println!("  {l}");
    }
    for e in &s.errors {
        eprintln!("  ! {e}");
    }
    if let Ok(c) = db::open(&db_path) {
        if let Ok(st) = db::stats(&c) {
            println!(
                "CVEDeck: {} vulnerabilities · {} actively exploited · {} with public exploits · {} Metasploit · {} nuclei · {} GitHub PoC",
                st.total, st.kev, st.with_exploit, st.msf, st.nuclei, st.poc
            );
        }
    }
    if s.errors.is_empty() { 0 } else { 2 }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--self-test-devox") {
        let out_path = args
            .iter()
            .position(|a| a == "--self-test-out")
            .and_then(|i| args.get(i + 1))
            .map(|s| s.as_str());
        std::process::exit(devox::run_self_test(out_path));
    }
    if args.iter().any(|a| a == "--self-test-arena") {
        let out_path = args
            .iter()
            .position(|a| a == "--self-test-out")
            .and_then(|i| args.get(i + 1))
            .map(|s| s.as_str());
        std::process::exit(arena::run_self_test(out_path));
    }
    if args.iter().any(|a| a == "--sync") {
        std::process::exit(run_sync_cli(args.iter().any(|a| a == "--full")));
    }
    if let Some(i) = args.iter().position(|a| a == "--versions") {
        // cvedeck --versions <vendor> <product> [version]: print the version table
        let c = db::open(&data_dir().join("cvedeck.db")).expect("open db");
        let (v, p) = (args.get(i + 1).cloned().unwrap_or_default(), args.get(i + 2).cloned().unwrap_or_default());
        let t = std::time::Instant::now();
        let idx = versions::load(&c, &v, &p).expect("load");
        let table = idx.table(&c, 600).expect("table");
        println!("{v} {p}: {} vulns, {} versions ({:?})", idx.vuln_ids.len(), table.len(), t.elapsed());
        for r in table.iter().take(15) {
            println!("  {:<16} total {:>4}  critical {:>3}  kev {:>3}  exploit {:>3}", r.version, r.total, r.critical, r.kev, r.exploit);
        }
        if let Some(ver) = args.get(i + 3) {
            let ids = idx.affecting(ver);
            println!("{ver}: {} vulns, e.g. {:?}", ids.len(), &ids[..ids.len().min(8)]);
        }
        return;
    }
    if args.iter().any(|a| a == "--reindex") {
        let c = db::open(&data_dir().join("cvedeck.db")).expect("open db");
        let p = |s: &str, d: &str, f: f64| eprintln!("{s} {d} {:.0}%", f * 100.0);
        sync::finalize(&c, &p).expect("reindex");
        return;
    }

    tauri::Builder::default()
        .setup(|app| {
            let dir = data_dir();
            std::fs::create_dir_all(&dir)?;
            let db_path = dir.join("cvedeck.db");
            let conn = db::open(&db_path)?;
            let last_sync = db::get_setting(&conn, "last_sync");
            let hours: i64 = db::get_setting(&conn, "auto_sync_hours").parse().unwrap_or(12);
            let ro = RoPool::new(db_path.clone());
            let inner = Arc::new(AppInner {
                db: Mutex::new(conn),
                ro,
                db_path: db_path.clone(),
                cache_dir: dir.join("cache"),
                sync: Arc::new(Mutex::new(sync::Status::default())),
                cancel: Arc::new(AtomicBool::new(false)),
                mem_cache: Mutex::new(HashMap::new()),
            });
            app.manage(AppState {
                inner: inner.clone(),
            });
            // Warm secondary partial indexes & Devox caches silently off the UI thread.
            let inner_bg = inner.clone();
            std::thread::Builder::new()
                .name("cvedeck-warmup".into())
                .spawn(move || {
                    let _ = devox::overview();
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    if let Ok(wconn) = inner_bg.db.lock() {
                        let _ = db::ensure_perf_indexes(&wconn);
                    }
                })
                .ok();
            // Background auto-sync: first run, or when the data is stale.
            let stale = chrono::DateTime::parse_from_rfc3339(&last_sync)
                .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_hours() >= hours)
                .unwrap_or(true);
            if hours > 0 && stale {
                let h = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    let _ = start_sync(&h, false);
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            categories, home, list, category, search, vuln, products, product, product_version, enrich, source_code, save_note,
            toggle_saved, library, stats, sync_start, sync_cancel, sync_status, get_settings,
            set_setting, ai_explain, ai_cached, chat_turn, startup_route, desktop_theme, open_url,
            devox_overview, devox_pack, devox_skills, devox_skill, devox_rag_detail, devox_search_rag, devox_search_h1, devox_h1_detail, devox_for_cve,
            translate_cached, translate_content,
            ai_probe_local_cli,
            arena_env_check, arena_wake_sandbox, arena_hibernate_sandbox, arena_set_backend, arena_update_session,
            arena_catalog, arena_start_session, arena_stop_session, arena_reset_session,
            arena_state, arena_manual_probe, arena_commander_step, arena_approve_pending,
            arena_pause_auto, arena_submit_flag, arena_cypherfix_patch, arena_retest_finding,
            arena_toolbelt_catalog, arena_toolbelt_run, arena_toolbelt_stop,
            arena_vulhub_status, arena_vulhub_start, arena_vulhub_stop
        ])
        .run(tauri::generate_context!())
        .expect("error while running CVEDeck");
}
