//! "Ask CVEDeck": multi-provider chat assistant that answers from the local
//! vulnerability library and DevoxKnowledge offline index.

use crate::{ai, db, devox, versions};
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::sync::Mutex;

const SYSTEM: &str = "你是 CVEDeck 内置的攻防安全情报助手。CVEDeck 是面向 CTF 选手与渗透测试工程师的离线漏洞库，\
收录了完整 NVD 历史、CISA KEV、EPSS、Exploit-DB、Metasploit、Nuclei、GitHub PoC、OSV 安全公告、\
MITRE CWE/CAPEC/ATT&CK、Vulhub 靶场，以及 DevoxKnowledge 离线攻击包、HackerOne 披露报告与 Stage-2 漏洞知识库。\
请始终基于本地库真实数据作答：回答任何具体漏洞、产品、版本、利用方式或安全分类问题前，\
务必先检索本地库并明确引用所依据的 CVE 或报告编号。提及漏洞时请直接写出纯文本编号（如 CVE-2021-44228），\
以便界面自动生成站内跳转链接。针对利用类问题，请清晰阐述攻击手法，指出本地库收录的公开利用代码、Metasploit 模块、Nuclei 模板或靶场，\
并给出精确可执行的命令。本助手仅用于安全教学、CTF 演练与合法授权测试。\
默认使用地道、凝练、直奔要害的简体中文作答，善用 Markdown 短小节与代码块展示命令。严禁编造任何编号、URL、版本号或模块名：若本地库未收录，请如实告知。";

fn tools() -> Vec<Value> {
    vec![
        json!({
            "name": "search_vulnerabilities",
            "description": "Full-text search over the library (ids, titles, descriptions, vendors, products, CWE, categories). Returns the best matches with severity, CVSS, EPSS, KEV status and exploit counts.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search words; may be empty when filters are enough." },
                    "kev": { "type": "boolean" }, "exploit": { "type": "boolean" }, "msf": { "type": "boolean" }, "rce": { "type": "boolean" },
                    "category": { "type": "string" }, "year": { "type": "integer" },
                    "sort": { "type": "string", "enum": ["heat", "new", "cvss", "epss"] },
                    "limit": { "type": "integer", "description": "1-25, default 10" }
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "get_vulnerability",
            "description": "Everything the library knows about one vulnerability: description, scores, KEV details, weaknesses, ATT&CK techniques, exploits, affected packages, references.",
            "input_schema": { "type": "object", "properties": { "id": { "type": "string", "description": "CVE-YYYY-NNNN or GHSA/OSV id" } }, "required": ["id"] }
        }),
        json!({
            "name": "product_versions",
            "description": "Vulnerabilities affecting a product, per version, from NVD CPE ranges. Give vendor and product as CPE names.",
            "input_schema": {
                "type": "object",
                "properties": { "vendor": { "type": "string" }, "product": { "type": "string" }, "version": { "type": "string" } },
                "required": ["vendor", "product"]
            }
        }),
        json!({
            "name": "find_product",
            "description": "Find the CPE vendor/product names for a software name (e.g. 'mysql', 'exchange', 'nginx').",
            "input_schema": { "type": "object", "properties": { "name": { "type": "string" } }, "required": ["name"] }
        }),
        json!({
            "name": "library_stats",
            "description": "Size of the library and the list of category slugs with counts.",
            "input_schema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "search_h1_reports",
            "description": "Search offline HackerOne disclosed bug bounty reports (6,246 reports) by keyword and optional category/weakness.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search keywords, e.g. SSRF, IDOR, OAuth, GraphQL" },
                    "category": { "type": "string", "description": "Optional vuln family or weakness filter" },
                    "limit": { "type": "integer", "description": "1-20, default 6" }
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "get_devox_pack",
            "description": "Retrieve a DevoxKnowledge attack pack by id (e.g. bola, ssrf, auth, sqli, xss, upload) with safe checks, positive/negative controls, related method skills and sample H1 reports.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Attack pack id" }
                },
                "required": ["id"]
            }
        }),
    ]
}

fn openai_tools() -> Vec<Value> {
    tools()
        .into_iter()
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["input_schema"]
                }
            })
        })
        .collect()
}

fn card_json(c: &db::Card) -> Value {
    json!({
        "id": c.id, "title": c.title, "published": c.published.get(..10).unwrap_or(""), "severity": c.severity, "cvss": c.cvss,
        "epss": c.epss, "kev": c.kev, "exploitdb": c.n_edb, "metasploit": c.n_msf, "nuclei": c.n_nuclei, "github_poc": c.n_poc,
        "categories": c.cats,
    })
}

fn run_tool(conn: &Connection, name: &str, input: &Value) -> Result<Value> {
    let s = |k: &str| input[k].as_str().unwrap_or("").trim().to_string();
    match name {
        "search_vulnerabilities" => {
            let f = db::Filters {
                kev: input["kev"].as_bool().unwrap_or(false),
                exploit: input["exploit"].as_bool().unwrap_or(false),
                msf: input["msf"].as_bool().unwrap_or(false),
                rce: input["rce"].as_bool().unwrap_or(false),
                category: Some(s("category")).filter(|c| !c.is_empty()),
                year: input["year"].as_i64().map(|y| y as i32),
                sort: Some(s("sort")).filter(|x| !x.is_empty()).unwrap_or_else(|| "heat".into()),
                ..Default::default()
            };
            let limit = input["limit"].as_i64().unwrap_or(10).clamp(1, 25);
            let q = s("query");
            let rows = if q.is_empty() { db::list(conn, &f, 0, limit)?.0 } else { db::search(conn, &q, &f, limit)? };
            Ok(json!({ "results": rows.iter().map(card_json).collect::<Vec<_>>() }))
        }
        "get_vulnerability" => {
            let id = s("id").to_uppercase();
            let ctx = ai::context(conn, &id).ok_or_else(|| anyhow!("{id} is not in the library"))?;
            Ok(json!({ "entry": ctx }))
        }
        "product_versions" => {
            let (vendor, product) = (s("vendor").to_lowercase(), s("product").to_lowercase());
            let idx = versions::load(conn, &vendor, &product)?;
            if idx.vuln_ids.is_empty() {
                return Err(anyhow!("no CPE data for {vendor}/{product}; use find_product first"));
            }
            let version = s("version");
            if version.is_empty() {
                let t = idx.table(conn, 60)?;
                return Ok(json!({ "vendor": vendor, "product": product, "vulnerabilities": idx.vuln_ids.len(), "newest_versions": t }));
            }
            let ids = idx.affecting(&version);
            let mut cards = Vec::new();
            {
                let mut st = conn.prepare_cached("SELECT id FROM vulns WHERE id = ?1")?;
                for id in &ids {
                    if st.exists(params![id])? {
                        cards.push(id.clone());
                    }
                }
            }
            let mut hot = db::cards(
                conn,
                &format!("WHERE v.id IN ({}) ORDER BY v.heat DESC LIMIT 25", cards.iter().map(|i| format!("'{}'", i.replace('\'', ""))).collect::<Vec<_>>().join(",")),
                &[],
            )?;
            hot.truncate(25);
            Ok(json!({ "vendor": vendor, "product": product, "version": version, "affecting": cards.len(), "most_dangerous": hot.iter().map(card_json).collect::<Vec<_>>() }))
        }
        "find_product" => {
            let q = s("name").to_lowercase().replace(' ', "_");
            let mut st = conn.prepare_cached(
                "SELECT vendor, product, n, kev FROM products WHERE product LIKE '%' || ?1 || '%' OR vendor LIKE '%' || ?1 || '%' ORDER BY n DESC LIMIT 12",
            )?;
            let rows: Vec<Value> = st
                .query_map(params![q], |r| Ok(json!({ "vendor": r.get::<_, String>(0)?, "product": r.get::<_, String>(1)?, "vulnerabilities": r.get::<_, i64>(2)?, "kev": r.get::<_, i64>(3)? })))?
                .filter_map(|x| x.ok())
                .collect();
            Ok(json!({ "products": rows }))
        }
        "library_stats" => {
            let st = db::stats(conn)?;
            let cats: Vec<Value> = db::category_counts(conn)?.into_iter().map(|(k, n, x)| json!({ "slug": k, "vulnerabilities": n, "with_exploit": x })).collect();
            Ok(json!({ "stats": st, "categories": cats }))
        }
        "search_h1_reports" => {
            let q = s("query");
            let cat = s("category");
            let limit = input["limit"].as_u64().unwrap_or(6).clamp(1, 20) as usize;
            let reports = devox::search_h1(&q, (!cat.is_empty()).then_some(cat.as_str()), limit)?;
            Ok(json!({ "reports": reports }))
        }
        "get_devox_pack" => {
            let id = s("id");
            let pack = devox::pack(&id)?;
            Ok(pack)
        }
        _ => Err(anyhow!("unknown tool {name}")),
    }
}

fn extract_cve_ids(text: &str) -> Vec<String> {
    let upper = text.to_uppercase();
    let mut ids = Vec::new();
    let bytes = upper.as_bytes();
    let mut i = 0;
    while i + 9 <= bytes.len() {
        if &bytes[i..i + 4] == b"CVE-" {
            let rest = &upper[i..];
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .unwrap_or(rest.len());
            let candidate = &rest[..end];
            if candidate.len() >= 13 && candidate[4..8].chars().all(|c| c.is_ascii_digit()) {
                if !ids.contains(&candidate.to_string()) {
                    ids.push(candidate.to_string());
                }
            }
            i += end.max(4);
        } else {
            i += 1;
        }
    }
    ids.truncate(3);
    ids
}

/// Build local context for providers without native tool loops (local_agy, local_gemini, gemini).
fn gather_local_context(db: &Mutex<Connection>, query: &str, step: &impl Fn(&str, &Value)) -> String {
    let mut sections: Vec<String> = Vec::new();
    let cves = extract_cve_ids(query);

    if let Ok(conn) = db.lock() {
        for cve in &cves {
            let inp = json!({ "id": cve });
            step("get_vulnerability", &inp);
            if let Ok(v) = run_tool(&conn, "get_vulnerability", &inp) {
                sections.push(format!("### 本地漏洞条目 {cve}\n{}", v["entry"].as_str().unwrap_or("")));
            }
        }

        let search_inp = json!({ "query": query, "limit": 6, "sort": "heat" });
        step("search_vulnerabilities", &search_inp);
        if let Ok(v) = run_tool(&conn, "search_vulnerabilities", &search_inp) {
            if v["results"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                sections.push(format!("### 本地 CVE 检索结果\n{}", serde_json::to_string_pretty(&v).unwrap_or_default()));
            }
        }
    }

    let h1_inp = json!({ "query": query, "limit": 4 });
    step("search_h1_reports", &h1_inp);
    if let Ok(reports) = devox::search_h1(query, None, 4) {
        if !reports.is_empty() {
            sections.push(format!(
                "### DevoxKnowledge HackerOne 披露报告\n{}",
                serde_json::to_string_pretty(&reports).unwrap_or_default()
            ));
        }
    }

    if let Ok(rag) = devox::search_rag(query, 3) {
        if !rag.is_empty() {
            sections.push(format!(
                "### DevoxKnowledge Stage-2 漏洞知识库\n{}",
                serde_json::to_string_pretty(&rag).unwrap_or_default()
            ));
        }
    }

    if sections.is_empty() {
        "（未在本地库检索到直接匹配条目，请基于通用安全原理谨慎作答，并明确提示未检索到具体编号。）".into()
    } else {
        sections.join("\n\n")
    }
}

/// Run one assistant turn. `history` is [{role, content: string}, ...] ending with the user message.
pub async fn turn(db: &Mutex<Connection>, history: Vec<Value>, step: impl Fn(&str, &Value)) -> Result<String> {
    let cfg = {
        let conn = db.lock().map_err(|_| anyhow!("数据库正忙"))?;
        ai::endpoint_config(&conn)
    };
    let needs_key = matches!(cfg.provider.as_str(), "anthropic" | "openai" | "gemini");
    if needs_key && cfg.api_key.trim().is_empty() {
        return Err(anyhow!("尚未配置 API 密钥，请前往「偏好设置 → AI 深度剖析」添加，或切换至「本地受限 agy CLI」。"));
    }

    let mut messages: Vec<Value> = history
        .into_iter()
        .filter(|m| (m["role"] == "user" || m["role"] == "assistant") && m["content"].as_str().is_some_and(|c| !c.trim().is_empty()))
        .map(|m| json!({ "role": m["role"], "content": m["content"] }))
        .collect();
    if messages.last().map(|m| m["role"] != "user").unwrap_or(true) {
        return Err(anyhow!("请输入有效问题"));
    }

    match cfg.provider.as_str() {
        "anthropic" => {
            let tools = tools();
            for _ in 0..10 {
                let resp = ai::anthropic_call(&cfg.api_key, &cfg.model, SYSTEM, &messages, &tools).await?;
                let content = resp["content"].clone();
                messages.push(json!({ "role": "assistant", "content": content }));
                if resp["stop_reason"] != "tool_use" {
                    return Ok(ai::text_of(&resp));
                }
                let mut results = Vec::new();
                for b in content.as_array().into_iter().flatten().filter(|b| b["type"] == "tool_use") {
                    let name = b["name"].as_str().unwrap_or("");
                    step(name, &b["input"]);
                    let out = {
                        let conn = db.lock().map_err(|_| anyhow!("数据库正忙"))?;
                        run_tool(&conn, name, &b["input"])
                    };
                    results.push(match out {
                        Ok(v) => json!({ "type": "tool_result", "tool_use_id": b["id"], "content": v.to_string() }),
                        Err(e) => json!({ "type": "tool_result", "tool_use_id": b["id"], "content": e.to_string(), "is_error": true }),
                    });
                }
                messages.push(json!({ "role": "user", "content": results }));
            }
            Err(anyhow!("助手检索轮次过多，请尝试缩小提问范围。"))
        }
        "openai" => {
            let tools = openai_tools();
            let mut oa_msgs = vec![json!({ "role": "system", "content": SYSTEM })];
            oa_msgs.extend(messages);
            for _ in 0..8 {
                let resp = ai::openai_call(&cfg.base_url, &cfg.api_key, &cfg.model, &oa_msgs, &tools).await?;
                let msg = resp["choices"][0]["message"].clone();
                let tool_calls = msg["tool_calls"].as_array().cloned().unwrap_or_default();
                if tool_calls.is_empty() {
                    return msg["content"]
                        .as_str()
                        .map(|s| s.to_string())
                        .ok_or_else(|| anyhow!("OpenAI 返回了空内容"));
                }
                oa_msgs.push(msg);
                for tc in tool_calls {
                    let id = tc["id"].as_str().unwrap_or("");
                    let name = tc["function"]["name"].as_str().unwrap_or("");
                    let args_str = tc["function"]["args"].as_str()
                        .or_else(|| tc["function"]["arguments"].as_str())
                        .unwrap_or("{}");
                    let input: Value = serde_json::from_str(args_str).unwrap_or_else(|_| json!({}));
                    step(name, &input);
                    let out = {
                        let conn = db.lock().map_err(|_| anyhow!("数据库正忙"))?;
                        run_tool(&conn, name, &input)
                    };
                    let content = match out {
                        Ok(v) => v.to_string(),
                        Err(e) => json!({ "error": e.to_string() }).to_string(),
                    };
                    oa_msgs.push(json!({ "role": "tool", "tool_call_id": id, "content": content }));
                }
            }
            Err(anyhow!("助手检索轮次过多，请尝试缩小提问范围。"))
        }
        "gemini" => {
            let last_q = messages.last().and_then(|m| m["content"].as_str()).unwrap_or("").to_string();
            let local_ctx = gather_local_context(db, &last_q, &step);
            let mut contents: Vec<Value> = messages
                .iter()
                .take(messages.len().saturating_sub(1))
                .map(|m| {
                    let role = if m["role"] == "assistant" { "model" } else { "user" };
                    json!({ "role": role, "parts": [{ "text": m["content"].as_str().unwrap_or("") }] })
                })
                .collect();
            contents.push(json!({
                "role": "user",
                "parts": [{ "text": format!("用户问题：{last_q}\n\n[本地库只读检索上下文]\n{local_ctx}") }]
            }));
            ai::gemini_chat(&cfg.api_key, &cfg.model, SYSTEM, &contents).await
        }
        "local_agy" | "local_gemini" => {
            let last_q = messages.last().and_then(|m| m["content"].as_str()).unwrap_or("").to_string();
            let local_ctx = gather_local_context(db, &last_q, &step);
            let conv_hist: String = messages
                .iter()
                .take(messages.len().saturating_sub(1))
                .rev()
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|m| format!("{}: {}", m["role"].as_str().unwrap_or("user"), m["content"].as_str().unwrap_or("")))
                .collect::<Vec<_>>()
                .join("\n");
            let prompt = if conv_hist.is_empty() {
                format!("用户问题：{last_q}\n\n[本地库只读检索上下文]\n{local_ctx}")
            } else {
                format!("历史对话：\n{conv_hist}\n\n当前问题：{last_q}\n\n[本地库只读检索上下文]\n{local_ctx}")
            };
            if cfg.provider == "local_agy" {
                ai::local_agy(&cfg.model, SYSTEM, &prompt).await
            } else {
                ai::local_gemini(&cfg.model, SYSTEM, &prompt).await
            }
        }
        other => Err(anyhow!("未知的 AI 服务商：{other}")),
    }
}
