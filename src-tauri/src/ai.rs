//! Optional AI enrichment and multi-protocol inference client.
//!
//! Supports 5 providers:
//! - `local_agy`: Sandboxed, read-only local `agy.exe` CLI (no API key required)
//! - `local_gemini`: Local `gemini` CLI probe/fallback
//! - `openai`: OpenAI-compatible Chat Completions API (with custom `base_url`)
//! - `gemini`: Google Gemini REST API
//! - `anthropic`: Anthropic Messages API

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

pub const DEFAULT_OPENAI_BASE: &str = "https://api.openai.com/v1";
pub const DEFAULT_CLAUDE: &str = "claude-opus-5-5";

const SYSTEM_PROMPT: &str = "\
你是 CVEDeck 的资深攻防安全研究员。请基于提供的结构化情报（NVD、CISA KEV、EPSS、Exploit-DB、Metasploit、Nuclei、\
GitHub PoC、OSV、MITRE CWE/CAPEC/ATT&CK），面向 CTF 选手与渗透测试工程师，撰写一份专业、精准、凝练的漏洞深度剖析报告。\
请使用地道流畅的简体中文与标准安全行业术语（保留专业缩写、CVE 编号、产品名与命令原文），采用 Markdown 格式，按以下章节展开：\
## 核心速览（3 条要点：漏洞本质、受影响对象、实战危害程度） \
## 漏洞成因（剖析底层缺陷、脆弱代码路径或设计失误，并对应至具体 CWE） \
## 利用路径（前置条件、攻击面、攻击者视角的分步利用链路；如情报中列出了 Metasploit 模块、Exploit-DB 编号、Nuclei 模板或 PoC 仓库，请准确引用名称并给出可直接执行的命令） \
## 概念验证示例（简明演示该类缺陷机理的请求、Payload 或代码片段，并明确标注为示意） \
## 检测与排查（不破坏目标的无害化验证方式、日志/IDS 特征，以及情报中关联的 ATT&CK 技术编号） \
## 补丁与缓解（修复版本、升级命令、厂商公告、临时规避方案与纵深加固建议） \
## CTF 实战视角（此类漏洞在 CTF 赛题或靶机中的常见出题形态，以及可练手的配套靶场如已列出的 Vulhub） \
## 参考来源（仅列出所提供情报数据中真实存在的 URL） \
本分析仅供合法授权测试、安全教学与 CTF 演练使用。\
严格纪律：严禁编造任何 CVE 编号、URL、模块名称、仓库地址、版本号或工具参数；若某项事实未出现在给定数据中且无法确证，必须明确说明「尚未证实」。\
文末须以单独一行收尾：'_本文由 AI 基于 CVEDeck 本地情报生成，请务必对照原始权威来源核实。_'";

#[derive(Clone, Debug)]
pub struct EndpointConfig {
    pub provider: String,
    pub api_key: String,
    pub model: String,
    pub base_url: String,
}

/// Everything CVEDeck knows about a vulnerability, as plain text for the model.
pub fn context(conn: &rusqlite::Connection, id: &str) -> Option<String> {
    let v = crate::db::vuln_full(conn, id).ok()??;
    let exploits = crate::db::exploits_for(conn, id).unwrap_or_default();
    let packages = crate::db::packages_for(conn, id).unwrap_or_default();
    let cwe_names: Vec<String> = v
        .cwes
        .iter()
        .filter_map(|c| c.strip_prefix("CWE-").and_then(|n| n.parse::<i64>().ok()))
        .filter_map(|n| crate::db::cwe_name(conn, n).map(|name| format!("CWE-{n} {name}")))
        .collect();
    let refs: Vec<String> = v
        .refs
        .as_array()
        .map(|a| a.iter().filter_map(|r| r["url"].as_str().map(str::to_string)).take(20).collect())
        .unwrap_or_default();
    let attack: Vec<String> = crate::db::attack_for(conn, id, &v.cwes)
        .unwrap_or_default()
        .iter()
        .map(|t| format!("{} {} ({})", t["id"].as_str().unwrap_or(""), t["name"].as_str().unwrap_or(""), t["why"].as_str().unwrap_or("")))
        .collect();
    Some(format!(
        "ID: {}\nTitle: {}\nVendor/Product: {} {}\nPublished: {}\nCVSS {}: {} ({}) {}\nEPSS: {}\nCISA KEV: {}{}\nWeaknesses: {}\nATT&CK: {}\nCategories: {}\nDescription: {}\nPublic exploits and labs:\n  {}\nAffected packages: {}\nReferences:\n{}",
        v.card.id, v.card.title, v.card.vendor, v.card.product, v.card.published,
        v.cvss_version, v.card.cvss.map(|s| s.to_string()).unwrap_or("n/a".into()), v.card.severity, v.cvss_vector,
        v.card.epss.map(|e| format!("{:.2}%", e * 100.0)).unwrap_or("n/a".into()),
        if v.card.kev { "yes" } else { "no" },
        if v.card.kev { format!(" (added {}, required action: {}, ransomware: {})", v.card.kev_added, v.kev_action, if v.card.ransomware { "known" } else { "unknown" }) } else { String::new() },
        cwe_names.join("; "), attack.join("; "), v.card.cats.join(", "), v.description,
        exploits.iter().take(20).map(|e| format!("[{}] {} — {} {}", e.source, e.reference, e.title, e.url)).collect::<Vec<_>>().join("\n  "),
        packages.iter().take(15).map(|p| format!("{} {} fixed in {}", p.ecosystem, p.name, if p.fixed.is_empty() { "n/a" } else { &p.fixed })).collect::<Vec<_>>().join("; "),
        refs.join("\n"),
    ))
}

/// Settings needed to call the model: (provider, key, model).
#[allow(dead_code)]
pub fn settings(conn: &rusqlite::Connection) -> (String, String, String) {
    let cfg = endpoint_config(conn);
    (cfg.provider, cfg.api_key, cfg.model)
}

/// Unified endpoint configuration from `settings` table.
pub fn endpoint_config(conn: &rusqlite::Connection) -> EndpointConfig {
    let p = crate::db::get_setting(conn, "ai_provider");
    let provider = if p.is_empty() {
        if has_local_agy_cached() {
            "local_agy".into()
        } else {
            "anthropic".into()
        }
    } else {
        p
    };
    let api_key = crate::db::get_setting(conn, "ai_key");
    let model = crate::db::get_setting(conn, "ai_model");
    let raw_base = crate::db::get_setting(conn, "ai_base_url");
    let base_url = if raw_base.trim().is_empty() {
        DEFAULT_OPENAI_BASE.into()
    } else {
        raw_base.trim().trim_end_matches('/').to_string()
    };
    EndpointConfig {
        provider,
        api_key,
        model,
        base_url,
    }
}

/// Call the selected provider and return the explanation text.
pub async fn explain(
    cfg: &EndpointConfig,
    context: &str,
    question: &str,
) -> Result<String> {
    let needs_key = matches!(cfg.provider.as_str(), "anthropic" | "openai" | "gemini");
    if needs_key && cfg.api_key.trim().is_empty() {
        return Err(anyhow!("尚未配置 API 密钥，请前往「偏好设置 → AI 深度剖析」添加，或切换至「本地受限 agy CLI」。"));
    }
    let user = if question.trim().is_empty() {
        format!("请用简体中文为以下漏洞撰写 CVEDeck 深度剖析报告：\n\n{context}")
    } else {
        format!("漏洞情报条目：\n\n{context}\n\n用户追问：{question}")
    };

    match cfg.provider.as_str() {
        "local_agy" => local_agy(&cfg.model, SYSTEM_PROMPT, &user).await,
        "local_gemini" => local_gemini(&cfg.model, SYSTEM_PROMPT, &user).await,
        "anthropic" => anthropic(&cfg.api_key, &cfg.model, &user).await,
        "openai" => openai(&cfg.base_url, &cfg.api_key, &cfg.model, SYSTEM_PROMPT, &user).await,
        "gemini" => gemini(&cfg.api_key, &cfg.model, SYSTEM_PROMPT, &user).await,
        other => Err(anyhow!("未知的 AI 服务商：{other}")),
    }
}

const TRANSLATE_SYSTEM_PROMPT: &str = "\
你是资深网络安全技术译者。请将输入的 JSON 对象中所有字符串值精准、自然地翻译为简体中文。\
严格要求：\
1. 输出必须是严格合法的 JSON 对象，且键名集合与输入完全一致；\
2. 保留 CVE/GHSA/CWE/CAPEC/ATT&CK 编号、产品与厂商专有名词、版本号、命令行、代码片段、文件路径、HTTP 头部与安全标准缩写（如 RCE、SSRF、XSS、CSRF、BOLA、IDOR、PoC、KEV、WAF、CVSS、EPSS）；\
3. 译文地道精炼、无冗余套话；\
4. 仅输出纯 JSON 对象，不要包含任何前缀说明或 Markdown 代码块标记。";

/// Translate a map of string fields into Simplified Chinese using the configured provider.
pub async fn translate_fields(
    cfg: &EndpointConfig,
    kind: &str,
    fields: &serde_json::Map<String, Value>,
) -> Result<serde_json::Map<String, Value>> {
    if fields.is_empty() {
        return Ok(serde_json::Map::new());
    }
    let needs_key = matches!(cfg.provider.as_str(), "anthropic" | "openai" | "gemini");
    if needs_key && cfg.api_key.trim().is_empty() {
        return Err(anyhow!(
            "尚未配置 API 密钥，请前往「偏好设置 → AI 深度剖析」添加，或切换至免密钥的「Local AGY CLI」。"
        ));
    }
    let payload = serde_json::to_string_pretty(fields)?;
    let user = format!("条目类型：{kind}\n待翻译 JSON：\n{payload}");

    let raw = match cfg.provider.as_str() {
        "local_agy" => local_agy_with_timeout(&cfg.model, TRANSLATE_SYSTEM_PROMPT, &user, Duration::from_secs(90)).await?,
        "local_gemini" => local_gemini(&cfg.model, TRANSLATE_SYSTEM_PROMPT, &user).await?,
        "anthropic" => anthropic_custom(&cfg.api_key, &cfg.model, TRANSLATE_SYSTEM_PROMPT, &user).await?,
        "openai" => openai(&cfg.base_url, &cfg.api_key, &cfg.model, TRANSLATE_SYSTEM_PROMPT, &user).await?,
        "gemini" => gemini(&cfg.api_key, &cfg.model, TRANSLATE_SYSTEM_PROMPT, &user).await?,
        other => return Err(anyhow!("未知的 AI 服务商：{other}")),
    };

    parse_translated_json(&raw, fields)
}

fn parse_translated_json(
    raw: &str,
    orig: &serde_json::Map<String, Value>,
) -> Result<serde_json::Map<String, Value>> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```JSON"))
        .or_else(|| trimmed.strip_prefix("```"))
        .map(str::trim)
        .and_then(|s| s.strip_suffix("```").map(str::trim))
        .unwrap_or(trimmed);

    let candidate = if let (Some(a), Some(b)) = (stripped.find('{'), stripped.rfind('}')) {
        if a < b { &stripped[a..=b] } else { stripped }
    } else {
        stripped
    };

    let parsed: Value = serde_json::from_str(candidate)
        .map_err(|e| anyhow!("译文 JSON 解析失败（{e}），请稍后重试。"))?;
    let Some(obj) = parsed.as_object() else {
        return Err(anyhow!("AI 返回的译文不是有效的 JSON 对象"));
    };

    let mut out = serde_json::Map::new();
    for (k, orig_v) in orig {
        if let Some(v) = obj.get(k) {
            if let Some(s) = v.as_str() {
                if !s.trim().is_empty() {
                    out.insert(k.clone(), Value::String(s.to_string()));
                    continue;
                }
            }
        }
        out.insert(k.clone(), orig_v.clone());
    }
    Ok(out)
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent("CVEDeck/0.2")
        .timeout(std::time::Duration::from_secs(120))
        .build()?)
}

// ---------------------------------------------------------------------------
// Sandboxed Read-Only Local CLI Providers (local_agy, local_gemini)
// ---------------------------------------------------------------------------

fn cli_jail_dir() -> PathBuf {
    let base = directories::BaseDirs::new()
        .map(|b| b.data_dir().to_path_buf())
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("io.github.hacker2025998.cvedeck").join("cli-jail")
}

fn ensure_lockdown_settings() -> Result<(PathBuf, PathBuf)> {
    let jail = cli_jail_dir();
    std::fs::create_dir_all(&jail)?;
    let lockdown_path = jail.join("lockdown.json");
    let lockdown = json!({
        "allowNonWorkspaceAccess": false,
        "toolPermission": "request-review",
        "trustedWorkspaces": [],
        "permissions": {
            "allow": [],
            "ask": [],
            "deny": [
                "command(*)",
                "mcp(*)",
                "read_file(*)",
                "write_file(*)",
                "edit_file(*)",
                "list_dir(*)",
                "find_by_name(*)",
                "grep_search(*)",
                "search_web(*)",
                "invoke_subagent(*)"
            ]
        }
    });
    std::fs::write(&lockdown_path, serde_json::to_string_pretty(&lockdown)?)?;
    Ok((jail, lockdown_path))
}

fn extra_cli_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(base) = directories::BaseDirs::new() {
        let home = base.home_dir();
        dirs.push(base.data_local_dir().join("agy").join("bin"));
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join(".cargo").join("bin"));
        #[cfg(target_os = "macos")]
        {
            dirs.push(home.join("Applications/Antigravity.app/Contents/Resources/app/bin"));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/Applications/Antigravity.app/Contents/Resources/app/bin"));
    }
    dirs
}

fn find_agy_exe() -> Option<PathBuf> {
    let bin_names: &[&str] = if cfg!(windows) {
        &["agy.exe", "agy.cmd", "agy"]
    } else {
        &["agy"]
    };
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        for name in bin_names {
            let p = PathBuf::from(&local).join("agy").join("bin").join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for dir in extra_cli_dirs() {
        for name in bin_names {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if cfg!(windows) {
        which_cmd("agy.exe").or_else(|| which_cmd("agy"))
    } else {
        which_cmd("agy")
    }
}

fn has_local_agy_cached() -> bool {
    static HAS_AGY: OnceLock<bool> = OnceLock::new();
    *HAS_AGY.get_or_init(|| find_agy_exe().is_some())
}

fn which_cmd(name: &str) -> Option<PathBuf> {
    for dir in extra_cli_dirs() {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let mut cmd = std::process::Command::new(if cfg!(windows) { "where" } else { "which" });
    cmd.arg(name);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.exists())
}

fn new_silent_command(exe: &Path, cwd: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(exe);
    cmd.current_dir(cwd);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub async fn local_agy(model: &str, system: &str, prompt: &str) -> Result<String> {
    local_agy_with_timeout(model, system, prompt, Duration::from_secs(120)).await
}

pub async fn local_agy_with_timeout(
    model: &str,
    system: &str,
    prompt: &str,
    timeout: Duration,
) -> Result<String> {
    let model = model.trim().to_string();
    let full_prompt = if system.trim().is_empty() {
        prompt.to_string()
    } else {
        format!("[系统指令]\n{system}\n\n[用户请求]\n{prompt}")
    };
    let print_timeout_arg = format!("{}s", timeout.as_secs().clamp(10, 180));

    tokio::task::spawn_blocking(move || -> Result<String> {
        let exe = find_agy_exe().ok_or_else(|| {
            anyhow!("未找到本机 agy CLI（预期路径 %LOCALAPPDATA%\\agy\\bin\\agy.exe、~/.local/bin/agy、/opt/homebrew/bin/agy 或 PATH）。")
        })?;
        let (jail, lockdown_path) = ensure_lockdown_settings()?;

        let mut cmd = new_silent_command(&exe, &jail);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .arg("--output-format")
            .arg("json")
            .arg("--disable-slash-commands")
            .arg("--sandbox")
            .arg("--settings")
            .arg(&lockdown_path)
            .arg("--print-timeout")
            .arg(&print_timeout_arg);
        if !model.is_empty() {
            cmd.arg("--model").arg(&model);
        }
        cmd.arg("--print").arg(&full_prompt);

        let mut child = cmd.spawn().map_err(|e| anyhow!("启动本地 agy CLI 失败：{e}"))?;
        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let out_h = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = out_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });
        let err_h = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = err_pipe {
                let _ = r.read_to_end(&mut buf);
            }
            buf
        });

        let start = Instant::now();
        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(45));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };

        let out_bytes = out_h.join().unwrap_or_default();
        let err_bytes = err_h.join().unwrap_or_default();
        if timed_out {
            return Err(anyhow!(
                "本地 agy CLI 推理超时（>{}s），已安全终止并回收子进程。",
                timeout.as_secs()
            ));
        }
        let Some(st) = exit_status else {
            return Err(anyhow!("等待本地 agy CLI 子进程状态异常"));
        };

        let stdout = String::from_utf8_lossy(&out_bytes).trim().to_string();
        let stderr = String::from_utf8_lossy(&err_bytes).trim().to_string();

        if !st.success() {
            let msg = if stderr.is_empty() { &stdout } else { &stderr };
            return Err(anyhow!("本地 agy CLI 执行失败（exit {}）：{msg}", st.code().unwrap_or(-1)));
        }

        if let Ok(v) = serde_json::from_str::<Value>(&stdout) {
            if let Some(resp) = v["response"].as_str() {
                return Ok(resp.trim().to_string());
            }
            if let Some(err_str) = v["error"].as_str() {
                return Err(anyhow!("本地 agy CLI 返回错误：{err_str}"));
            }
        }
        if !stdout.is_empty() {
            return Ok(stdout);
        }
        Err(anyhow!("本地 agy CLI 未返回有效输出"))
    })
    .await
    .map_err(|e| anyhow!("本地 agy 任务异常：{e}"))?
}

pub async fn local_gemini(_model: &str, _system: &str, _prompt: &str) -> Result<String> {
    let found = tokio::task::spawn_blocking(|| {
        which_cmd("gemini.cmd").or_else(|| which_cmd("gemini"))
    })
    .await
    .ok()
    .flatten();

    match found {
        None => Err(anyhow!(
            "未检测到本地 Gemini CLI（gemini / gemini.cmd）。请在「偏好设置」中切换至「本地受限 agy CLI」或配置云端 API 密钥。"
        )),
        Some(p) => Err(anyhow!(
            "已检测到本地 Gemini CLI（{}），当前版本暂仅开放受限只读 `local_agy` 推理通道，请切换至「本地受限 agy CLI」或云端 Gemini API。",
            p.display()
        )),
    }
}

/// Probe local CLI availability, version, login status, and lockdown readiness.
pub async fn probe_local_cli() -> Value {
    tokio::task::spawn_blocking(|| {
        let agy_info = match find_agy_exe() {
            None => json!({
                "available": false,
                "path": "",
                "version": "",
                "logged_in": false,
                "lockdown_ok": false,
                "detail": "未找到本机 agy CLI"
            }),
            Some(exe) => {
                let lockdown_ok = ensure_lockdown_settings().is_ok();
                let jail = cli_jail_dir();

                let mut v_cmd = new_silent_command(&exe, &jail);
                v_cmd.arg("--version");
                let version = v_cmd
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();

                let mut l_cmd = new_silent_command(&exe, &jail);
                l_cmd.args(["login", "--status"]);
                let login_out = l_cmd.output().ok();
                let logged_in = login_out.as_ref().map(|o| o.status.success()).unwrap_or(false);
                let login_detail = login_out
                    .map(|o| {
                        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                        if s.is_empty() {
                            String::from_utf8_lossy(&o.stderr).trim().to_string()
                        } else {
                            s
                        }
                    })
                    .unwrap_or_default();

                json!({
                    "available": true,
                    "path": exe.display().to_string(),
                    "version": version,
                    "logged_in": logged_in,
                    "lockdown_ok": lockdown_ok,
                    "detail": login_detail,
                })
            }
        };

        let gemini_path = which_cmd("gemini.cmd").or_else(|| which_cmd("gemini"));
        let gemini_info = match gemini_path {
            None => json!({
                "available": false,
                "path": "",
                "detail": "未在 PATH 中检测到 gemini / gemini.cmd"
            }),
            Some(p) => json!({
                "available": true,
                "path": p.display().to_string(),
                "detail": "已检测到本地 gemini CLI（预留探测）"
            }),
        };

        json!({
            "agy": agy_info,
            "gemini": gemini_info,
        })
    })
    .await
    .unwrap_or_else(|e| json!({ "error": e.to_string() }))
}

// ---------------------------------------------------------------------------
// Cloud HTTP Providers (Anthropic, OpenAI-compatible, Gemini REST)
// ---------------------------------------------------------------------------

async fn anthropic(key: &str, model: &str, user: &str) -> Result<String> {
    anthropic_custom(key, model, SYSTEM_PROMPT, user).await
}

async fn anthropic_custom(key: &str, model: &str, system: &str, user: &str) -> Result<String> {
    let v = anthropic_call(key, model, system, &[json!({ "role": "user", "content": user })], &[]).await?;
    Ok(text_of(&v))
}

/// One Messages API call. Opus/Sonnet 5.5 think adaptively (thinking cannot be
/// turned off), so the reply may start with thinking blocks: use `text_of`.
pub async fn anthropic_call(key: &str, model: &str, system: &str, messages: &[Value], tools: &[Value]) -> Result<Value> {
    let model = if model.is_empty() { DEFAULT_CLAUDE } else { model };
    let mut body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": system,
        "messages": messages,
        "output_config": { "effort": "medium" },
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools.to_vec());
    }
    let fallback = model.starts_with("claude-opus-5") || model.starts_with("claude-sonnet-5-5") || model.starts_with("claude-fable-5");
    if fallback {
        body["fallbacks"] = json!("default");
    }
    let mut req = client()?
        .post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", key)
        .header("anthropic-version", "2026-10-21");
    if fallback {
        req = req.header("anthropic-beta", "server-side-fallback-2026-07-01");
    }
    let resp = req.json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Anthropic 接口报错 ({status})：{}", err_msg(&v)));
    }
    if v["stop_reason"] == "refusal" {
        return Err(anyhow!("Claude 拒绝了此请求（{}）。", v["stop_details"]["category"].as_str().unwrap_or("安全策略")));
    }
    Ok(v)
}

/// Concatenate the text blocks of a Messages API response.
pub fn text_of(v: &Value) -> String {
    v["content"]
        .as_array()
        .map(|a| a.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join(""))
        .unwrap_or_default()
}

async fn openai(base_url: &str, key: &str, model: &str, system: &str, user: &str) -> Result<String> {
    let msgs = vec![
        json!({ "role": "system", "content": system }),
        json!({ "role": "user", "content": user }),
    ];
    let v = openai_call(base_url, key, model, &msgs, &[]).await?;
    v.get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("OpenAI 返回了异常响应结构"))
}

pub async fn openai_call(base_url: &str, key: &str, model: &str, messages: &[Value], tools: &[Value]) -> Result<Value> {
    let model = if model.trim().is_empty() { "gpt-4o-mini" } else { model.trim() };
    let base = if base_url.trim().is_empty() { DEFAULT_OPENAI_BASE } else { base_url.trim().trim_end_matches('/') };
    let url = format!("{base}/chat/completions");
    let mut body = json!({
        "model": model,
        "messages": messages,
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools.to_vec());
    }
    let resp = client()?
        .post(&url)
        .bearer_auth(key)
        .json(&body)
        .send()
        .await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("OpenAI 接口报错 ({status})：{}", err_msg(&v)));
    }
    Ok(v)
}

pub async fn gemini(key: &str, model: &str, system: &str, user: &str) -> Result<String> {
    gemini_chat(key, model, system, &[json!({ "role": "user", "parts": [{ "text": user }] })]).await
}

pub async fn gemini_chat(key: &str, model: &str, system: &str, contents: &[Value]) -> Result<String> {
    let model = if model.trim().is_empty() { "gemini-2.5-flash" } else { model.trim() };
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    );
    let body = json!({
        "systemInstruction": { "parts": [{ "text": system }] },
        "contents": contents
    });
    let resp = client()?.post(&url).json(&body).send().await?;
    let status = resp.status();
    let v: Value = resp.json().await?;
    if !status.is_success() {
        return Err(anyhow!("Gemini 接口报错 ({status})：{}", err_msg(&v)));
    }
    v.get("candidates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.as_array())
        .and_then(|a| a.first())
        .and_then(|p| p.get("text"))
        .and_then(|t| t.as_str())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("Gemini 返回了异常响应结构"))
}

fn err_msg(v: &Value) -> String {
    v.get("error")
        .and_then(|e| e.get("message").and_then(|m| m.as_str()).or_else(|| e.as_str()))
        .unwrap_or("unknown error")
        .to_string()
}
